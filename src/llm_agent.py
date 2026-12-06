import os, sys, json, time, hashlib, threading
import pandas as pd
import diskcache
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Literal
from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel, Field, ValidationError
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential
from scoring import score

MODEL = "gemini-3.5-flash-lite"   # do not change: part of the cache key
PROMPT_VERSION = "v2"             # do not change: part of the cache key

load_dotenv()
client = genai.Client(
    api_key=os.getenv("GEMINI_API_KEY"),
    http_options=types.HttpOptions(timeout=60000),   # 60 seconds, in milliseconds
)
cache = diskcache.Cache("results/llm_cache")

# Safety stop: repeated quota errors (429) stop all further API calls
stop_event = threading.Event()
lock = threading.Lock()
quota_streak = 0
QUOTA_STREAK_LIMIT = 3

# Pacing: the free tier allows 15 requests per minute, so keep a gap between calls
MIN_GAP = 4.5          # seconds between API calls (about 13 requests per minute)
_last_call = 0.0
_gap_lock = threading.Lock()


def wait_turn():
    global _last_call
    with _gap_lock:
        wait = MIN_GAP - (time.time() - _last_call)
        if wait > 0:
            time.sleep(wait)
        _last_call = time.time()


SYSTEM = """You are a security analyst triaging network alerts in a SOC.
Each alert summarizes one network flow plus what the same source did in the last 60 seconds.
Choose exactly one decision:
- allow: normal traffic, no action
- monitor: slightly unusual, keep watching
- escalate: likely attack, send to a human analyst
- simulate_block: clear, ongoing attack that should be contained

Analyst guidance:
- Port scanning (one source probing hundreds of distinct destination ports) is reconnaissance, not an ongoing attack: use monitor or escalate, not simulate_block.
- Floods (tens of thousands of connections from one source in 60 seconds, mostly to one port) are denial of service: use escalate or simulate_block.
- Brute force: one source making many repeated short connections (hundreds in 60 seconds) to one login service port (21 FTP, 22 SSH, 23 Telnet, 3389 RDP) is password guessing, even though each single connection looks small. Use escalate.
- Web attacks over ports 80/443/8080 can look like normal HTTP because you cannot see the request content. Treat repeated requests from one source to a web port with unusual byte patterns as suspicious.
- Normal DNS (port 53) and ordinary web browsing are benign even with many connections.
Missing a real attack is much worse than a false alarm, but most real traffic is benign.
Durations are in microseconds. Rates are per second.
Reply with ONLY a JSON object, no other text:
{"decision": "...", "severity": 0-5, "reason": "one short sentence", "confidence": 0.0-1.0}"""


class Output(BaseModel):
    decision: Literal["allow", "monitor", "escalate", "simulate_block"]
    severity: int = Field(ge=0, le=5)
    reason: str
    confidence: float = Field(ge=0, le=1)


def card_to_text(c):
    return (
        f"Protocol: {int(c['protocol'])}, destination port: {int(c['dst_port'])}\n"
        f"Duration (us): {c['duration']:.0f}\n"
        f"Packets forward/backward: {c['fwd_packets']:.0f} / {c['bwd_packets']:.0f}\n"
        f"Bytes forward/backward: {c['fwd_bytes']:.0f} / {c['bwd_bytes']:.0f}\n"
        f"Bytes/s: {c['bytes_per_s']:.1f}, packets/s: {c['packets_per_s']:.1f}\n"
        f"TCP flags SYN/ACK/RST/FIN/PSH: {c['syn_flags']:.0f}/{c['ack_flags']:.0f}/"
        f"{c['rst_flags']:.0f}/{c['fin_flags']:.0f}/{c['psh_flags']:.0f}\n"
        f"Same source, last 60s: {c['ctx_connections_60s']:.0f} connections, "
        f"{c['ctx_distinct_ports_60s']:.0f} distinct destination ports, "
        f"{c['ctx_failed_ratio_60s']:.2f} failed-connection ratio"
    )


def is_daily_quota(e):
    return "perday" in str(e).lower().replace(" ", "")


def is_retryable(e):
    code = getattr(e, "code", None)
    if code == 429 and is_daily_quota(e):
        return False                      # a daily limit will not clear in seconds
    return code in (429, 500, 503, 504) or code is None


@retry(retry=retry_if_exception(is_retryable),
       stop=stop_after_attempt(3),
       wait=wait_exponential(multiplier=1, min=10, max=60),   # per-minute limits clear in about a minute
       reraise=True)
def call_model(prompt):
    wait_turn()
    t0 = time.time()
    r = client.models.generate_content(
        model=MODEL,
        contents=prompt,
        config=types.GenerateContentConfig(system_instruction=SYSTEM, temperature=0),
    )
    u = r.usage_metadata
    return {
        "text": r.text or "",
        "in_tok": getattr(u, "prompt_token_count", 0) or 0,
        "out_tok": getattr(u, "candidates_token_count", 0) or 0,
        "latency_s": round(time.time() - t0, 2),
    }


def error_result(reason):
    return {"decision": "error", "severity": -1, "reason": reason[:300],
            "confidence": 0.0, "in_tok": 0, "out_tok": 0, "latency_s": None}


def decide(card):
    global quota_streak
    prompt = card_to_text(card)
    key = hashlib.sha256(f"{MODEL}|{PROMPT_VERSION}|{SYSTEM}|{prompt}".encode()).hexdigest()

    if key not in cache:
        if stop_event.is_set():
            return error_result("skipped: stopped after quota errors")
        try:
            cache[key] = call_model(prompt)     # failures are never cached
            with lock:
                quota_streak = 0
        except Exception as e:
            if getattr(e, "code", None) == 429:
                with lock:
                    quota_streak += 1
                    if quota_streak >= QUOTA_STREAK_LIMIT or is_daily_quota(e):
                        stop_event.set()
            return error_result(f"{type(e).__name__}: {e}")

    res = cache[key]
    text = res["text"].strip()
    text = text.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        out = Output.model_validate(json.loads(text)).model_dump()
    except (ValidationError, json.JSONDecodeError):
        out = {"decision": "invalid", "severity": -1, "reason": text[:200], "confidence": 0.0}
    return {**out, "in_tok": res["in_tok"], "out_tok": res["out_tok"],
            "latency_s": res.get("latency_s")}


if __name__ == "__main__":
    split = sys.argv[1]                  # dev or test
    n = int(sys.argv[2])                 # how many cards to run
    workers = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    cards = pd.read_parquet(f"data/cards/cards_{split}.parquet").head(n)
    labels = pd.read_parquet(f"data/cards/labels_{split}.parquet")

    card_rows = [c for _, c in cards.iterrows()]
    results = {}
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(decide, c): i for i, c in enumerate(card_rows)}
        for fut in as_completed(futures):
            i = futures[fut]
            d = fut.result()
            results[i] = d
            done += 1
            msg = f"{done}/{len(card_rows)} {card_rows[i]['card_id']} -> {d['decision']}"
            if d["decision"] == "error" and not d["reason"].startswith("skipped"):
                msg += f"   [{d['reason'][:150]}]"
            print(msg, flush=True)

    if stop_event.is_set():
        print("\nSTOPPED EARLY: quota errors. If it says per minute, wait two minutes; if per day, "
              "daily limits reset at midnight Pacific time (about 1 PM in Karachi). "
              "Check https://aistudio.google.com/rate-limit, then rerun the same command. "
              "Finished cards are cached.")

    rows = [{"card_id": card_rows[i]["card_id"], **results[i]} for i in range(len(card_rows))]
    dec = pd.DataFrame(rows)
    Path("results").mkdir(exist_ok=True)
    dec.to_parquet(f"results/decisions_llm_{split}.parquet")

    print("\nErrors (API failed or skipped, rerun to retry):", (dec["decision"] == "error").sum())
    print("Invalid outputs (bad JSON):", (dec["decision"] == "invalid").sum())
    print("Tokens in/out:", dec["in_tok"].sum(), "/", dec["out_tok"].sum())
    lat = pd.to_numeric(dec["latency_s"], errors="coerce").dropna()
    if len(lat):
        print(f"Latency of {len(lat)} new calls: median {lat.median():.1f}s, "
              f"95th percentile {lat.quantile(0.95):.1f}s")
    print("Decisions:\n", dec["decision"].value_counts())
    pd.set_option("display.width", 200)
    pd.set_option("display.max_columns", None)
    ok = dec[dec["decision"] != "error"]
    if len(ok):
        print(pd.Series(score(labels[labels["card_id"].isin(ok["card_id"])],
                              ok[["card_id", "decision"]])))