import re, sys
import pandas as pd
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import llm_agent as L
from scoring import score

if len(sys.argv) < 4:
    raise SystemExit("Usage: python src\\llm_variants.py second_model|few_shot dev|test N [model_name]")
variant, split, n = sys.argv[1], sys.argv[2], int(sys.argv[3])

if variant == "second_model":
    if len(sys.argv) < 5:
        raise SystemExit("Give the model name, for example: ... second_model test 500 <model-id>")
    L.MODEL = sys.argv[4]
    tag = "llm_" + re.sub(r"[^a-z0-9]+", "_", L.MODEL.lower()).strip("_")
elif variant == "few_shot":
    # examples = the first 2 development cards of each family; nothing from the test set
    dev = pd.read_parquet("data/cards/cards_dev.parquet").merge(
        pd.read_parquet("data/cards/labels_dev.parquet"), on="card_id")
    answer = {"benign": "allow", "port_scan": "monitor", "brute_force": "escalate",
              "dos": "simulate_block", "web_attack": "escalate"}
    parts = ["Labeled examples from earlier alerts (use them to calibrate your decisions):"]
    for fam in ["benign", "port_scan", "brute_force", "dos", "web_attack"]:
        for _, c in dev[dev["family"] == fam].head(2).iterrows():
            parts.append(f"Alert:\n{L.card_to_text(c)}\nCorrect decision: {answer[fam]}")
    marker = "Reply with ONLY a JSON object"
    i = L.SYSTEM.index(marker)
    L.SYSTEM = L.SYSTEM[:i] + "\n\n".join(parts) + "\n\n" + L.SYSTEM[i:]
    L.PROMPT_VERSION = "v2_fewshot"
    tag = "llm_fewshot"
else:
    raise SystemExit("variant must be second_model or few_shot")

print(f"Variant {variant}: model {L.MODEL}, prompt {L.PROMPT_VERSION}, output tag {tag}")
cards = pd.read_parquet(f"data/cards/cards_{split}.parquet").head(n)
labels = pd.read_parquet(f"data/cards/labels_{split}.parquet")
card_rows = [c for _, c in cards.iterrows()]
results, done = {}, 0
with ThreadPoolExecutor(max_workers=1) as pool:
    futures = {pool.submit(L.decide, c): i for i, c in enumerate(card_rows)}
    for fut in as_completed(futures):
        i = futures[fut]
        d = fut.result()
        results[i] = d
        done += 1
        msg = f"{done}/{len(card_rows)} {card_rows[i]['card_id']} -> {d['decision']}"
        if d["decision"] == "error" and not d["reason"].startswith("skipped"):
            msg += f"   [{d['reason'][:150]}]"
        print(msg, flush=True)

if L.stop_event.is_set():
    print("\nSTOPPED EARLY: quota errors. Wait (per minute: two minutes; per day: reset at "
          "midnight Pacific time, about 1 PM in Karachi) and rerun the same command.")

dec = pd.DataFrame([{"card_id": card_rows[i]["card_id"], **results[i]} for i in range(len(card_rows))])
Path("results").mkdir(exist_ok=True)
dec.to_parquet(f"results/decisions_{tag}_{split}.parquet")

print("\nErrors (rerun to retry):", (dec["decision"] == "error").sum())
print("Invalid outputs:", (dec["decision"] == "invalid").sum())
print("Tokens in/out:", dec["in_tok"].sum(), "/", dec["out_tok"].sum())
lat = pd.to_numeric(dec["latency_s"], errors="coerce").dropna()
if len(lat):
    print(f"Latency of {len(lat)} new calls: median {lat.median():.1f}s, p95 {lat.quantile(0.95):.1f}s")
print(dec["decision"].value_counts())
pd.set_option("display.width", 200)
ok = dec[dec["decision"] != "error"]
if len(ok):
    print(pd.Series(score(labels[labels["card_id"].isin(ok["card_id"])], ok[["card_id", "decision"]])))