import json
import math
import pickle
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

MODEL_PATH = Path("models/web_triage_model.pkl")

RULES = [
    ("sql_injection", 0.92, re.compile(
        r"(\bunion\b.{0,40}\bselect\b|\bor\b\s*['\"]?\w+['\"]?\s*=\s*['\"]?\w+|'\s*or\s*'|--\s|;\s*drop\s+table|\bsleep\s*\(|\bbenchmark\s*\(|information_schema)",
        re.I,
    )),
    ("xss", 0.90, re.compile(
        r"(<script|javascript:|onerror\s*=|onload\s*=|<img[^>]+src|alert\s*\(|document\.cookie)",
        re.I,
    )),
    ("path_traversal", 0.90, re.compile(r"(\.\./|\.\.\\|/etc/passwd|boot\.ini|win\.ini)", re.I)),
    ("command_injection", 0.93, re.compile(
        r"((;|\|\||&&|\|)\s*(cat|ls|whoami|wget|curl|nc|bash|sh|id)\b|\$\(|`)",
        re.I,
    )),
]

SCAN_PATHS = re.compile(r"(/\.env|/wp-admin|/phpmyadmin|/admin|/config|/backup|/\.git)", re.I)


@dataclass
class WebEvent:
    raw_request: str
    ip: str = "127.0.0.1"
    status: int = 200
    ts: float = 0.0

    def __post_init__(self):
        if not self.ts:
            self.ts = time.time()


def _lexical_features(events: list[WebEvent], rates_60s: list[float], err_ratios_60s: list[float]) -> csr_matrix:
    rows = []
    for ev, rate, err_r in zip(events, rates_60s, err_ratios_60s):
        s = ev.raw_request or ""
        n = max(len(s), 1)
        specials = sum(1 for ch in s if not ch.isalnum() and ch not in " /?&=._-")
        digits = sum(1 for ch in s if ch.isdigit())
        upper = sum(1 for ch in s if ch.isupper())
        is_post = 1.0 if s.upper().startswith("POST ") else 0.0
        is_4xx_5xx = 1.0 if int(ev.status) >= 400 else 0.0
        scan_hit = 1.0 if SCAN_PATHS.search(s) else 0.0
        rows.append([
            math.log1p(len(s)),
            specials / n,
            digits / n,
            upper / n,
            is_post,
            is_4xx_5xx,
            scan_hit,
            math.log1p(rate),
            err_r,
        ])
    return csr_matrix(np.array(rows, dtype=np.float32))


def _sample_training_data() -> list[tuple[str, str, int, int]]:
    """Starter labeled web requests: (request, ip, status, is_attack)."""
    benign = [
        ("GET / HTTP/1.1", "10.0.0.12", 200),
        ("GET /products?id=42 HTTP/1.1", "10.0.0.15", 200),
        ("GET /search?q=running+shoes HTTP/1.1", "10.0.0.18", 200),
        ("GET /categories/sneakers HTTP/1.1", "10.0.0.21", 200),
        ("POST /api/cart/add HTTP/1.1", "10.0.0.15", 200),
        ("GET /about HTTP/1.1", "10.0.0.30", 200),
        ("GET /contact HTTP/1.1", "10.0.0.31", 200),
        ("POST /api/login HTTP/1.1", "10.0.0.40", 200),
        ("POST /api/login HTTP/1.1", "10.0.0.40", 401),
        ("GET /orders/1084 HTTP/1.1", "10.0.0.52", 200),
        ("GET /static/app.js HTTP/1.1", "10.0.0.12", 200),
        ("GET /blog/healthy-meals HTTP/1.1", "10.0.0.60", 200),
    ]
    attacks = [
        ("GET /products?id=1 UNION SELECT username,password FROM users-- HTTP/1.1", "198.51.100.8", 200),
        ("POST /login user=admin' OR '1'='1' -- pass=x HTTP/1.1", "198.51.100.9", 401),
        ("GET /item?id=1; DROP TABLE sessions; -- HTTP/1.1", "198.51.100.10", 500),
        ("GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1", "198.51.100.11", 200),
        ("GET /profile?name=<img src=x onerror=fetch('http://evil.test')> HTTP/1.1", "198.51.100.12", 200),
        ("GET /download?file=../../../../etc/passwd HTTP/1.1", "198.51.100.13", 403),
        ("GET /static/..%2f..%2f..%2fetc/shadow HTTP/1.1", "198.51.100.14", 404),
        ("GET /ping?host=127.0.0.1;cat+/etc/passwd HTTP/1.1", "198.51.100.15", 200),
        ("GET /exec?cmd=whoami|id HTTP/1.1", "198.51.100.16", 200),
        ("GET /.env HTTP/1.1", "198.51.100.20", 404),
        ("GET /phpmyadmin/index.php HTTP/1.1", "198.51.100.21", 404),
        ("POST /api/login HTTP/1.1", "198.51.100.25", 401),
    ]
    data = []
    for i in range(60):
        req, ip, st = benign[i % len(benign)]
        suffix = f"&page={(i % 10) + 1}" if "?" in req else ""
        data.append((f"{req.split(' HTTP/')[0]}{suffix} HTTP/1.1", f"{ip}.{i % 20}", st, 0))
    for i in range(60):
        req, ip, st = attacks[i % len(attacks)]
        data.append((req, ip, st, 1))
    return data


class WebTriageAgent:
    def __init__(self, model_path: Path = MODEL_PATH, dry_run: bool = True):
        self.model_path = model_path
        self.dry_run = dry_run
        self.vec: TfidfVectorizer | None = None
        self.clf: LogisticRegression | None = None
        self._ip_history: dict[str, deque[tuple[float, bool]]] = defaultdict(deque)

    def train(self, samples: Iterable[tuple[str, str, int, int]] | None = None) -> Path:
        rows = list(samples) if samples is not None else _sample_training_data()
        events = [WebEvent(r, ip, st, ts=float(idx)) for idx, (r, ip, st, _) in enumerate(rows)]
        y = np.array([lbl for _, _, _, lbl in rows], dtype=int)

        # Compute causal per-IP 60s history without future leakage
        rates, errs = [], []
        hist: dict[str, deque[tuple[float, bool]]] = defaultdict(deque)
        for ev in events:
            q = hist[ev.ip]
            while q and ev.ts - q[0][0] > 60.0:
                q.popleft()
            rates.append(float(len(q)))
            errs.append(float(sum(1 for _, is_err in q if is_err) / len(q)) if q else 0.0)
            q.append((ev.ts, int(ev.status) >= 400))

        self.vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=3000)
        X_txt = self.vec.fit_transform([e.raw_request for e in events])
        X_num = _lexical_features(events, rates, errs)
        X = hstack([X_txt, X_num]).tocsr()

        self.clf = LogisticRegression(max_iter=500, class_weight="balanced")
        self.clf.fit(X, y)

        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.model_path, "wb") as f:
            pickle.dump({"vec": self.vec, "clf": self.clf}, f)
        return self.model_path

    def load(self) -> bool:
        if not self.model_path.exists():
            return False
        with open(self.model_path, "rb") as f:
            bundle = pickle.load(f)
        self.vec = bundle["vec"]
        self.clf = bundle["clf"]
        return True

    def _ip_context(self, ev: WebEvent) -> tuple[float, float]:
        q = self._ip_history[ev.ip]
        while q and ev.ts - q[0][0] > 60.0:
            q.popleft()
        rate = float(len(q))
        err_ratio = float(sum(1 for _, is_err in q if is_err) / len(q)) if q else 0.0
        q.append((ev.ts, int(ev.status) >= 400))
        return rate, err_ratio

    def triage_event(self, ev: WebEvent) -> dict:
        if self.clf is None or self.vec is None:
            if not self.load():
                self.train()

        rate, err_ratio = self._ip_context(ev)
        rule_hits = [
            {"type": name, "evidence": m.group(0)[:60]}
            for name, _, rx in RULES
            if (m := rx.search(ev.raw_request))
        ]
        p_rule = max((w for name, w, rx in RULES if rx.search(ev.raw_request)), default=0.0)

        X = hstack([
            self.vec.transform([ev.raw_request]),
            # ML judges the request text only. Rate and error share are passed as 0 because the 120 training
            # examples taught the model a shortcut (repeat visitor = attack); request rate is handled by p_burst below.
            _lexical_features([ev], [0.0], [0.0]),
        ]).tocsr()
        p_ml = float(self.clf.predict_proba(X)[0][1])

        # High request burst or repeated auth/4xx errors raise risk
        p_burst = 0.75 if (rate >= 25 and err_ratio >= 0.5) else (0.45 if rate >= 40 else 0.0)
        p_attack = round(max(p_rule, p_ml, p_burst), 3)

        if p_attack >= 0.80:
            decision = "simulate_block" if self.dry_run else "escalate"
            reason = f"High attack risk ({p_attack:.2f}); rules={len(rule_hits)}, rate_60s={int(rate)}"
        elif p_attack >= 0.50:
            decision = "escalate"
            reason = f"Suspicious request ({p_attack:.2f}); ml_p={p_ml:.2f}, err_ratio={err_ratio:.2f}"
        elif p_attack >= 0.25 or rate >= 15:
            decision = "monitor"
            reason = f"Elevated activity ({p_attack:.2f}); rate_60s={int(rate)}"
        else:
            decision = "allow"
            reason = f"Normal traffic ({p_attack:.2f})"

        return {
            "ts": ev.ts,
            "ip": ev.ip,
            "status": ev.status,
            "request": ev.raw_request,
            "p_attack": p_attack,
            "p_ml": round(p_ml, 3),
            "rate_60s": int(rate),
            "rules": rule_hits,
            "decision": decision,
            "dry_run": self.dry_run,
            "reason": reason,
        }

    def follow_log(self, log_path: Path, poll_s: float = 0.5, out_jsonl: Path | None = None):
        """Tail a log file (one JSON object or 'IP METHOD /path STATUS' per line) in real time."""
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.touch(exist_ok=True)
        if out_jsonl:
            out_jsonl.parent.mkdir(parents=True, exist_ok=True)

        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            f.seek(0, 2)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(poll_s)
                    continue
                line = line.strip()
                if not line:
                    continue
                ev = _parse_line(line)
                verdict = self.triage_event(ev)
                print(json.dumps(verdict), flush=True)
                if out_jsonl:
                    with open(out_jsonl, "a", encoding="utf-8") as out:
                        out.write(json.dumps(verdict) + "\n")


def _parse_line(line: str) -> WebEvent:
    try:
        obj = json.loads(line)
        return WebEvent(
            raw_request=str(obj.get("request") or obj.get("path") or line),
            ip=str(obj.get("ip", "127.0.0.1")),
            status=int(obj.get("status", 200)),
            ts=float(obj.get("ts") or time.time()),
        )
    except Exception:
        parts = line.split()
        if len(parts) >= 3 and parts[-1].isdigit():
            return WebEvent(ip=parts[0], raw_request=" ".join(parts[1:-1]), status=int(parts[-1]))
        return WebEvent(raw_request=line)
def triage_with_llm(agent: WebTriageAgent, ev: WebEvent, ask_llm_fn) -> dict:
    base = agent.triage_event(ev)
    if 0.25 <= base["p_attack"] < 0.80:
        llm = ask_llm_fn(ev.raw_request)
        if llm.get("available"):
            base["p_attack"] = round(max(base["p_attack"], float(llm.get("p_serious", 0.0))), 3)
            base["decision"] = "escalate" if base["p_attack"] >= 0.50 else "monitor"
    return base

if __name__ == "__main__":
    agent = WebTriageAgent(dry_run=True)
    path = agent.train()
    print(f"Trained & saved model to {path}")

    demo_events = [
        WebEvent("GET /products?id=15 HTTP/1.1", ip="10.0.0.5", status=200),
        WebEvent("GET /search?q=<script>alert(1)</script> HTTP/1.1", ip="203.0.113.9", status=200),
        WebEvent("GET /download?file=../../etc/passwd HTTP/1.1", ip="203.0.113.10", status=403),
        WebEvent("POST /api/login HTTP/1.1", ip="203.0.113.11", status=401),
    ]
    for e in demo_events:
        print(agent.triage_event(e))