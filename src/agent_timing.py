import time
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

dev_c = pd.read_parquet("data/cards/cards_dev.parquet")
dev_l = pd.read_parquet("data/cards/labels_dev.parquet")
test_c = pd.read_parquet("data/cards/cards_test.parquet")
FEATURES = [c for c in dev_c.columns if c != "card_id"]

t0 = time.perf_counter()
rf = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=42, n_jobs=1)
rf.fit(dev_c[FEATURES], dev_l["family"])
train_s = time.perf_counter() - t0

def rule_family(c):
    if c["ctx_distinct_ports_60s"] >= 100: return "port_scan"
    if c["ctx_connections_60s"] >= 5000: return "dos"
    if c["dst_port"] in (21, 22) and c["ctx_connections_60s"] >= 50: return "brute_force"
    return "benign"

def rules_agent(c):
    return {"port_scan": "monitor", "dos": "simulate_block",
            "brute_force": "escalate", "benign": "allow"}[rule_family(c)]

def sentinel_agent(c):
    rf_f = rf.predict(pd.DataFrame([c[FEATURES]]))[0]
    r_f = rule_family(c)
    if rf_f == r_f: return rf_f
    if {rf_f, r_f} <= {"benign", "port_scan"}: return "monitor"
    return "escalate"

def time_one(fn, rows):
    ms = []
    for r in rows:
        t = time.perf_counter()
        fn(r)
        ms.append((time.perf_counter() - t) * 1000)
    return np.median(ms), np.percentile(ms, 95)

rows = [r for _, r in test_c.iterrows()]
out = {
    "rules": time_one(rules_agent, rows),
    "random_forest (one alert at a time)": time_one(
        lambda r: rf.predict(pd.DataFrame([r[FEATURES]])), rows),
    "sentinel (one alert at a time)": time_one(sentinel_agent, rows),
}
t = time.perf_counter()
rf.predict(test_c[FEATURES])
batch_ms = (time.perf_counter() - t) * 1000

print("Latency per alert in milliseconds (single CPU thread):")
print(pd.DataFrame(out, index=["median_ms", "p95_ms"]).T.round(3))
print(f"\nRandom Forest on all {len(test_c)} alerts at once: {batch_ms:.1f} ms "
      f"({len(test_c) / (batch_ms / 1000):.0f} alerts per second)")
print(f"Random Forest training time on {len(dev_c)} cards: {train_s:.1f} s")
print("LLM (measured earlier): median 0.7 s, 95th percentile 1.5 s per call")