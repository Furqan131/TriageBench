import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from scoring import item_cost

dev_c = pd.read_parquet("data/cards/cards_dev.parquet")
dev_l = pd.read_parquet("data/cards/labels_dev.parquet")
test_c = pd.read_parquet("data/cards/cards_test.parquet")
test_l = pd.read_parquet("data/cards/labels_test.parquet")
FEATURES = [c for c in dev_c.columns if c != "card_id"]
F2D = {"benign": "allow", "port_scan": "monitor", "brute_force": "escalate",
       "dos": "simulate_block", "web_attack": "escalate"}

def rule_family(c):
    if c["ctx_distinct_ports_60s"] >= 100: return "port_scan"
    if c["ctx_connections_60s"] >= 5000: return "dos"
    if c["dst_port"] in (21, 22) and c["ctx_connections_60s"] >= 50: return "brute_force"
    return "benign"

def run(keep_web):
    mask = np.ones(len(dev_l), bool) if keep_web else (dev_l["family"] != "web_attack").values
    rf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                random_state=42, n_jobs=-1)
    rf.fit(dev_c.loc[mask, FEATURES], dev_l.loc[mask, "family"])
    fams = rf.classes_[rf.predict_proba(test_c[FEATURES]).argmax(axis=1)]
    out = []
    for (_, c), rf_f in zip(test_c.iterrows(), fams):
        rule_f = rule_family(c)
        if rf_f == rule_f: out.append(F2D[rf_f])
        elif {rf_f, rule_f} <= {"benign", "port_scan"}: out.append("monitor")
        else: out.append("escalate")
    cost = np.array([item_cost(f, d) for f, d in zip(test_l["family"], out)])
    fam = test_l["family"].values
    return {f: round(cost[fam == f].mean(), 2) for f in sorted(set(fam))}

table = pd.DataFrame({"trained WITH web attacks": run(True),
                      "trained WITHOUT web attacks": run(False)})
print("Sentinel mean cost per family on the test set:")
print(table)