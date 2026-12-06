import pandas as pd
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from scoring import score

cards_dir, res = Path("data/cards"), Path("results")
dev_c = pd.read_parquet(cards_dir / "cards_dev.parquet")
dev_l = pd.read_parquet(cards_dir / "labels_dev.parquet")
test_c = pd.read_parquet(cards_dir / "cards_test.parquet")
test_l = pd.read_parquet(cards_dir / "labels_test.parquet")
FEATURES = [c for c in dev_c.columns if c != "card_id"]

rf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                            random_state=42, n_jobs=-1)
rf.fit(dev_c[FEATURES], dev_l["family"])

FAMILY_TO_DECISION = {"benign": "allow", "port_scan": "monitor", "brute_force": "escalate",
                      "dos": "simulate_block", "web_attack": "escalate"}

def rule_family(c):
    if c["ctx_distinct_ports_60s"] >= 100: return "port_scan"
    if c["ctx_connections_60s"] >= 5000: return "dos"
    if c["dst_port"] in (21, 22) and c["ctx_connections_60s"] >= 50: return "brute_force"
    return "benign"

def sentinel(cards):
    proba = rf.predict_proba(cards[FEATURES])
    rf_fam = rf.classes_[proba.argmax(axis=1)]
    out = []
    for (_, c), rf_f in zip(cards.iterrows(), rf_fam):
        rule_f = rule_family(c)
        if rf_f == rule_f:                       # both sources agree: act on it
            out.append(FAMILY_TO_DECISION[rf_f])
        elif {rf_f, rule_f} <= {"benign", "port_scan"}:
            out.append("monitor")                # mild disagreement
        else:
            out.append("escalate")               # disagreement on a serious call: human review
    return out

pd.set_option("display.width", 200)
pd.set_option("display.max_columns", None)
for name, cards, labels in [("dev", dev_c, dev_l), ("test", test_c, test_l)]:
    dec = pd.DataFrame({"card_id": cards["card_id"], "decision": sentinel(cards)})
    dec.to_parquet(res / f"decisions_sentinel_{name}.parquet")
    if name == "test":
        print("Sentinel on TEST:")
        print(pd.Series(score(labels, dec)))