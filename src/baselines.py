import pandas as pd
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from scoring import score

pd.set_option("display.max_columns", None)
cards_dir, res = Path("data/cards"), Path("results")
res.mkdir(exist_ok=True)

def load(split):
    return (pd.read_parquet(cards_dir / f"cards_{split}.parquet"),
            pd.read_parquet(cards_dir / f"labels_{split}.parquet"))

dev_cards, dev_labels = load("dev")
test_cards, test_labels = load("test")

# ---- Agents: each takes cards and returns a decision per card ----
def always_allow(cards):    return ["allow"] * len(cards)
def always_escalate(cards): return ["escalate"] * len(cards)

def rules_agent(cards):
    out = []
    for _, c in cards.iterrows():
        if c["ctx_distinct_ports_60s"] >= 100:
            out.append("monitor")            # looks like a port scan
        elif c["ctx_connections_60s"] >= 5000:
            out.append("simulate_block")     # looks like a DoS flood
        elif c["dst_port"] in (21, 22) and c["ctx_connections_60s"] >= 50:
            out.append("escalate")           # many FTP/SSH tries = brute force
        else:
            out.append("allow")
    return out

FEATURES = [c for c in dev_cards.columns if c != "card_id"]
rf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                            random_state=42, n_jobs=-1)
rf.fit(dev_cards[FEATURES], dev_labels["family"])
FAMILY_TO_DECISION = {"benign": "allow", "port_scan": "monitor",
                      "brute_force": "escalate", "dos": "simulate_block",
                      "web_attack": "escalate"}
def rf_agent(cards):
    return [FAMILY_TO_DECISION[f] for f in rf.predict(cards[FEATURES])]

# ---- Run and score ----
def run(agents, cards, labels, split):
    rows = []
    for name, fn in agents.items():
        dec = pd.DataFrame({"card_id": cards["card_id"], "decision": fn(cards)})
        dec.to_parquet(res / f"decisions_{name}_{split}.parquet")
        rows.append({"agent": name, **score(labels, dec)})
    return pd.DataFrame(rows).set_index("agent")

pd.set_option("display.width", 200)
print("=== DEV (use this to tune the rules; RF is skipped, it trained on dev) ===")
print(run({"always_allow": always_allow, "always_escalate": always_escalate,
           "rules": rules_agent}, dev_cards, dev_labels, "dev"))
print("\n=== TEST (report these numbers, never tune on them) ===")
print(run({"always_allow": always_allow, "always_escalate": always_escalate,
           "rules": rules_agent, "random_forest": rf_agent},
          test_cards, test_labels, "test"))