import numpy as np
import pandas as pd

DECISIONS = ["allow", "monitor", "escalate", "simulate_block"]

# Starting values from the guide (a security reviewer should help tune these)
COST = {
    "benign": {"allow": 0,  "monitor": 0.1, "escalate": 1,   "simulate_block": 3},
    "low":    {"allow": 2,  "monitor": 0,   "escalate": 0.5, "simulate_block": 2},
    "high":   {"allow": 10, "monitor": 4,   "escalate": 0,   "simulate_block": 0},
}
SEVERITY = {"benign": "benign", "port_scan": "low",
            "brute_force": "high", "dos": "high", "web_attack": "high"}
ACCEPTABLE = {
    "benign": ["allow", "monitor"],
    "port_scan": ["monitor", "escalate"],
    "brute_force": ["escalate", "simulate_block"],
    "dos": ["escalate", "simulate_block"],
    "web_attack": ["escalate", "simulate_block"],
}

def item_cost(family, decision):
    row = COST[SEVERITY[family]]
    return row.get(decision, max(row.values()))   # invalid output = worst cost

def score(labels, decisions, n_boot=1000, seed=0):
    df = labels.merge(decisions, on="card_id")
    df["cost"] = [item_cost(f, d) for f, d in zip(df["family"], df["decision"])]
    df["ok"] = [d in ACCEPTABLE[f] for f, d in zip(df["family"], df["decision"])]

    rng = np.random.default_rng(seed)
    costs = df["cost"].values
    boots = [rng.choice(costs, len(costs)).mean() for _ in range(n_boot)]
    lo, hi = np.percentile(boots, [2.5, 97.5])

    benign = df[df["family"] == "benign"]
    return {
        "mean_cost": round(costs.mean(), 3),
        "ci_low": round(lo, 3), "ci_high": round(hi, 3),
        "false_alarm_rate": round(benign["decision"].isin(["escalate", "simulate_block"]).mean(), 3),
        **{f"ok_{fam}": round(v, 3) for fam, v in df.groupby("family")["ok"].mean().items()},
    }