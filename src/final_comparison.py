import numpy as np
import pandas as pd
from pathlib import Path
from scoring import item_cost

pd.set_option("display.width", 260)
pd.set_option("display.max_columns", None)

labels = pd.read_parquet("data/cards/labels_test.parquet")
natural = (pd.read_parquet("data/clean/test.parquet", columns=["family"])["family"]
           .value_counts(normalize=True).to_dict())
MIXES = {
    "natural": natural,
    "soc_95pct_benign": {"benign": 0.95, "port_scan": 0.02, "brute_force": 0.01,
                         "dos": 0.015, "web_attack": 0.005},
    "balanced": {f: 0.2 for f in natural},
}

agents = {}
for name in ["always_allow", "always_escalate", "rules", "random_forest", "sentinel", "llm"]:
    d = pd.read_parquet(f"results/decisions_{name}_test.parquet")[["card_id", "decision"]]
    agents[name] = d[d["decision"] != "error"]
for f in sorted(Path("results").glob("decisions_llm_*_test.parquet")):
    name = f.stem.replace("decisions_", "").replace("_test", "")
    if name == "llm_v2":
        continue                                   # older duplicate of the main LLM file
    d = pd.read_parquet(f)[["card_id", "decision"]]
    agents[name] = d[d["decision"] != "error"]

ids = set.intersection(*[set(d["card_id"]) for d in agents.values()])
lab = labels[labels["card_id"].isin(ids)]
print(f"Scoring {len(agents)} agents on {len(ids)} test cards that every agent answered.\n")

rng = np.random.default_rng(0)
main_rows, fam_rows = [], []
for name, dec in agents.items():
    df = lab.merge(dec, on="card_id")
    df["cost"] = [item_cost(f, d) for f, d in zip(df["family"], df["decision"])]
    by = {f: g["cost"].values for f, g in df.groupby("family")}
    row = {"agent": name}
    for mix, w in MIXES.items():
        point = sum(w[f] * by[f].mean() for f in by)
        boots = [sum(w[f] * rng.choice(v, len(v)).mean() for f, v in by.items())
                 for _ in range(1000)]
        lo, hi = np.percentile(boots, [2.5, 97.5])
        row[mix] = f"{point:.3f} ({lo:.3f}-{hi:.3f})"
    benign = df[df["family"] == "benign"]
    row["false_alarm_rate"] = round(benign["decision"].isin(["escalate", "simulate_block"]).mean(), 3)
    main_rows.append(row)
    fam_rows.append({"agent": name, **{f: round(v.mean(), 2) for f, v in by.items()}})

main = pd.DataFrame(main_rows).set_index("agent")
fam = pd.DataFrame(fam_rows).set_index("agent")
print("Mean cost per alert (lower is better), 95% bootstrap interval in brackets:")
print(main)
print("\nMean cost per family on the balanced test set:")
print(fam)
Path("results").mkdir(exist_ok=True)
main.to_csv("results/final_comparison.csv")
fam.to_csv("results/final_comparison_by_family.csv")