import pandas as pd
from pathlib import Path
from scoring import item_cost

pd.set_option("display.width", 250)
pd.set_option("display.max_columns", None)

res = Path("results")
labels = pd.read_parquet("data/cards/labels_test.parquet")

natural = pd.read_parquet("data/clean/test.parquet", columns=["family"])["family"].value_counts(normalize=True)
MIXES = {
    "balanced": {f: 0.2 for f in natural.index},
    "natural": natural.to_dict(),
    "soc_95pct_benign": {"benign": 0.95, "port_scan": 0.02, "brute_force": 0.01,
                         "dos": 0.015, "web_attack": 0.005},
}

rows = []
for f in sorted(res.glob("decisions_*_test.parquet")):
    name = f.stem.replace("decisions_", "").replace("_test", "")
    df = labels.merge(pd.read_parquet(f), on="card_id")
    df["cost"] = [item_cost(fam, d) for fam, d in zip(df["family"], df["decision"])]
    per_family = df.groupby("family")["cost"].mean()
    row = {"agent": name}
    for mix_name, w in MIXES.items():
        row[mix_name] = round(sum(per_family[fam] * w[fam] for fam in per_family.index), 3)
    for fam, v in per_family.items():
        row[f"cost_{fam}"] = round(v, 2)
    rows.append(row)

print(pd.DataFrame(rows).set_index("agent"))