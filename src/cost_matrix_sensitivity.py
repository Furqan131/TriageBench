import pandas as pd
from scoring import SEVERITY

labels = pd.read_parquet("data/cards/labels_test.parquet")
natural = (pd.read_parquet("data/clean/test.parquet", columns=["family"])["family"]
           .value_counts(normalize=True).to_dict())

MATRICES = {
    "original": {
        "benign": {"allow": 0, "monitor": 0.1, "escalate": 1, "simulate_block": 3},
        "low":    {"allow": 2, "monitor": 0, "escalate": 0.5, "simulate_block": 2},
        "high":   {"allow": 10, "monitor": 4, "escalate": 0, "simulate_block": 0}},
    "false_alarms_5x": {
        "benign": {"allow": 0, "monitor": 0.5, "escalate": 5, "simulate_block": 15},
        "low":    {"allow": 2, "monitor": 0, "escalate": 2.5, "simulate_block": 10},
        "high":   {"allow": 10, "monitor": 4, "escalate": 0, "simulate_block": 0}},
    "misses_cheaper": {
        "benign": {"allow": 0, "monitor": 0.1, "escalate": 1, "simulate_block": 3},
        "low":    {"allow": 1, "monitor": 0, "escalate": 0.5, "simulate_block": 2},
        "high":   {"allow": 3, "monitor": 1.5, "escalate": 0, "simulate_block": 0}},
}

llm = pd.read_parquet("results/decisions_llm_test.parquet")
llm = llm[~llm["decision"].isin(["error"])][["card_id", "decision"]]
ids = set(llm["card_id"])

agents = {"llm_v2": llm}
for n in ["always_allow", "always_escalate", "rules", "random_forest", "sentinel"]:
    d = pd.read_parquet(f"results/decisions_{n}_test.parquet")
    agents[n] = d[d["card_id"].isin(ids)]

lab = labels[labels["card_id"].isin(ids)]
rows = []
for name, dec in agents.items():
    df = lab.merge(dec, on="card_id")
    row = {"agent": name}
    for mname, M in MATRICES.items():
        df["cost"] = [M[SEVERITY[f]].get(d, max(M[SEVERITY[f]].values()))
                      for f, d in zip(df["family"], df["decision"])]
        row[mname] = round(sum(natural[f] * g["cost"].mean() for f, g in df.groupby("family")), 3)
    rows.append(row)

table = pd.DataFrame(rows).set_index("agent")
pd.set_option("display.width", 200)
print("Mean cost per alert, natural mix, three cost matrices (lower is better):")
print(table)
print("\nRanking under each matrix:")
for m in MATRICES:
    print(m, "->", list(table[m].sort_values().index))