import pandas as pd
from pathlib import Path

clean = Path("data/clean")
data = pd.read_parquet(clean / "clean_flows.parquet")

# Fix missing AM/PM: capture starts at 8am, so hours 1-7 are afternoon
ts = data["Timestamp"]
data["ts_fixed"] = ts.where(ts.dt.hour >= 8, ts + pd.Timedelta(hours=12))

GAP = pd.Timedelta(minutes=1)
data["split"] = "gap"   # rows near the cut get dropped

# Cut each attack type (raw Label) separately, at its median time
for (fname, label), g in data.groupby(["source_file", "Label"]):
    cut = g["ts_fixed"].sort_values().iloc[len(g) // 2]
    data.loc[g.index[g["ts_fixed"] < cut - GAP], "split"] = "dev"
    data.loc[g.index[g["ts_fixed"] > cut + GAP], "split"] = "test"

dev = data[data["split"] == "dev"]
test = data[data["split"] == "test"]
dev.to_parquet(clean / "dev.parquet")
test.to_parquet(clean / "test.parquet")

print("Dropped in gap:", (data["split"] == "gap").sum())
print("\nDEV:\n", dev["family"].value_counts())
print("\nTEST:\n", test["family"].value_counts())
print("\nSub-types in DEV:\n", dev["Label"].str.strip().value_counts())
print("\nSub-types in TEST:\n", test["Label"].str.strip().value_counts())