import pandas as pd
from pathlib import Path

raw = Path("data/raw/GeneratedLabelledFlows")
files = sorted(raw.rglob("*.csv"))
print("Found", len(files), "CSV files")

frames = []
for f in files:
    df = pd.read_csv(f, encoding="latin-1", low_memory=False)
    df.columns = df.columns.str.strip()   # remove spaces from column names
    df["source_file"] = f.name            # remember which day this came from
    print(f.name, df.shape)
    frames.append(df)

data = pd.concat(frames, ignore_index=True)
print("\nTotal rows:", len(data))
print("\nRows per label:")
print(data["Label"].value_counts())