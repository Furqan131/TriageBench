import pandas as pd
import numpy as np
from pathlib import Path

raw = Path("data/raw/GeneratedLabelledFlows")
out = Path("data/clean")
out.mkdir(parents=True, exist_ok=True)

LABEL_MAP = {
    "BENIGN": "benign",
    "PortScan": "port_scan",
    "FTP-Patator": "brute_force",
    "SSH-Patator": "brute_force",
    "DoS Hulk": "dos",
    "DDoS": "dos",
    "DoS GoldenEye": "dos",
    "DoS slowloris": "dos",
    "DoS Slowhttptest": "dos",
}

def map_label(label):
    label = str(label).strip()
    if label.startswith("Web Attack"):
        return None if "Sql" in label else "web_attack"
    return LABEL_MAP.get(label)

frames = []
log = []

for f in sorted(raw.rglob("*.csv")):
    df = pd.read_csv(f, encoding="latin-1", low_memory=False)
    df.columns = df.columns.str.strip()
    start = len(df)

    df["family"] = df["Label"].map(map_label)
    df = df[df["family"].notna()]
    after_labels = len(df)

    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    after_nan = len(df)

    df = df.drop_duplicates()
    after_dups = len(df)

    # smaller memory: float64 -> float32
    for c in df.select_dtypes("float64").columns:
        df[c] = df[c].astype("float32")

    df["source_file"] = f.name
    frames.append(df)
    log.append({
        "file": f.name, "start": start,
        "dropped_unused_labels": start - after_labels,
        "dropped_inf_nan": after_labels - after_nan,
        "dropped_duplicates": after_nan - after_dups,
        "kept": after_dups,
    })
    print(f.name, "kept", after_dups, "of", start)

data = pd.concat(frames, ignore_index=True)
data["Timestamp"] = pd.to_datetime(data["Timestamp"], format="mixed", errors="coerce")

data.to_parquet(out / "clean_flows.parquet")
pd.DataFrame(log).to_csv(out / "cleaning_log.csv", index=False)

print("\nTotal kept:", len(data))
print(data["family"].value_counts())
print("Bad timestamps:", data["Timestamp"].isna().sum())
print("Columns with IPs/time:", [c for c in data.columns if "IP" in c or c == "Timestamp"])