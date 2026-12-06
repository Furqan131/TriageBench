import numpy as np
import pandas as pd
from pathlib import Path

clean = Path("data/clean")
out = Path("data/cards")
out.mkdir(parents=True, exist_ok=True)

SEED = 42
PER_FAMILY = {"dev": 2000, "test": 100}   # balanced samples per family

FLOW_COLS = {
    "Protocol": "protocol",
    "Destination Port": "dst_port",
    "Flow Duration": "duration",
    "Total Fwd Packets": "fwd_packets",
    "Total Backward Packets": "bwd_packets",
    "Total Length of Fwd Packets": "fwd_bytes",
    "Total Length of Bwd Packets": "bwd_bytes",
    "Flow Bytes/s": "bytes_per_s",
    "Flow Packets/s": "packets_per_s",
    "SYN Flag Count": "syn_flags",
    "ACK Flag Count": "ack_flags",
    "RST Flag Count": "rst_flags",
    "FIN Flag Count": "fin_flags",
    "PSH Flag Count": "psh_flags",
}

def add_context(sample, full):
    """For each sampled flow, look at the same source IP in the previous 60 seconds."""
    full = full[full["Source IP"].isin(sample["Source IP"].unique())]
    full = full.sort_values("ts_fixed")
    groups = {}
    for ip, g in full.groupby("Source IP"):
        t = g["ts_fixed"].values.astype("datetime64[s]").astype("int64")
        groups[ip] = (t, g["Destination Port"].values, g["Total Backward Packets"].values)

    n_conn, n_ports, failed = [], [], []
    for ip, ts in zip(sample["Source IP"], sample["ts_fixed"]):
        t_all, ports, bwd = groups[ip]
        t = np.datetime64(ts, "s").astype("int64")
        lo = np.searchsorted(t_all, t - 60, side="left")
        hi = np.searchsorted(t_all, t, side="right")
        n = max(hi - lo - 1, 0)                      # other connections, excluding itself
        n_conn.append(n)
        n_ports.append(len(np.unique(ports[lo:hi])))
        failed.append(float((bwd[lo:hi] == 0).mean()) if hi > lo else 0.0)
    sample = sample.copy()
    sample["ctx_connections_60s"] = n_conn
    sample["ctx_distinct_ports_60s"] = n_ports
    sample["ctx_failed_ratio_60s"] = failed
    return sample

for split in ["dev", "test"]:
    df = pd.read_parquet(clean / f"{split}.parquet")

    missing = [c for c in FLOW_COLS if c not in df.columns]
    if missing:
        raise SystemExit(f"Missing columns: {missing}")

    # balanced sample: same number of alerts from each family
    parts = []
    for fam, g in df.groupby("family"):
        parts.append(g.sample(min(PER_FAMILY[split], len(g)), random_state=SEED))
    sample = pd.concat(parts).sample(frac=1, random_state=SEED)   # shuffle

    sample = add_context(sample, df)
    sample = sample.reset_index(drop=True)
    sample["card_id"] = [f"{split}_{i:05d}" for i in range(len(sample))]

    cards = sample.rename(columns=FLOW_COLS)[
        ["card_id"] + list(FLOW_COLS.values()) +
        ["ctx_connections_60s", "ctx_distinct_ports_60s", "ctx_failed_ratio_60s"]
    ]
    labels = pd.DataFrame({
        "card_id": sample["card_id"],
        "family": sample["family"],
        "subtype": sample["Label"].str.strip(),
    })

    cards.to_parquet(out / f"cards_{split}.parquet")
    labels.to_parquet(out / f"labels_{split}.parquet")

    print(f"\n=== {split}: {len(cards)} cards ===")
    print(labels["family"].value_counts())
    ctx = cards.join(labels["family"]).groupby("family")[
        ["ctx_connections_60s", "ctx_distinct_ports_60s", "ctx_failed_ratio_60s"]].mean().round(2)
    print(ctx)