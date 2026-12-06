import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from scoring import item_cost

FLOW = ["Protocol", "Destination Port", "Flow Duration", "Total Fwd Packets",
        "Total Backward Packets", "Total Length of Fwd Packets",
        "Total Length of Bwd Packets", "Flow Bytes/s", "Flow Packets/s",
        "SYN Flag Count", "ACK Flag Count", "RST Flag Count", "FIN Flag Count",
        "PSH Flag Count"]
F2D = {"benign": "allow", "port_scan": "monitor", "brute_force": "escalate",
       "dos": "simulate_block", "web_attack": "escalate"}
COLS = FLOW + ["family", "Source IP"]

def sample(df, per, seed=42):
    parts = [g.sample(min(per, len(g)), random_state=seed) for _, g in df.groupby("family")]
    return pd.concat(parts, ignore_index=True)

dev = sample(pd.read_parquet("data/clean/dev.parquet", columns=COLS), 3000)
test = sample(pd.read_parquet("data/clean/test.parquet", columns=COLS), 1000)

def octets(ip):
    p = str(ip).split(".")
    try:
        return [int(x) for x in p] if len(p) == 4 else [-1] * 4
    except ValueError:
        return [-1] * 4

def feats(df, use_ip):
    X = df[FLOW].copy().reset_index(drop=True)
    if use_ip:
        o = np.array([octets(i) for i in df["Source IP"]])
        for k in range(4):
            X[f"src_ip_{k}"] = o[:, k]
    return X

def run(train, test, use_ip):
    rf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                random_state=42, n_jobs=-1)
    rf.fit(feats(train, use_ip), train["family"])
    pred = rf.predict(feats(test, use_ip))
    cost = np.array([item_cost(f, F2D[p]) for f, p in zip(test["family"], pred)])
    fam = test["family"].values
    per_fam = {f: cost[fam == f].mean() for f in sorted(set(fam))}
    return {"balanced_mean_cost": round(np.mean(list(per_fam.values())), 3),
            **{f"cost_{f}": round(v, 2) for f, v in per_fam.items()}}

pool = pd.concat([dev, test], ignore_index=True)
rand_train, rand_test = train_test_split(pool, test_size=0.3, stratify=pool["family"],
                                         random_state=42)

rows = {
    "masked IPs, time split (our setup)": run(dev, test, False),
    "with IPs, time split": run(dev, test, True),
    "masked IPs, random split (naive)": run(rand_train, rand_test, False),
    "with IPs, random split (naive)": run(rand_train, rand_test, True),
}
pd.set_option("display.width", 220)
pd.set_option("display.max_columns", None)
print(pd.DataFrame(rows).T)