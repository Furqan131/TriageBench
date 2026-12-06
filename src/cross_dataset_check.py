import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from scoring import item_cost

FLOW = ["Protocol", "Destination Port", "Flow Duration", "Total Fwd Packets",
        "Total Backward Packets", "Total Length of Fwd Packets",
        "Total Length of Bwd Packets", "Flow Bytes/s", "Flow Packets/s",
        "SYN Flag Count", "ACK Flag Count", "RST Flag Count", "FIN Flag Count",
        "PSH Flag Count"]
MAP2018 = {"Protocol": "Protocol", "Dst Port": "Destination Port",
           "Flow Duration": "Flow Duration", "Tot Fwd Pkts": "Total Fwd Packets",
           "Tot Bwd Pkts": "Total Backward Packets",
           "TotLen Fwd Pkts": "Total Length of Fwd Packets",
           "TotLen Bwd Pkts": "Total Length of Bwd Packets",
           "Flow Byts/s": "Flow Bytes/s", "Flow Pkts/s": "Flow Packets/s",
           "SYN Flag Cnt": "SYN Flag Count", "ACK Flag Cnt": "ACK Flag Count",
           "RST Flag Cnt": "RST Flag Count", "FIN Flag Cnt": "FIN Flag Count",
           "PSH Flag Cnt": "PSH Flag Count"}
F2D = {"benign": "allow", "port_scan": "monitor", "brute_force": "escalate",
       "dos": "simulate_block", "web_attack": "escalate"}
SHARED = ["benign", "brute_force", "dos", "web_attack"]   # families present in both datasets


def family_2018(label):
    l = str(label).lower().replace(" ", "")
    if l == "benign": return "benign"
    if "ftp-bruteforce" in l or "ssh-bruteforce" in l: return "brute_force"
    if l.startswith("dos") or l.startswith("ddos"): return "dos"
    if l.startswith("bruteforce-"): return "web_attack"      # Brute Force -Web / -XSS
    return None                                              # infiltration, bot, SQL injection...


def sample(df, per, seed=42):
    return pd.concat([g.sample(min(per, len(g)), random_state=seed)
                      for _, g in df.groupby("family")], ignore_index=True)


# ---- load the 2018 files ----
files = sorted(Path("data/raw2018").glob("*.csv"))
if not files:
    raise SystemExit("Put the 2018 CSV files in data/raw2018/ first.")
parts = []
for f in files:
    raw_cols = pd.read_csv(f, nrows=0).columns
    stripped = {c: c.strip() for c in raw_cols}
    missing = [c for c in MAP2018 if c not in stripped.values()]
    if missing:
        print("Columns in", f.name, ":", list(stripped.values()))
        raise SystemExit(f"Missing 2018 columns {missing}. Send me this list and I will fix the mapping.")
    use = [c for c in raw_cols if stripped[c] in list(MAP2018) + ["Label"]]
    df = pd.read_csv(f, usecols=use, low_memory=False)
    df.columns = df.columns.str.strip()
    df["family"] = df["Label"].map(family_2018)
    df = df[df["family"].notna()]
    num = list(MAP2018)
    df[num] = df[num].apply(pd.to_numeric, errors="coerce")        # drops repeated header rows
    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=num)
    df = df.rename(columns=MAP2018)[FLOW + ["family"]]
    parts.append(sample(df, 20000))
    print(f.name, df["family"].value_counts().to_dict())
d2018 = sample(pd.concat(parts, ignore_index=True), 300)
print("\n2018 test cards per family:", d2018["family"].value_counts().to_dict())

# ---- 2017: train on dev, test on its own test set ----
dev = sample(pd.read_parquet("data/clean/dev.parquet", columns=FLOW + ["family"]), 3000)
t2017 = sample(pd.read_parquet("data/clean/test.parquet", columns=FLOW + ["family"]), 1000)
rf = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=42, n_jobs=-1)
rf.fit(dev[FLOW], dev["family"])


def per_family_cost(df, decisions):
    cost = np.array([item_cost(f, d) for f, d in zip(df["family"], decisions)])
    fam = df["family"].values
    return {f: cost[fam == f].mean() for f in SHARED if f in set(fam)}


results, rf_pred = {}, {}
for name, df in [("2017 test (same dataset)", t2017), ("2018 (other dataset)", d2018)]:
    df = df[df["family"].isin(SHARED)]
    pred = rf.predict(df[FLOW])
    rf_pred[name] = (df["family"].values, pred)
    results[name] = {
        "random_forest": per_family_cost(df, [F2D[p] for p in pred]),
        "always_allow": per_family_cost(df, ["allow"] * len(df)),
        "always_escalate": per_family_cost(df, ["escalate"] * len(df)),
    }

pd.set_option("display.width", 200)
print("\nBalanced mean cost over the shared families (lower is better):")
print(pd.DataFrame({ds: {a: round(np.mean(list(v.values())), 3) for a, v in r.items()}
                    for ds, r in results.items()}))
print("\nRandom Forest cost per family:")
print(pd.DataFrame({ds: {f: round(c, 2) for f, c in r["random_forest"].items()}
                    for ds, r in results.items()}))
true, pred = rf_pred["2018 (other dataset)"]
print("\n2018: true family (rows) vs Random Forest prediction (columns):")
print(pd.crosstab(pd.Series(true, name="true"), pd.Series(pred, name="predicted")))