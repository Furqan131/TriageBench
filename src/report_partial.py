import json, hashlib
import numpy as np
import pandas as pd
from pathlib import Path
from scoring import item_cost
import llm_agent as L          # only used to read the saved answers, makes no API calls

pd.set_option("display.width", 250)
pd.set_option("display.max_columns", None)

cards = pd.read_parquet("data/cards/cards_test.parquet")
labels = pd.read_parquet("data/cards/labels_test.parquet")

# 1. Read the LLM's saved answers straight from the cache
rows = []
for _, c in cards.iterrows():
    prompt = L.card_to_text(c)
    key = hashlib.sha256(f"{L.MODEL}|{L.PROMPT_VERSION}|{L.SYSTEM}|{prompt}".encode()).hexdigest()
    if key not in L.cache:
        continue
    text = L.cache[key]["text"].strip()
    text = text.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        decision = L.Output.model_validate(json.loads(text)).decision
    except Exception:
        decision = "invalid"
    rows.append({"card_id": c["card_id"], "decision": decision})

llm = pd.DataFrame(rows)
ids = set(llm["card_id"])
print(f"LLM answered {len(ids)} of {len(cards)} test cards. Scoring everything on those cards.\n")

# 2. All agents, restricted to the same cards
agents = {"llm_v2": llm}
for name in ["always_allow", "always_escalate", "rules", "random_forest"]:
    d = pd.read_parquet(f"results/decisions_{name}_test.parquet")
    agents[name] = d[d["card_id"].isin(ids)]

lab = labels[labels["card_id"].isin(ids)]
print("Cards per family:\n", lab["family"].value_counts().to_string(), "\n")

# 3. Weighting mixes
natural = pd.read_parquet("data/clean/test.parquet", columns=["family"])["family"].value_counts(normalize=True)
MIXES = {
    "balanced": {f: 0.2 for f in natural.index},
    "natural": natural.to_dict(),
    "soc_95pct_benign": {"benign": 0.95, "port_scan": 0.02, "brute_force": 0.01,
                         "dos": 0.015, "web_attack": 0.005},
}

# 4. Score with bootstrap confidence intervals (resampling inside each family)
rng = np.random.default_rng(0)
out = []
for name, dec in agents.items():
    df = lab.merge(dec, on="card_id")
    df["cost"] = [item_cost(f, d) for f, d in zip(df["family"], df["decision"])]
    by_fam = {f: g["cost"].values for f, g in df.groupby("family")}
    row = {"agent": name}
    for mix, w in MIXES.items():
        point = sum(w[f] * by_fam[f].mean() for f in by_fam)
        boots = [sum(w[f] * rng.choice(by_fam[f], len(by_fam[f])).mean() for f in by_fam)
                 for _ in range(1000)]
        lo, hi = np.percentile(boots, [2.5, 97.5])
        row[mix] = f"{point:.3f} ({lo:.3f}-{hi:.3f})"
    for f, v in by_fam.items():
        row[f"cost_{f}"] = round(v.mean(), 2)
    out.append(row)

print(pd.DataFrame(out).set_index("agent"))