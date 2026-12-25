import json
import numpy as np
import pandas as pd
import llm_agent as L

cards = pd.read_parquet("data/cards/cards_test.parquet")
labels = pd.read_parquet("data/cards/labels_test.parquet")
df = cards.merge(labels, on="card_id")
sample = pd.concat([g.sample(6, random_state=1) for _, g in df.groupby("family")])   # 30 cards
REPEATS = 3


def parse(text):
    text = text.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        return L.Output.model_validate(json.loads(text)).decision
    except Exception:
        return "invalid"


rows, quota_errors = [], 0
for i, (_, c) in enumerate(sample.iterrows(), 1):
    runs = [L.decide(c)["decision"]]                  # run 1: the saved answer
    for _ in range(REPEATS):                          # runs 2 to 4: fresh calls, no cache
        try:
            runs.append(parse(L.call_model(L.card_to_text(c))["text"]))
        except Exception as e:
            runs.append("error")
            if getattr(e, "code", None) == 429:
                quota_errors += 1
    rows.append({"card_id": c["card_id"], "family": c["family"], "runs": runs,
                 "same_all_runs": len(set(runs)) == 1})
    print(f"{i}/{len(sample)} {c['card_id']} {c['family']}: {runs}", flush=True)
    if quota_errors >= 3:
        print("Stopping: repeated quota errors. Rerun later.")
        break

res = pd.DataFrame(rows)
res["runs"] = res["runs"].astype(str)
res.to_csv("results/consistency_check.csv", index=False)
print(f"\nCards with identical decisions in all {REPEATS + 1} runs: "
      f"{res['same_all_runs'].mean():.1%} ({res['same_all_runs'].sum()} of {len(res)})")
print(res.groupby("family")["same_all_runs"].mean().round(3))
print("\nCards whose decision changed:")
print(res[~res["same_all_runs"]][["card_id", "family", "runs"]].to_string(index=False))