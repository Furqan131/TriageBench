import numpy as np
import pandas as pd
from scoring import ACCEPTABLE

pd.set_option("display.width", 200)
pd.set_option("display.max_columns", None)

dec = pd.read_parquet("results/decisions_llm_test.parquet")
lab = pd.read_parquet("data/cards/labels_test.parquet")
df = lab.merge(dec, on="card_id")
df = df[df["decision"].isin(["allow", "monitor", "escalate", "simulate_block"])].copy()
df["acceptable"] = [d in ACCEPTABLE[f] for f, d in zip(df["family"], df["decision"])]

bins = [0, 0.7, 0.8, 0.9, 0.95, 1.0001]
names = ["<0.70", "0.70-0.79", "0.80-0.89", "0.90-0.94", "0.95-1.00"]
df["confidence_bin"] = pd.cut(df["confidence"], bins=bins, labels=names, right=False)
table = df.groupby("confidence_bin", observed=True).agg(
    cards=("acceptable", "size"),
    mean_confidence=("confidence", "mean"),
    fraction_acceptable=("acceptable", "mean")).round(3)
print("Is the LLM's stated confidence matched by how often its decision is acceptable?")
print(table)

total = len(df)
ece = sum(r.cards / total * abs(r.mean_confidence - r.fraction_acceptable)
          for r in table.itertuples())
print(f"\nExpected calibration error: {ece:.3f}  (0 would be perfectly calibrated)")
print(f"Overall mean confidence {df['confidence'].mean():.3f} "
      f"vs overall acceptable rate {df['acceptable'].mean():.3f}")

print("\nBy true family: mean confidence and acceptable rate")
print(df.groupby("family").agg(mean_confidence=("confidence", "mean"),
                               acceptable=("acceptable", "mean")).round(3))
wrong_hi = df[(~df["acceptable"]) & (df["confidence"] >= 0.9)]
print(f"\nWrong decisions made with confidence >= 0.90: {len(wrong_hi)} of {len(df)}")
print(wrong_hi["family"].value_counts().to_string())
table.to_csv("results/calibration_check.csv")