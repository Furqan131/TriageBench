import pandas as pd

pd.set_option("display.width", 220)
pd.set_option("display.max_colwidth", 140)
pd.set_option("display.max_columns", None)

dec = pd.read_parquet("results/decisions_llm_dev.parquet")
lab = pd.read_parquet("data/cards/labels_dev.parquet")
df = lab.merge(dec, on="card_id")

print("Rows (true family down, LLM decision across):")
print(pd.crosstab(df["family"], df["decision"]))

print("\nBy sub-type:")
print(pd.crosstab(df["subtype"], df["decision"]))

print("\nSample reasons:")
for fam, g in df.groupby("family"):
    print(f"\n--- {fam} ---")
    print(g[["decision", "confidence", "reason"]].head(3).to_string(index=False))