# TriageBench (Sentinel AI)

A small benchmark of security-alert triage agents on public network-flow data
(CIC-IDS2017). Agents see an anonymized "alert card" and choose one of
allow / monitor / escalate / simulate_block. Decisions are scored with a cost matrix
(missing a real attack costs far more than a false alarm). Blocking is only simulated.

Agents: always-allow, always-escalate, rule-based, Random Forest, LLM (Gemini, zero-shot
with analyst guidance), and Sentinel (Random Forest + rule evidence, disagreements go
to a human).

## Setup (Windows, Python 3.11+)
```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env      # then put your GEMINI_API_KEY in .env
```

## Data (not included in the repo)
Download `GeneratedLabelledFlows.zip` from the University of New Brunswick CIC-IDS2017
page and unzip it to `data/raw/GeneratedLabelledFlows/`. See `docs/DATA.md` for the
citation and license.

## Run order
```
python src\data_prep.py          # clean, map 15 labels to 5 families
python src\splits.py             # time-based dev/test split per attack type
python src\cards.py              # anonymized alert cards + 60s context features
python src\baselines.py          # always-allow, always-escalate, rules, Random Forest
python src\sentinel.py           # Sentinel reference agent
python src\llm_agent.py dev 100 1     # LLM on dev (needs API key; answers are cached)
python src\llm_agent.py test 500 1    # LLM on test; rerun if the daily quota stops it
python src\report_partial.py     # final comparison table with confidence intervals
python src\e4_costs.py           # E4: different cost matrices
python src\e7_ip_leakage.py      # E7: IP leakage and random-split inflation
python src\unseen_attack.py      # E2: web attacks held out of training
streamlit run src\dashboard.py   # dashboard
```
LLM answers are cached in `results/llm_cache`; if you keep that folder, reruns cost
nothing. If you start from scratch, you need an API key and some daily quota.

## Rules we followed
- No IPs or timestamps on the alert cards; the prompt and thresholds were tuned on dev only.
- Test set used once per agent; the LLM prompt (v2) was frozen before the test run.
- Confidence intervals are bootstrap intervals with fixed seeds.

## Limitations
Public lab data, one capture session per attack type, minute-resolution timestamps,
small samples (about 60 test cards per family for the LLM), simulated blocking, and
labels not independently audited (see `docs/`). Not for use on real networks.