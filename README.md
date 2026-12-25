# TriageBench (Sentinel AI)

A small benchmark of security-alert triage agents on public network-flow data
(CIC-IDS2017). Agents see an anonymized "alert card" and choose one of
allow / monitor / escalate / simulate_block. Decisions are scored with a cost matrix
(missing a real attack costs far more than a false alarm). Blocking is only simulated.

Agents: always-allow, always-escalate, rule-based, Random Forest, LLM (Gemini, zero-shot
with analyst guidance), LLM few-shot (same prompt plus ten labeled examples), and Sentinel
(Random Forest + rule evidence, disagreements go to a human).

## Main result (500 test cards, 100 per family)
Sentinel has the lowest (best) cost on all three traffic mixes. On the natural mix its
95% range overlaps with the Random Forest (and also with the rules and the few-shot LLM),
and on the 95%-benign mix it overlaps with the forest, so the lead there is not certain.
On the balanced set, Sentinel 0.043, forest 0.348 and rules 2.103 are clearly separated;
the few-shot LLM (0.183) sits between Sentinel and the forest and overlaps both.
Full numbers: `results/final_comparison.csv` (made by `src/final_comparison.py`).

The ten few-shot examples come from the same capture sessions as the test cards, so the
few-shot LLM's score is probably optimistic.

## Setup (Windows, Python 3.11+)
```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env      # then put your GEMINI_API_KEY in .env (never in .env.example)
```

## Data (not included in the repo)
Download `GeneratedLabelledFlows.zip` from the University of New Brunswick CIC-IDS2017
page and unzip it to `data/raw/GeneratedLabelledFlows/`. See `docs/data.md` for the
citation and license.

## Run order
```
python src\data_prep.py                  # clean, map 15 labels to 5 families
python src\splits.py                     # time-based dev/test split per attack type
python src\cards.py                      # anonymized alert cards + 60s context features
python src\baselines.py                  # always-allow, always-escalate, rules, Random Forest
python src\sentinel.py                   # Sentinel reference agent
python src\llm_agent.py dev 100 1        # LLM on dev (needs API key; answers are cached)
python src\llm_agent.py test 500 1       # LLM on test; rerun if the daily quota stops it
python src\llm_variants.py few_shot test 500   # few-shot LLM (cached the same way)
python src\final_comparison.py           # final table with 95% bootstrap intervals
python src\cost_matrix_sensitivity.py    # changed cost table
python src\unseen_attack.py              # unseen attack type (web attacks held out of training)
python src\sentinel_unseen_attack.py     # the same check for Sentinel
python src\ip_leakage_check.py           # IP leakage and random-split inflation
python src\cross_dataset_check.py        # second dataset (CSE-CIC-IDS2018)
python src\consistency_check.py          # repeat-run consistency of the LLM
python src\calibration_check.py          # LLM confidence check
python src\agent_timing.py               # speed per agent
streamlit run src\dashboard.py           # dashboard
```
LLM answers are cached in `results/llm_cache`; if you keep that folder, reruns cost
nothing. If you start from scratch, you need an API key and some daily quota.

## Live web demo
See `webapp/README_webapp.md`. `python src\web_smoke_test.py` sends 46 requests that we
labeled ourselves to our own practice site on localhost and saves
`results/web_smoke_test.csv`. It is a small smoke test, not a benchmark.
In the demo store's IT inbox, "Explain with Gemini" asks Gemini for a plain-English explanation
of a stopped request (display only; it does not change the decision, and it may be wrong).

## Rules we followed
- No IPs or timestamps on the alert cards; the prompt and thresholds were tuned on dev only.
- Test set used once per agent; the LLM prompt (v2) was frozen before the test run.
- Confidence intervals are bootstrap intervals with fixed seeds.

## Limitations
Public lab data, one capture session per attack type, minute-resolution timestamps,
small samples (100 test cards per family), simulated blocking, and labels not
independently audited (Liu et al., 2022 found many errors in how CIC-IDS-2017 was built and labeled).
The live web demo is not benchmarked. Its model was trained on 120 hand-written example
requests and had learned a shortcut (a repeat visitor = attack), so its ML part now judges only
the request text and request rate is left to a separate rule. Not for use on real networks.

## References
- I. Sharafaldin, A. Habibi Lashkari and A. A. Ghorbani, "Toward Generating a New Intrusion
  Detection Dataset and Intrusion Traffic Characterization," ICISSP 2018, pp. 108-116,
  doi: 10.5220/0006639801080116.
- L. Liu, G. Engelen, T. Lynar, D. Essam and W. Joosen, "Error Prevalence in NIDS datasets:
  A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018," 2022 IEEE Conference on Communications
  and Network Security (CNS), pp. 254-262, doi: 10.1109/CNS56114.2022.9947235.
- "A Realistic Cyber Defense Dataset (CSE-CIC-IDS2018)," registry.opendata.aws/cse-cic-ids2018,
  accessed 6 Dec 2026.
