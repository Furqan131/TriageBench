# Sentinel AI · Real-Time TriageBench (web app)

A FastAPI service (`webapp/api.py`) with a dark console front end (`webapp/static/`), plus a
small demo store, "The Catcher" (`webapp/demo_site.py`), that the agent protects. Blocking is only
simulated (dry run).

## Run it

From the project root (the folder that contains `src`, `data` and `results`), with the venv active
(`.venv\Scripts\activate`, the prompt must start with `(.venv)`):

```
pip install -r webapp\requirements.txt
python webapp\check_api.py                     # optional: checks your files first
uvicorn webapp.api:app --port 8000             # console + agent, open http://localhost:8000
uvicorn webapp.demo_site:app --port 9000       # demo store, open http://localhost:9000
```

Run the two `uvicorn` commands in two separate windows. If port 8000 is busy, use another port
for the console, but the demo store expects the agent on port 8000.

## The four views

| View | Address | What it shows |
| --- | --- | --- |
| Live Web Triage | `#protect` | Send a request line (or press a ready-made example) and see the agent's decision: rule match, ML score, requests from that IP in the last 60 seconds, and the final risk. Serious ones also go to the "High-Severity Escalations" list. The bottom panel shows the live log stream from `results/live_alerts.jsonl`. |
| Alert Inspector | `#desk` | Pick a real test alert (filter by family), see its 17 numbers, edit them, and watch the rules, the Random Forest and Sentinel decide live next to the saved LLM answers. "Reveal Ground Truth" shows the true family. |
| Benchmark Results | `#results` | Ranking by mean penalty with 95% bootstrap intervals, a traffic-mix switch (real-world, 95% benign, balanced), and the penalty per attack family. |
| Failure Analysis | `#failures` | What one agent decided for each family, and its most expensive mistakes. |

The sidebar has a light/dark switch and an "Export PDF" button (uses the browser's print dialog).

## LLM use and quota

The app reads saved results and calls Gemini only in two places: in Live Web Triage when the box
"Escalate borderline scores (0.25-0.80) to Gemini" is ticked (**off by default**), and when someone
clicks "Explain with Gemini" on an item in the demo store's IT inbox. The store's own checks never
use the LLM. The free tier allows about 500 requests a day and resets
around 1 PM PKT. Check before presenting with `python src\check_quota.py` (this uses one request).

## Demo store (port 9000)

A small shop with products, category filters, search, a cart and a login page. Every page
except the IT inbox is checked by the agent; the bar at the top shows its verdict (Allowed,
Watched, Escalated to IT or Blocked) and the attack likelihood. Escalated and blocked visits are
stopped and listed at `http://localhost:9000/it-inbox`, with the text that triggered the stop.
Each inbox item has an "Explain with Gemini" button: one click asks Gemini (1 request) for a short
plain-English explanation; the answer is kept, so the same request is never paid for twice. Gemini
only writes the explanation, it never changes the agent's decision, and the page says so. Without a
key or quota, a built-in explanation for that attack type is shown and labeled as such. Browse normally first, then try
`' OR '1'='1' --` in the login box or `<script>alert(1)</script>` in the search box.
**Test attacks only on this site, never on a real website.**

The site does not pass a visitor IP, so all visits share one 60-second history in the agent.
If there are 15 or more visits in one minute, pages show "Watched" (let in, but watched).
Restart the agent (port 8000) just before a demo.

Smoke test: `python src\web_smoke_test.py` sends 46 requests that we labeled ourselves to this
site and saves `results/web_smoke_test.csv`. It is a small smoke test, not a benchmark.

## Live log stream

`python -m src.watch_web_log` follows `logs/access.log` (one `IP METHOD /path STATUS` line or
one JSON object per line) and appends each decision to `results/live_alerts.jsonl`, which the
Live Web Triage view shows.

## What it reads

- `data/cards/cards_dev.parquet`, `labels_dev.parquet`: trains the Random Forest at start-up.
- `data/cards/cards_test.parquet`, `labels_test.parquet`: the 500 test alerts.
- `data/clean/test.parquet`: the real-world traffic mix (one column is read).
- `results/decisions_<agent>_test.parquet`: saved answers of every agent.
- `src/scoring.py`: the cost table, so the app and the scripts always agree.
- `src/web_triage.py` and `models/web_triage_model.pkl`: the web request agent. The model is a
  small logistic regression trained on 120 hand-written example requests (24 different
  templates, see `_sample_training_data()` in `src/web_triage.py`). It is not benchmarked.
  In those examples normal requests never came twice from the same IP, so the model learned
  "repeat visitor = attack". The agent therefore gives the model only the request text; the
  request rate is used by a separate rule (15+ requests a minute: watch; 40+, or 25+ with many
  errors: higher risk). The model file itself was not changed.

## Troubleshooting

- **"Missing ... Run the pipeline scripts first"**: a data file is not where the list above says.
- **"Service unavailable" in the console**: the agent is not running. Start it and reload.
- **Store bar says "Not checked ... agent is offline" on every page**: the agent on port 8000 is
  not running, so the store works unprotected.
- **An agent is missing from the results**: its `decisions_<agent>_test.parquet` file is not in `results`.
