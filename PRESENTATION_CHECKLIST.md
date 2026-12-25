# Presentation checklist (TriageBench / Sentinel AI)

## 1. Final table (step 1) - DONE
`python src\final_comparison.py` was run on 20 Dec; its output matches `results/final_comparison.csv`.
Copy report numbers only from that output.

## 2. Web demo smoke test (step 2)

Window 1: `.venv\Scripts\activate` then `uvicorn webapp.api:app --port 8000`
Window 2: `.venv\Scripts\activate` then `uvicorn webapp.demo_site:app --port 9000`
Window 3: `.venv\Scripts\activate` then `python src\web_smoke_test.py`

Start window 1 fresh just before the test, and don't click the demo store while it runs.
Result goes to `results/web_smoke_test.csv` (46 requests we labeled ourselves: 24 normal, 22 attack).
Call it a small smoke test, NOT a benchmark. In our test run it printed:
Attacks stopped 18 of 22, normal requests let in 24 of 24, server errors 0.
The 4 attacks let through: three probes for hidden files (/.env, /wp-admin/, /.git/config) and
one SQL injection without a space (admin'--), which was only "Watched".

## 3. Text for the report and slides (steps 3-5)

**Ranking (report):**
Sentinel has the lowest (best) cost on all three traffic mixes. On the natural mix its 95%
range overlaps with the Random Forest (and also with the rules and the few-shot LLM), and on
the 95%-benign mix it overlaps with the forest, so the lead there is not certain. On the
balanced set, Sentinel 0.043, forest 0.348 and rules 2.103 are clearly separated; the few-shot
LLM (0.183) sits between Sentinel and the forest and overlaps both.

**Ranking (slide):**
- Sentinel: lowest cost on all three mixes
- Natural mix: its range overlaps the forest (and rules, few-shot LLM)
- Balanced set: Sentinel 0.043 · forest 0.348 · rules 2.103 (clearly separated)

**Few-shot caveat (one line):**
The ten few-shot examples come from the same capture sessions as the test cards, so the
few-shot LLM's score is probably optimistic.

**Citation (IEEE style):**
L. Liu, G. Engelen, T. Lynar, D. Essam and W. Joosen, "Error Prevalence in NIDS datasets: A
Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018," in *2022 IEEE Conference on Communications
and Network Security (CNS)*, 2022, pp. 254-262, doi: 10.1109/CNS56114.2022.9947235.

**What the web model was trained on (for the report and viva):**
`models/web_triage_model.pkl` is a logistic regression on character 3-5-grams plus 9 simple
numbers (length; share of special characters, digits and capitals; POST or not; error status;
admin-path hit; requests from the same IP in the last 60 s; share of those that were errors).
It was trained on 120 hand-written example requests from `_sample_training_data()` in
`src/web_triage.py`: 12 normal and 12 attack templates, each used 5 times. It is not from
CIC-IDS2017 and has not been benchmarked.

**The fix we made (say it if asked):**
In those 120 examples, normal requests never came twice from the same IP, but attacks did. So
the model learned a shortcut: "a repeat visitor is an attacker", and the demo blocked normal
shoppers after two pages. We now give the model only the request text (the two "visit history"
numbers are set to 0), and a separate rule watches request rate. The model file was not changed.
This is the same kind of leakage our IP leakage check warns about.

## 4. Before presenting (step 6)

1. `python src\check_quota.py` (uses 1 of about 500 free requests a day; resets around 1 PM PKT).
   "Worked: ok" means quota is fine.
2. Keep "Escalate borderline scores to Gemini" unticked in the console (off by default).
3. Restart the agent (window 1) right before the demo. It remembers visits for 60 seconds.
4. Record a backup video: Windows 11 Snipping Tool in Record mode, or Xbox Game Bar
   (Win+Alt+R) while the browser window is in front.

**Demo order (about 2-3 minutes):**
1. Open http://localhost:9000: the bar says "Allowed".
2. Open a product, add it to the cart, open the cart: all "Allowed".
3. Search "polo": "Allowed".
4. Login box: `' OR '1'='1' --` -> "Request Stopped", Blocked.
5. Search box: `<script>alert(1)</script>` -> "Request Stopped", Blocked.
6. Open "IT Inbox": both attacks are listed with their type (sql_injection, xss) and the matched text.
7. Click "Explain with Gemini" on the SQL injection item: a short plain-English explanation appears
   (1 Gemini request). Try this once tonight before recording; if it shows "Built-in explanation",
   Gemini did not answer, and the note says why (key, quota or internet).
If a page says "Watched" with a low percentage, it is the busy-visitor rule (15+ pages in a
minute); the page is still let in.

## 5. Git check (step 7)

```powershell
git status --short
git ls-files .env .venv data          # must print nothing
git log --all --oneline -- .env .env.example
```
If `.env` is listed by `git ls-files`: `git rm --cached .env` and commit.
If the log shows older versions of `.env.example`, the old key was committed: delete it in
Google AI Studio and make a new one (put the new key only in `.env`).
