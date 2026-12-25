"""Quick self-check: loads the app on your real files and calls every endpoint.

Run from the project root:   python webapp/check_api.py
It prints one line per check, so you can see what is wrong before opening the browser.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient  # noqa: E402
from webapp.api import app  # noqa: E402

c = TestClient(app)
ok = True


def check(name, cond, detail=""):
    global ok
    ok = ok and bool(cond)
    print(("OK    " if cond else "FAIL  ") + name + (f"  {detail}" if detail else ""))


meta = c.get("/api/meta").json()
check("agents found", len(meta["agents"]) >= 5, [(a["agent"], a["answered"]) for a in meta["agents"]])
check("traffic mixes", len(meta["mixes"]) >= 2, [m["id"] for m in meta["mixes"]])
board = c.post("/api/scoreboard", json={"mix": meta["mixes"][0]["id"]})
check("scoreboard", board.status_code == 200, f"{board.json()['n_cards']} alerts" if board.status_code == 200 else board.text)
ids = c.get("/api/cards").json()["ids"]
check("alerts listed", len(ids) > 0, f"{len(ids)} alerts")
card = c.get(f"/api/card/{ids[0]}")
check("one alert", card.status_code == 200)
if card.status_code == 200:
    live = c.post("/api/triage", json={"features": card.json()["features"]})
    check("live triage", live.status_code == 200)
for a in [x["agent"] for x in meta["agents"] if x["kind"] != "baseline"][:2]:
    check(f"failures for {a}", c.get("/api/failures", params={"agent": a}).status_code == 200)
    check(f"breakdown for {a}", c.get("/api/breakdown", params={"agent": a}).status_code == 200)
check("agent guide", c.get("/api/agents").status_code == 200)
check("findings", c.get("/api/findings").status_code == 200)
print("\nAll checks passed." if ok else "\nSome checks failed. Read the FAIL lines above.")
