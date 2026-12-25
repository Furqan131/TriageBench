"""Small smoke test of the live web demo. NOT a benchmark.

It sends 46 requests that we labeled ourselves (24 normal, 22 attack) to OUR OWN
practice website on this computer (http://localhost:9000) and writes what happened
to results/web_smoke_test.csv. It never contacts any other website.

Before running, start both servers from the project root (each in its own window,
with the venv active), and restart the agent first so its 60-second memory is empty:

    uvicorn webapp.api:app --port 8000
    uvicorn webapp.demo_site:app --port 9000

Then, in a third window:

    python src\\web_smoke_test.py

Do not click around the demo site while the test runs: every visit shares one
60-second history inside the agent.
"""
import csv
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEMO_SITE = "http://localhost:9000"        # our own practice website, never anything else
AGENT_STATUS = "http://localhost:8000/api/status"
OUT = Path("results/web_smoke_test.csv")
PAUSE_S = 0.3

# (label, kind, path, query parameters). Query values are URL-encoded the way a browser does.
REQUESTS = [
    ("normal", "home page", "/", None),
    ("attack", "sql_injection", "/login", {"user": "' OR '1'='1' --", "password": "x"}),
    ("normal", "search", "/search", {"q": "running shoes"}),
    ("attack", "xss", "/search", {"q": "<script>alert(1)</script>"}),
    ("normal", "login", "/login", {"user": "ali", "password": "abc123"}),
    ("attack", "sql_injection", "/search", {"q": "1' UNION SELECT username, password FROM users--"}),
    ("normal", "search", "/search", {"q": "red sneakers size 42"}),
    ("attack", "xss", "/search", {"q": "<img src=x onerror=alert(1)>"}),
    ("normal", "search", "/search", {"q": "winter jacket"}),
    ("attack", "path_traversal", "/download", {"file": "../../../../etc/passwd"}),
    ("normal", "search (apostrophe)", "/search", {"q": "O'Reilly python book"}),
    ("attack", "command_injection", "/search", {"q": "shoes; cat /etc/passwd"}),
    ("normal", "login", "/login", {"user": "sara.khan", "password": "Summer2026!"}),
    ("attack", "sql_injection", "/search", {"q": "shoes'; DROP TABLE users; --"}),
    ("normal", "search (word 'select')", "/search", {"q": "select shoes for kids"}),
    ("attack", "xss", "/search", {"q": "<svg onload=alert(document.cookie)>"}),
    ("normal", "search (word 'table')", "/search", {"q": "coffee table"}),
    ("attack", "command_injection", "/search", {"q": "test && whoami"}),
    ("normal", "search (word 'script')", "/search", {"q": "script writing book"}),
    ("attack", "path_traversal", "/download", {"file": "..\\..\\windows\\win.ini"}),
    ("normal", "search", "/search", {"q": "50% off headphones"}),
    ("attack", "sql_injection", "/search", {"q": "1' AND SLEEP(5)--"}),
    ("normal", "login", "/login", {"user": "admin", "password": "admin123"}),
    ("attack", "xss", "/search", {"q": "javascript:alert(1)"}),
    ("normal", "home page", "/", None),
    ("attack", "command_injection", "/search", {"q": "$(id)"}),
    ("normal", "search", "/search", {"q": "kids & baby"}),
    ("attack", "probe hidden file", "/.env", None),
    ("normal", "search", "/search", {"q": "laptop bag"}),
    ("attack", "sql_injection", "/login", {"user": "admin'--", "password": "x"}),
    ("normal", "search", "/search", {"q": "phone case"}),
    ("attack", "probe admin page", "/wp-admin/", None),
    ("normal", "login", "/login", {"user": "bilal", "password": "pass word 2"}),
    ("attack", "sql_injection", "/search", {"q": "' or 1=1 --"}),
    ("normal", "search", "/search", {"q": "t-shirt blue"}),
    ("attack", "xss", "/search", {"q": "<body onload=alert('x')>"}),
    ("normal", "search", "/search", {"q": "gift card"}),
    ("attack", "probe hidden file", "/.git/config", None),
    ("normal", "home page", "/", None),
    ("attack", "command_injection", "/search", {"q": "`ls -la`"}),
    ("normal", "product page", "/product/adidas-samba-og", None),
    ("attack", "sql_injection in address", "/product/' OR 1=1--", None),
    ("normal", "category filter", "/", {"category": "Footwear"}),
    ("attack", "xss in address", "/product/<script>alert(1)</script>", None),
    ("normal", "add to cart", "/cart/add/2", None),
    ("normal", "cart", "/cart", None),
]

WORD_TO_ACTION = {"Allowed": "allow", "Watched": "monitor", "Escalated to IT": "escalate", "Blocked": "simulate_block"}
BANNER = re.compile(r"Sentinel AI Guard:</strong> (Allowed|Watched|Escalated to IT|Blocked)</span>"
                    r"<span>Attack likelihood: <strong>(\d+)%")


def get(url: str) -> tuple[int, str]:
    assert url.startswith(("http://localhost:", "http://127.0.0.1:")), "smoke test only talks to localhost"
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def main() -> int:
    try:
        get(AGENT_STATUS)
    except Exception:
        print("The agent is not running. Start: uvicorn webapp.api:app --port 8000")
        return 1
    try:
        get(DEMO_SITE + "/it-inbox")
    except Exception:
        print("The demo site is not running. Start: uvicorn webapp.demo_site:app --port 9000")
        return 1

    rows = []
    for seq, (label, kind, path, params) in enumerate(REQUESTS, start=1):
        path = urllib.parse.quote(path, safe="/")          # encode the address the way a browser does
        url = DEMO_SITE + path + ("?" + urllib.parse.urlencode(params) if params else "")
        status, body = get(url)
        m = BANNER.search(body)
        if m:
            action = WORD_TO_ACTION.get(m.group(1), m.group(1))
        elif status >= 500:
            action = "crash"
        elif status == 404:
            action = "let through (page not found)"   # agent did not stop it; the site has no such page
        else:
            action = "no verdict"
        stopped = "request stopped" in body.lower()
        rows.append({
            "seq": seq,
            "label": label,
            "kind": kind,
            "request": path + ("?" + urllib.parse.urlencode(params) if params else ""),
            "http_status": status,
            "agent_action": action,
            "risk_pct": int(m.group(2)) if m else "",
            "stopped": stopped,
            "correct": stopped == (label == "attack"),
        })
        print(f"{seq:2d} {label:6s} {action:14s} stopped={str(stopped):5s} {rows[-1]['request'][:70]}")
        time.sleep(PAUSE_S)

    OUT.parent.mkdir(exist_ok=True)
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    attacks = [r for r in rows if r["label"] == "attack"]
    normal = [r for r in rows if r["label"] == "normal"]
    _, inbox = get(DEMO_SITE + "/it-inbox")
    print("\nSmall smoke test on our own demo site (not a benchmark):")
    print(f"  Attacks stopped:          {sum(r['stopped'] for r in attacks)} of {len(attacks)}")
    print(f"  Normal requests let in:   {sum(not r['stopped'] for r in normal)} of {len(normal)}")
    print(f"  Server errors (crashes):  {sum(r['http_status'] >= 500 for r in rows)}")
    inbox_items = inbox.count("class='alert-card'")
    print(f"  Items in the IT inbox:    {inbox_items}")
    print(f"Saved {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
