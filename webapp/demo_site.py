"""A realistic demo e-commerce website protected by the Sentinel AI triage agent.

Run both servers from the project root in two terminal windows:

    uvicorn webapp.api:app --port 8000          (the triage agent)
    uvicorn webapp.demo_site:app --port 9000    (this demo storefront)

Open http://localhost:9000 to browse, search, add to cart, and log in.
Try attack payloads only on this local demo site:
    - Login user box: ' OR '1'='1' --
    - Search box:     <script>alert(1)</script>
Flagged/blocked visits appear at http://localhost:9000/it-inbox.
"""
import html
import json
import urllib.request
from datetime import datetime

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse

AGENT_URL = "http://localhost:8000/api/webcheck"
EXPLAIN_URL = "http://localhost:8000/api/explain"   # Gemini explanation, only when "Explain" is clicked
SAFE_PREFIXES = ("/it-inbox", "/favicon.ico")   # every other page is checked by the agent
VERDICT = {
    "allow": ("Allowed", "#065f46", "#d1fae5"),
    "monitor": ("Watched", "#92400e", "#fef3c7"),
    "escalate": ("Escalated to IT", "#991b1b", "#fee2e2"),
    "simulate_block": ("Blocked", "#991b1b", "#fee2e2"),
}

app = FastAPI(title="The Catcher — Demo Store")
inbox: list[dict] = []
cart: list[dict] = []
next_item_id = 1

PRODUCTS = [
    {
        "id": 1,
        "slug": "adidas-samba-og",
        "name": "Adidas Samba OG",
        "category": "Footwear",
        "price": 18500,
        "tag": "Bestseller",
        "color": "Cloud White / Core Black",
        "desc": "Low-profile leather upper with suede T-toe overlay and gum rubber outsole.",
        "accent": "#1f2937",
    },
    {
        "id": 2,
        "slug": "nike-air-force-1",
        "name": "Nike Air Force 1 '07",
        "category": "Footwear",
        "price": 21000,
        "tag": "Classic",
        "color": "Triple White",
        "desc": "Crisp stitched leather overlays with encapsulated Air cushioning for daily wear.",
        "accent": "#374151",
    },
    {
        "id": 3,
        "slug": "puma-speedcat-og",
        "name": "Puma Speedcat OG",
        "category": "Footwear",
        "price": 19500,
        "tag": "Trending",
        "color": "Espresso / Cream",
        "desc": "Motorsport-inspired low silhouette crafted in soft suede with a slim rubber sole.",
        "accent": "#78350f",
    },
    {
        "id": 4,
        "slug": "waffle-knit-polo",
        "name": "Waffle-Knit Polo Shirt",
        "category": "Apparel",
        "price": 4500,
        "tag": "New Arrival",
        "color": "Off-White",
        "desc": "Breathable heavyweight cotton waffle knit with an open Johnny collar.",
        "accent": "#9a3412",
    },
    {
        "id": 5,
        "slug": "textured-knit-polo",
        "name": "Structured Knit Polo",
        "category": "Apparel",
        "price": 4800,
        "tag": "New Arrival",
        "color": "Warm Taupe",
        "desc": "Relaxed fit short-sleeve polo featuring ribbed cuffs and hem.",
        "accent": "#57534e",
    },
    {
        "id": 6,
        "slug": "discovery-tester-set",
        "name": "Fragrance Tester Set (5x)",
        "category": "Fragrance",
        "price": 3200,
        "tag": "Limited",
        "color": "5 × 5ml Vials",
        "desc": "Curated lineup of daily woody, citrus, and amber scents in travel atomizers.",
        "accent": "#b45309",
    },
]


def safe_prob(value) -> float:
    """Coerce probability to float so None/missing values never crash formatting."""
    return float(value) if isinstance(value, (int, float)) else 0.0


def ask_agent(text: str):
    """Send the incoming HTTP request string to the local triage agent (LLM off by default)."""
    body = json.dumps({"request": text, "use_llm": False}).encode()
    req = urllib.request.Request(
        AGENT_URL, data=body, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())
    except Exception:
        return None  # Agent offline: keep store running without protection


def ask_explanation(item: dict) -> dict:
    """Ask the agent (port 8000) for a plain-English explanation. Uses 1 Gemini request per new request text."""
    body = json.dumps({
        "request": item["request"], "rule_type": item.get("rule_type", ""), "evidence": item.get("evidence", ""),
    }).encode()
    req = urllib.request.Request(EXPLAIN_URL, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return json.loads(r.read())
    except Exception:
        return {"source": "none", "text": "The agent on port 8000 is not running, so no explanation is available."}


def extract_rule_label(verdict: dict | None) -> str:
    """Safely extract rule label whether the agent returns dicts or plain strings."""
    if not verdict or not verdict.get("rules"):
        return "suspicious request"
    rule = verdict["rules"][0]
    if isinstance(rule, dict):
        # The agent returns each rule hit as {"type": "xss", "evidence": "<script"}.
        label = rule.get("label") or rule.get("type")
    else:
        label = rule
    return str(label) if label else "suspicious request"


def format_pkr(amount: int) -> str:
    return f"PKR {amount:,}"


def layout(title: str, body: str, verdict=None, search_q: str = "") -> HTMLResponse:
    if isinstance(verdict, dict):
        action = verdict.get("action") or "allow"
        label_txt, fg, bg = VERDICT.get(action, ("Unknown", "#374151", "#f3f4f6"))
        prob = safe_prob(verdict.get("p_final"))
        shield_bar = (
            f"<div class='shield-bar' style='background:{bg};color:{fg}'>"
            f"<span><strong>Sentinel AI Guard:</strong> {html.escape(label_txt)}</span>"
            f"<span>Attack likelihood: <strong>{prob:.0%}</strong></span>"
            f"</div>"
        )
    else:
        shield_bar = (
            "<div class='shield-bar offline'>"
            "<span><strong>Sentinel AI Guard:</strong> Not checked (IT inbox page, or the agent is offline)</span>"
            "<span></span>"
            "</div>"
        )

    inbox_badge = f" <span class='badge'>{len(inbox)}</span>" if inbox else ""
    cart_badge = f" ({len(cart)})" if cart else ""

    page_html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} · The Catcher Demo</title>
<style>
  :root {{
    --bg: #faf8f5;
    --surface: #ffffff;
    --ink: #1c1917;
    --muted: #78716c;
    --line: #e7e5e4;
    --accent: #ea580c;
    --accent-soft: #fff7ed;
    --danger: #dc2626;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--ink);
    line-height: 1.5;
  }}
  a {{ color: inherit; text-decoration: none; }}
  .shield-bar {{
    display: flex; justify-content: space-between; align-items: center;
    padding: 7px 24px; font-size: 12.5px; border-bottom: 1px solid rgba(0,0,0,0.06);
  }}
  .shield-bar.offline {{ background: #f3f4f6; color: #4b5563; }}
  header {{
    background: var(--surface);
    border-bottom: 1px solid var(--line);
    position: sticky; top: 0; z-index: 10;
  }}
  .nav-wrap {{
    max-width: 1120px; margin: 0 auto; padding: 14px 24px;
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    flex-wrap: wrap;
  }}
  .brand {{ font-weight: 800; font-size: 19px; letter-spacing: -0.02em; }}
  .brand span {{ color: var(--accent); }}
  .search-form {{ display: flex; flex: 1; max-width: 380px; gap: 6px; }}
  .search-form input {{
    flex: 1; padding: 8px 12px; border: 1px solid var(--line);
    border-radius: 8px; font-size: 14px; background: var(--bg);
  }}
  .nav-links {{ display: flex; align-items: center; gap: 18px; font-size: 14px; font-weight: 500; }}
  .nav-links a:hover {{ color: var(--accent); }}
  .badge {{
    background: var(--danger); color: #fff; font-size: 11px; font-weight: 700;
    padding: 1px 6px; border-radius: 999px; margin-left: 3px;
  }}
  .btn {{
    display: inline-block; padding: 8px 16px; border-radius: 8px; border: none;
    background: var(--ink); color: #fff; font-size: 14px; font-weight: 600;
    cursor: pointer; transition: opacity .15s;
  }}
  .btn:hover {{ opacity: 0.88; }}
  .btn-accent {{ background: var(--accent); }}
  .btn-outline {{
    background: transparent; color: var(--ink); border: 1px solid var(--line);
  }}
  main {{ max-width: 1120px; margin: 0 auto; padding: 28px 24px 64px; }}
  .hero {{
    background: linear-gradient(135deg, #fff7ed 0%, #ffedd5 100%);
    border: 1px solid #fed7aa; border-radius: 16px;
    padding: 36px 32px; margin-bottom: 32px;
    display: flex; justify-content: space-between; align-items: center; gap: 24px;
    flex-wrap: wrap;
  }}
  .hero h1 {{ margin: 0 0 8px; font-size: 32px; letter-spacing: -0.02em; }}
  .hero p {{ margin: 0; color: #57534e; max-width: 520px; }}
  .grid {{
    display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 20px;
  }}
  .card {{
    background: var(--surface); border: 1px solid var(--line); border-radius: 12px;
    overflow: hidden; display: flex; flex-direction: column;
  }}
  .thumb {{
    height: 170px; display: flex; flex-direction: column;
    justify-content: space-between; padding: 14px; color: #fff;
  }}
  .thumb-tag {{
    align-self: flex-start; background: rgba(255,255,255,0.2);
    padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 600;
  }}
  .thumb-cat {{ font-size: 12px; opacity: 0.85; letter-spacing: 0.04em; text-transform: uppercase; }}
  .card-body {{ padding: 16px; display: flex; flex-direction: column; flex: 1; }}
  .card-body h3 {{ margin: 0 0 4px; font-size: 16px; }}
  .muted {{ color: var(--muted); font-size: 13.5px; }}
  .price {{ font-weight: 700; font-size: 15px; margin: 12px 0 14px; }}
  .card-actions {{ margin-top: auto; display: flex; gap: 8px; }}
  .panel {{
    background: var(--surface); border: 1px solid var(--line); border-radius: 12px;
    padding: 28px; max-width: 560px; margin: 16px auto;
  }}
  .field {{ margin-bottom: 14px; }}
  .field label {{ display: block; font-size: 13px; font-weight: 600; margin-bottom: 5px; }}
  .field input {{
    width: 100%; padding: 10px 12px; border: 1px solid var(--line);
    border-radius: 8px; font-size: 14px;
  }}
  .alert-card {{
    background: var(--surface); border: 1px solid var(--line);
    border-left: 4px solid var(--danger); border-radius: 8px;
    padding: 16px 20px; margin-bottom: 12px;
  }}
  .code-pill {{
    display: inline-block; background: #f5f5f4; padding: 3px 8px;
    border-radius: 6px; font-family: ui-monospace, monospace; font-size: 12.5px;
    word-break: break-all;
  }}
  .filters {{ display: flex; gap: 8px; margin-bottom: 20px; flex-wrap: wrap; }}
  footer {{
    border-top: 1px solid var(--line); padding: 20px 24px;
    text-align: center; font-size: 13px; color: var(--muted);
  }}
</style>
</head>
<body>
{shield_bar}
<header>
  <div class="nav-wrap">
    <a href="/" class="brand">THE <span>CATCHER</span></a>
    <form action="/search" method="get" class="search-form">
      <input name="q" value="{html.escape(search_q)}" placeholder="Search sneakers, polos, scents..." />
      <button class="btn btn-accent" type="submit">Search</button>
    </form>
    <nav class="nav-links">
      <a href="/">Shop</a>
      <a href="/cart">Cart{cart_badge}</a>
      <a href="/login">Account</a>
      <a href="/it-inbox">IT Inbox{inbox_badge}</a>
    </nav>
  </div>
</header>
<main>
{body}
</main>
<footer>
  Local Demo Storefront · Protected by Sentinel AI (TriageBench Prototype) · All blocking is simulated.
</footer>
</body>
</html>"""
    return HTMLResponse(page_html)


@app.middleware("http")
async def protect(request: Request, call_next):
    request.state.verdict = None

    if request.url.path.startswith(SAFE_PREFIXES):
        return await call_next(request)

    text = f"{request.method} {request.url.path}" + (
        f"?{request.url.query}" if request.url.query else ""
    )
    verdict = ask_agent(text)
    request.state.verdict = verdict

    if isinstance(verdict, dict) and verdict.get("action") in ("escalate", "simulate_block"):
        global next_item_id
        kind = extract_rule_label(verdict)
        prob = safe_prob(verdict.get("p_final"))
        first_rule = verdict["rules"][0] if verdict.get("rules") and isinstance(verdict["rules"][0], dict) else {}
        inbox.insert(
            0,
            {
                "id": next_item_id,
                "rule_type": str(first_rule.get("type") or first_rule.get("label") or ""),
                "evidence": str(first_rule.get("evidence") or ""),
                "explanation": None,
                "time": datetime.now().strftime("%H:%M:%S"),
                "request": text,
                "kind": kind,
                "action": verdict.get("action") or "escalate",
                "p": prob,
            },
        )
        next_item_id += 1
        blocked_body = f"""
        <div class="panel" style="border-left:4px solid #dc2626">
          <h2 style="margin-top:0;color:#991b1b">Request Stopped by Sentinel AI</h2>
          <p>This request matched a potential attack pattern (<strong>{html.escape(kind)}</strong>),
          so access was blocked and logged for the IT team.</p>
          <p><span class="code-pill">{html.escape(text)}</span></p>
          <div style="display:flex;gap:10px;margin-top:20px">
            <a class="btn" href="/">Back to Store</a>
            <a class="btn btn-outline" href="/it-inbox">View IT Inbox</a>
          </div>
        </div>
        """
        return layout("Request Stopped", blocked_body, verdict)

    return await call_next(request)


def render_product_cards(items: list[dict]) -> str:
    cards = []
    for p in items:
        cards.append(f"""
        <div class="card">
          <a href="/product/{p['slug']}">
            <div class="thumb" style="background:linear-gradient(135deg, {p['accent']}, #1c1917)">
              <span class="thumb-tag">{html.escape(p['tag'])}</span>
              <span class="thumb-cat">{html.escape(p['category'])} · {html.escape(p['color'])}</span>
            </div>
          </a>
          <div class="card-body">
            <h3><a href="/product/{p['slug']}">{html.escape(p['name'])}</a></h3>
            <p class="muted" style="margin:4px 0">{html.escape(p['desc'])}</p>
            <div class="price">{format_pkr(p['price'])}</div>
            <div class="card-actions">
              <a class="btn btn-accent" href="/cart/add/{p['id']}">Add to Cart</a>
              <a class="btn btn-outline" href="/product/{p['slug']}">Details</a>
            </div>
          </div>
        </div>
        """)
    return f"<div class='grid'>{''.join(cards)}</div>"


@app.get("/", response_class=HTMLResponse)
def home(request: Request, category: str = ""):
    items = (
        [p for p in PRODUCTS if p["category"].lower() == category.lower()]
        if category
        else PRODUCTS
    )
    cats = ["All", "Footwear", "Apparel", "Fragrance"]
    filters = "".join(
        f"<a class='btn {'btn-accent' if (category.lower() == c.lower() or (c == 'All' and not category)) else 'btn-outline'}' "
        f"href='/{'' if c == 'All' else f'?category={c}'}'>{c}</a>"
        for c in cats
    )
    body = f"""
    <section class="hero">
      <div>
        <h1>Everyday Streetwear Essentials</h1>
        <p>Browse sneakers, knit polos, and signature scents. Every request to this storefront is screened live by the local Sentinel AI triage agent.</p>
      </div>
      <div style="display:flex;gap:10px">
        <a href="/login" class="btn">Customer Login</a>
        <a href="/it-inbox" class="btn btn-outline">IT Team Inbox</a>
      </div>
    </section>
    <div class="filters">{filters}</div>
    {render_product_cards(items)}
    """
    return layout("Home", body, getattr(request.state, "verdict", None))


@app.get("/search", response_class=HTMLResponse)
def search(request: Request, q: str = ""):
    term = q.strip().lower()
    matches = [
        p
        for p in PRODUCTS
        if term in p["name"].lower()
        or term in p["category"].lower()
        or term in p["desc"].lower()
    ]
    if matches:
        results_html = render_product_cards(matches)
    else:
        results_html = (
            f"<div class='panel' style='text-align:center'>"
            f"<p class='muted'>No products matched <strong>{html.escape(q)}</strong>.</p>"
            f"<a class='btn' href='/'>Browse all products</a></div>"
        )
    body = f"""
    <h2 style="margin-top:0">Search results for "{html.escape(q)}"</h2>
    <p class="muted">{len(matches)} item(s) found</p>
    {results_html}
    """
    return layout("Search", body, getattr(request.state, "verdict", None), search_q=q)


@app.get("/product/{slug}", response_class=HTMLResponse)
def product_detail(request: Request, slug: str):
    p = next((item for item in PRODUCTS if item["slug"] == slug), None)
    if not p:
        return layout(
            "Not Found",
            "<div class='panel'><h2>Product not found</h2><a class='btn' href='/'>Back to shop</a></div>",
            getattr(request.state, "verdict", None),
        )
    body = f"""
    <div class="panel" style="max-width:720px">
      <div class="thumb" style="border-radius:10px;height:220px;margin-bottom:20px;background:linear-gradient(135deg, {p['accent']}, #1c1917)">
        <span class="thumb-tag">{html.escape(p['tag'])}</span>
        <span class="thumb-cat">{html.escape(p['category'])} · {html.escape(p['color'])}</span>
      </div>
      <h1 style="margin:0 0 6px">{html.escape(p['name'])}</h1>
      <div class="price" style="font-size:20px">{format_pkr(p['price'])}</div>
      <p>{html.escape(p['desc'])}</p>
      <div style="display:flex;gap:10px;margin-top:20px">
        <a class="btn btn-accent" href="/cart/add/{p['id']}">Add to Cart</a>
        <a class="btn btn-outline" href="/">Back to Catalog</a>
      </div>
    </div>
    """
    return layout(p["name"], body, getattr(request.state, "verdict", None))


@app.get("/cart/add/{product_id}")
def add_to_cart(product_id: int):
    p = next((item for item in PRODUCTS if item["id"] == product_id), None)
    if p:
        cart.append(p)
    return RedirectResponse("/cart", status_code=303)


@app.get("/cart", response_class=HTMLResponse)
def view_cart(request: Request):
    if not cart:
        body = (
            "<div class='panel' style='text-align:center'>"
            "<h2 style='margin-top:0'>Your cart is empty</h2>"
            "<p class='muted'>Add a pair of sneakers or a knit polo to try out the checkout flow.</p>"
            "<a class='btn btn-accent' href='/'>Continue Shopping</a></div>"
        )
    else:
        total = sum(item["price"] for item in cart)
        rows = "".join(
            f"<div style='display:flex;justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--line)'>"
            f"<span><strong>{html.escape(item['name'])}</strong> <span class='muted'>({html.escape(item['color'])})</span></span>"
            f"<span>{format_pkr(item['price'])}</span></div>"
            for item in cart
        )
        body = f"""
        <div class="panel">
          <h2 style="margin-top:0">Shopping Cart</h2>
          {rows}
          <div style="display:flex;justify-content:space-between;padding:14px 0;font-weight:700;font-size:17px">
            <span>Total</span><span>{format_pkr(total)}</span>
          </div>
          <div style="display:flex;gap:10px;margin-top:10px">
            <a class="btn btn-accent" href="/cart/clear">Place Demo Order</a>
            <a class="btn btn-outline" href="/">Keep Browsing</a>
          </div>
        </div>
        """
    return layout("Cart", body, getattr(request.state, "verdict", None))


@app.get("/cart/clear")
def clear_cart():
    cart.clear()
    return RedirectResponse("/", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login(request: Request, user: str = "", password: str = ""):
    msg = ""
    if user or password:
        msg = (
            "<div style='background:#fef2f2;color:#991b1b;padding:10px 12px;border-radius:8px;"
            "margin-bottom:14px;font-size:13.5px'>Invalid email/username or password. Please try again.</div>"
        )
    body = f"""
    <div class="panel" style="max-width:440px">
      <h2 style="margin-top:0">Customer Sign In</h2>
      <p class="muted" style="margin-top:0">Use your demo account credentials to access orders.</p>
      {msg}
      <form action="/login" method="get">
        <div class="field">
          <label>Username or Email</label>
          <input name="user" value="{html.escape(user)}" placeholder="you@example.com" />
        </div>
        <div class="field">
          <label>Password</label>
          <input name="password" type="password" placeholder="••••••••" />
        </div>
        <button class="btn btn-accent" style="width:100%" type="submit">Sign In</button>
      </form>
      <p class="muted" style="margin-top:18px;font-size:12.5px">
        Demo test tip: try normal text first, then test <span class="code-pill">' OR '1'='1' --</span>
        in the username field or <span class="code-pill">&lt;script&gt;alert(1)&lt;/script&gt;</span> in search.
      </p>
    </div>
    """
    return layout("Sign In", body, getattr(request.state, "verdict", None))


def render_explanation(m: dict) -> str:
    if m.get("evidence"):
        matched = f"<div class='muted' style='margin-top:8px;font-size:12.5px'>Matched text: <span class='code-pill'>{html.escape(m['evidence'])}</span></div>"
    else:
        matched = "<div class='muted' style='margin-top:8px;font-size:12.5px'>No rule matched; the agent's model flagged it.</div>"
    e = m.get("explanation")
    if not e:
        button = (f"<a class='btn btn-outline' style='margin-top:10px;font-size:13px;padding:6px 12px' "
                  f"href='/it-inbox/explain/{m['id']}'>Explain with Gemini</a>")
        return matched + button
    if e.get("source") == "gemini":
        label = "Explanation written by Gemini (it may be wrong; the agent, not Gemini, made the decision)"
    elif e.get("source") == "built-in":
        label = "Built-in explanation (Gemini was not used: " + html.escape(e.get("note", "unavailable")) + ")"
    else:
        label = "No explanation"
    return (matched +
            f"<div style='margin-top:10px;background:#f5f5f4;border-radius:8px;padding:10px 12px;font-size:13.5px'>"
            f"<div class='muted' style='font-size:11.5px;margin-bottom:4px'>{label}</div>"
            f"{html.escape(e.get('text', ''))}</div>")


@app.get("/it-inbox", response_class=HTMLResponse)
def it_inbox():
    rows = "".join(
        f"<div class='alert-card' id='item-{m['id']}'>"
        f"<div style='display:flex;justify-content:space-between;align-items:center;margin-bottom:6px'>"
        f"<strong style='color:#991b1b'>{html.escape(m['kind'])}</strong>"
        f"<span class='muted'>{html.escape(m['time'])} · {safe_prob(m['p']):.0%} risk</span></div>"
        f"<div><span class='code-pill'>{html.escape(m['request'])}</span></div>"
        f"<div class='muted' style='margin-top:8px;font-size:12.5px'>Action: {html.escape(m['action'])} · "
        f"Next step: review source logs and block if repeated.</div>"
        f"{render_explanation(m)}"
        f"</div>"
        for m in inbox
    )
    clear_btn = (
        "<a class='btn btn-outline' href='/it-inbox/clear'>Clear Inbox</a>" if inbox else ""
    )
    body = f"""
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
      <div>
        <h2 style="margin:0">IT Team Inbox</h2>
        <p class="muted" style="margin:4px 0 0">Escalated and blocked requests flagged by Sentinel AI.</p>
      </div>
      {clear_btn}
    </div>
    {rows or "<div class='panel' style='text-align:center'><p class='muted'>No serious alerts yet. Browse the store normally or trigger a test payload.</p></div>"}
    """
    return layout("IT Inbox", body)


@app.get("/it-inbox/explain/{item_id}")
def explain_item(item_id: int):
    item = next((m for m in inbox if m.get("id") == item_id), None)
    if item is not None and not item.get("explanation"):
        item["explanation"] = ask_explanation(item)
    return RedirectResponse(f"/it-inbox#item-{item_id}", status_code=303)


@app.get("/it-inbox/clear")
def clear_inbox():
    inbox.clear()
    return RedirectResponse("/it-inbox", status_code=303)
