"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (x, d = 3) => (x === null || x === undefined || Number.isNaN(x)) ? "n/a" : Number(x).toFixed(d);
const pct = (x) => `${Math.round(Number(x || 0) * 100)}%`;

const FAMILY_LABEL = { benign: "Benign", port_scan: "Port Scan", brute_force: "Brute Force", dos: "DoS", web_attack: "Web Attack" };
const DECISION_LABEL = { allow: "Allow", monitor: "Monitor", escalate: "Escalate", simulate_block: "Block" };

async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url} (${r.status})`);
  return r.json();
}
async function postJSON(url, body) {
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(`${url} (${r.status})`);
  return r.json();
}

const tag = (d) => d
  ? `<span class="tag t-${esc(d)}">${esc(DECISION_LABEL[d] ?? d)}</span>`
  : `<span class="tag t-none">None</span>`;
const debounce = (fn, ms = 250) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
const shuffle = (a) => { a = [...a]; for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };

let META = null;
let pollTimer = null;
const state = { mix: null, agents: null, zoom: true };

const VIEW_HEADERS = {
  protect: ["Live Web Triage", "Real-time HTTP payload scoring via regex signatures, n-gram ML, and 60s IP rate tracking"],
  desk: ["Alert Inspector", "Inspect network flow features and compare rule, Random Forest, and Sentinel verdicts"],
  results: ["Benchmark Results", "Expected penalty comparison across traffic mixes with 95% bootstrap intervals"],
  failures: ["Failure Analysis", "Per-family decision breakdown and highest-penalty misses"],
};

function showError(root, err) {
  root.innerHTML = `<div class="error"><strong>Service unavailable.</strong> Run <code>uvicorn webapp.api:app --port 8000</code> and reload. (${esc(err.message || err)})</div>`;
}

/* ------------------------------------------------------------ 1. LIVE WEB TRIAGE */
const PAYLOADS = [
  ["Benign Product View", "GET /products?id=42 HTTP/1.1", "10.0.0.12", 200],
  ["Benign Search", "GET /search?q=running+shoes HTTP/1.1", "10.0.0.14", 200],
  ["SQL Injection", "POST /login user=admin' OR '1'='1' -- HTTP/1.1", "203.0.113.88", 200],
  ["XSS Payload", "GET /search?q=<script>alert(1)</script> HTTP/1.1", "203.0.113.77", 200],
  ["Path Traversal", "GET /download?file=../../etc/passwd HTTP/1.1", "203.0.113.91", 200],
  ["Command Injection", "GET /ping?host=127.0.0.1;cat+/etc/passwd HTTP/1.1", "203.0.113.99", 200],
];

async function viewProtect(root) {
  const stats = { total: 0, blocked: 0, escalated: 0, allowed: 0 };

  root.innerHTML = `
    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Inspected Events</div><div class="kpi-val" id="kpi-total">0</div><div class="kpi-sub">Session + live log stream</div></div>
      <div class="kpi"><div class="kpi-label">Simulated Blocks</div><div class="kpi-val" style="color:var(--block)" id="kpi-block">0</div><div class="kpi-sub">Risk score &ge; 80%</div></div>
      <div class="kpi"><div class="kpi-label">Escalated</div><div class="kpi-val" style="color:var(--escalate)" id="kpi-esc">0</div><div class="kpi-sub">Risk score 50%–79%</div></div>
      <div class="kpi"><div class="kpi-label">Allowed</div><div class="kpi-val" style="color:var(--allow)" id="kpi-allow">0</div><div class="kpi-sub">Benign traffic</div></div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <h2 class="panel-title">Test HTTP Request</h2>
        <label class="check-row"><input type="checkbox" id="usellm"> Escalate borderline scores (0.25–0.80) to Gemini</label>
      </div>
      <div class="chip-bar" id="sim">
        ${PAYLOADS.map(([label], i) => `<button type="button" class="btn btn-ghost" data-i="${i}">${esc(label)}</button>`).join("")}
      </div>
      <div class="input-row">
        <input id="own-ip" type="text" style="max-width:165px" value="203.0.113.25" placeholder="Client IP">
        <input id="own" type="text" placeholder="GET /api/items?id=1 HTTP/1.1">
        <button type="button" id="send" class="btn btn-primary">Analyze Request</button>
      </div>
    </div>

    <div class="grid-2">
      <div class="panel">
        <div class="panel-head">
          <h2 class="panel-title">Interactive Triage Feed</h2>
          <span class="muted small">Dry-run active</span>
        </div>
        <div id="feed" class="feed-list"><div class="empty">Select a payload above or send a custom request.</div></div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <h2 class="panel-title">High-Severity Escalations</h2>
          <span class="muted small">Action required</span>
        </div>
        <div id="inbox" class="feed-list"><div class="empty">No high-risk alerts yet.</div></div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <h2 class="panel-title">Live Log Tailer Stream (<code>results/live_alerts.jsonl</code>)</h2>
        <button type="button" id="refresh-tailer" class="btn btn-ghost">Refresh now</button>
      </div>
      <div id="tailer-feed" class="feed-list"><div class="empty">Loading live log stream…</div></div>
    </div>`;

  const paintKpis = () => {
    $("#kpi-total").textContent = stats.total;
    $("#kpi-block").textContent = stats.blocked;
    $("#kpi-esc").textContent = stats.escalated;
    $("#kpi-allow").textContent = stats.allowed;
  };

  const renderEvent = (a, reqText, action, pAttack, pMl, rate60s, rules, reason) => {
    const ruleText = (rules && rules.length) ? `Rule: ${rules.map((r) => r.type).join(", ")}` : "No signature match";
    return `
      <div class="event-card">
        <div>${tag(action)}</div>
        <div>
          <div class="event-req">${esc(reqText)}</div>
          <div class="event-meta">${esc(a || "")} · ${esc(ruleText)} · ${esc(reason || "")}</div>
        </div>
        <div class="event-score">
          <div>Risk <strong>${pct(pAttack)}</strong></div>
          <div class="muted">ML ${pct(pMl)} · Rate ${rate60s ?? 0}/m</div>
        </div>
      </div>`;
  };

  const loadTailer = async () => {
    try {
      const data = await getJSON("/api/live-alerts?limit=20");
      const box = $("#tailer-feed");
      if (!box) return;
      if (!data.alerts.length) {
        box.innerHTML = `<div class="empty">No log alerts recorded yet. Run <code>python -m src.watch_web_log</code> and append lines to <code>logs/access.log</code>.</div>`;
        return;
      }
      box.innerHTML = data.alerts.map((a) =>
        renderEvent(a.ip, a.request, a.decision, a.p_attack, a.p_ml, a.rate_60s, a.rules, a.reason)
      ).join("");
    } catch (_) {}
  };

  const send = async (text, ip = null) => {
    const reqText = (text || "").trim();
    if (!reqText) return;
    const clientIp = (ip || $("#own-ip").value || "203.0.113.25").trim();
    try {
      const r = await postJSON("/api/webcheck", {
        request: reqText,
        ip: clientIp,
        use_llm: $("#usellm").checked,
      });

      stats.total += 1;
      if (r.action === "simulate_block") stats.blocked += 1;
      else if (r.action === "escalate") stats.escalated += 1;
      else if (r.action === "allow") stats.allowed += 1;
      paintKpis();

      const feed = $("#feed");
      if (feed.querySelector(".empty")) feed.innerHTML = "";
      feed.insertAdjacentHTML(
        "afterbegin",
        renderEvent(clientIp, reqText, r.action, r.p_final, r.p_ml, r.rate_60s, r.rules, r.reason)
      );

      if (r.action === "escalate" || r.action === "simulate_block") {
        const inbox = $("#inbox");
        if (inbox.querySelector(".empty")) inbox.innerHTML = "";
        const kind = (r.rules && r.rules.length) ? r.rules[0].type : "Behavioral / ML anomaly";
        inbox.insertAdjacentHTML("afterbegin", `
          <div class="inbox-card">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
              <strong>${esc(kind)}</strong>
              ${tag(r.action)}
            </div>
            <div class="mono small">${esc(reqText)}</div>
            <div class="muted small" style="margin-top:4px">Source ${esc(clientIp)} · Risk ${pct(r.p_final)}</div>
          </div>`);
      }
      await loadTailer();
    } catch (e) {
      $("#feed").insertAdjacentHTML("afterbegin", `<div class="error">${esc(e.message)}</div>`);
    }
  };

  $$("#sim button").forEach((b) => b.addEventListener("click", () => {
    const [, req, ip] = PAYLOADS[Number(b.dataset.i)];
    $("#own").value = req;
    $("#own-ip").value = ip;
    send(req, ip);
  }));
  $("#send").addEventListener("click", () => send($("#own").value));
  $("#own").addEventListener("keydown", (e) => { if (e.key === "Enter") send($("#own").value); });
  $("#refresh-tailer").addEventListener("click", loadTailer);

  await loadTailer();
  pollTimer = setInterval(loadTailer, 4000);
}

/* ------------------------------------------------------------ 2. ALERT INSPECTOR */
const DESK_ROWS = [
  { key: "rules", name: "Rules Engine", sub: "Deterministic thresholds", live: true },
  { key: "random_forest", name: "Random Forest", sub: "200 trees on flow features", live: true },
  { key: "sentinel", name: "Sentinel Hybrid", sub: "Consensus + disagreement escalation", live: true },
  { key: "llm", name: "LLM (Zero-Shot)", sub: "Saved benchmark verdict", live: false },
  { key: "llm_fewshot", name: "LLM (Few-Shot)", sub: "Saved benchmark verdict", live: false },
];

async function viewDesk(root) {
  const group = (g) => META.fields.filter((f) => f.group === g).map((f) => `
    <div class="field">
      <label for="f_${esc(f.name)}">${esc(f.label)}</label>
      <input id="f_${esc(f.name)}" data-name="${esc(f.name)}" type="number" step="${f.step}">
    </div>`).join("");

  root.innerHTML = `
    <div class="panel">
      <div class="panel-head">
        <div style="display:flex;gap:10px;align-items:center">
          <select id="fam">
            <option value="">All traffic families</option>
            ${META.families.map((f) => `<option value="${esc(f)}">${esc(FAMILY_LABEL[f] || f)}</option>`).join("")}
          </select>
          <button id="next" type="button" class="btn btn-primary">Next Alert</button>
          <span class="muted mono small" id="cardid"></span>
        </div>
        <button id="reveal" type="button" class="btn btn-ghost">Reveal Ground Truth</button>
      </div>
      <div id="truth"></div>
    </div>

    <div class="grid-2">
      <div class="panel">
        <h2 class="panel-title" style="margin-bottom:12px">Flow &amp; 60s Window Features</h2>
        <div class="field-grid">${group("connection")}${group("history")}</div>
      </div>
      <div class="panel">
        <h2 class="panel-title" style="margin-bottom:12px">Agent Verdicts</h2>
        <div id="agents" class="feed-list"><div class="empty">Loading alert…</div></div>
      </div>
    </div>`;

  const d = { ids: [], i: -1, card: null, edited: false, live: null, revealed: false };
  const values = () => Object.fromEntries($$("input[data-name]").map((i) => [i.dataset.name, Number(i.value) || 0]));

  function paintAgents() {
    if (!d.card) return;
    $("#agents").innerHTML = DESK_ROWS.map((r) => {
      const saved = d.card.agents[r.key];
      let decision = null, why = "", cost = null;
      if (r.live) {
        const l = d.live && d.live[r.key];
        decision = l ? l.decision : null;
        why = l ? l.note : "Evaluating…";
        if (!d.edited && saved) cost = saved.cost;
      } else if (saved) {
        decision = saved.decision;
        why = saved.reason || "";
        cost = saved.cost;
      } else {
        why = "No saved answer.";
      }
      return `
        <div class="event-card">
          <div>${tag(decision)}</div>
          <div>
            <div style="font-weight:600">${esc(r.name)} <span class="muted small">· ${esc(r.sub)}</span></div>
            <div class="event-meta">${esc(why)}</div>
          </div>
          <div class="event-score">${d.revealed && cost !== null ? `Penalty <strong>${fmt(cost, 1)}</strong>` : ""}</div>
        </div>`;
    }).join("");
  }

  function paintTruth() {
    $("#reveal").textContent = d.revealed ? "Hide Ground Truth" : "Reveal Ground Truth";
    $("#truth").innerHTML = d.revealed && d.card
      ? `<div class="status-pill" style="margin-top:8px"><strong>Ground Truth: ${esc(FAMILY_LABEL[d.card.truth.family] || d.card.truth.family)}</strong> <span class="muted">(${esc(d.card.truth.subtype)})</span></div>`
      : "";
    paintAgents();
  }

  async function runLive() {
    d.live = await postJSON("/api/triage", { features: values() });
    paintAgents();
  }
  const runLiveSoon = debounce(runLive);

  async function showCard(id) {
    d.card = await getJSON(`/api/card/${encodeURIComponent(id)}`);
    d.edited = false;
    d.revealed = false;
    META.fields.forEach((f) => {
      const el = $(`#f_${f.name}`);
      if (el) el.value = parseFloat(Number(d.card.features[f.name]).toFixed(3));
    });
    $("#cardid").textContent = id;
    paintTruth();
    await runLive();
  }

  async function loadFamily() {
    const fam = $("#fam").value;
    const r = await getJSON("/api/cards" + (fam ? `?family=${encodeURIComponent(fam)}` : ""));
    d.ids = shuffle(r.ids);
    d.i = -1;
    await nextCard();
  }

  async function nextCard() {
    if (!d.ids.length) return;
    d.i = (d.i + 1) % d.ids.length;
    await showCard(d.ids[d.i]);
  }

  $("#fam").addEventListener("change", loadFamily);
  $("#next").addEventListener("click", nextCard);
  $("#reveal").addEventListener("click", () => { d.revealed = !d.revealed; paintTruth(); });
  $$("input[data-name]").forEach((i) => i.addEventListener("input", () => { d.edited = true; paintTruth(); runLiveSoon(); }));
  await loadFamily();
}

/* ------------------------------------------------------------ 3. BENCHMARK RESULTS */
function paintRanking(container, rows, zoom) {
  if (!rows.length) { container.innerHTML = `<div class="empty">No agents selected.</div>`; return; }
  const maxHi = Math.max(...rows.map((r) => r.hi), 0.001);
  let cap = maxHi * 1.05;
  if (zoom && rows.length > 3) cap = Math.max(rows[3].hi * 1.5, 0.001);
  const scale = (v) => Math.min(100, (v / cap) * 100);
  container.innerHTML = rows.map((r, i) => `
    <div class="rank-row ${i === 0 ? "best" : ""}">
      <div style="font-weight:600">${esc(r.label)}</div>
      <div class="track">
        <div class="bar" style="width:${scale(r.cost)}%;--c:var(--k-${esc(r.kind)})"></div>
        <div class="whisker" style="left:${scale(r.lo)}%;width:${Math.max(scale(r.hi) - scale(r.lo), 0)}%"></div>
      </div>
      <div class="val"><b>${fmt(r.cost)}</b><span class="muted">95% CI: ${fmt(r.lo)}–${fmt(r.hi)}</span></div>
    </div>`).join("");
}

async function viewResults(root) {
  root.innerHTML = `
    <div class="panel">
      <div class="panel-head" style="flex-wrap:wrap">
        <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap">
          <select id="mix-select">
            ${META.mixes.map((m) => `<option value="${esc(m.id)}" ${m.id === state.mix ? "selected" : ""}>${esc(m.label)}</option>`).join("")}
          </select>
          <label class="check-row"><input type="checkbox" id="zoom" ${state.zoom ? "checked" : ""}> Zoom top agents</label>
        </div>
        <span class="muted small" id="ranknote"></span>
      </div>
      <div class="rank-list" id="ranking"></div>
    </div>

    <div class="panel">
      <h2 class="panel-title" style="margin-bottom:12px">Mean Penalty by Attack Family</h2>
      <div class="tablewrap" id="famtable"></div>
    </div>`;

  const refresh = async () => {
    const res = await postJSON("/api/scoreboard", { mix: state.mix, agents: [...state.agents] });
    paintRanking($("#ranking"), res.rows, state.zoom);
    $("#ranknote").textContent = `${res.n_cards} shared test alerts · Lower penalty is better`;
    const fams = res.families;
    $("#famtable").innerHTML = `
      <table>
        <thead><tr><th>Agent</th>${fams.map((f) => `<th>${esc(FAMILY_LABEL[f] || f)}</th>`).join("")}<th>False Alarms</th></tr></thead>
        <tbody>
          ${res.rows.map((r) => `
            <tr>
              <td style="font-weight:600">${esc(r.label)}</td>
              ${fams.map((f) => `<td>${fmt(r.by_family[f], 2)}</td>`).join("")}
              <td>${r.false_alarm === null ? "n/a" : pct(r.false_alarm)}</td>
            </tr>`).join("")}
        </tbody>
      </table>`;
  };

  $("#mix-select").addEventListener("change", (e) => { state.mix = e.target.value; refresh(); });
  $("#zoom").addEventListener("change", (e) => { state.zoom = e.target.checked; refresh(); });
  await refresh();
}

/* ------------------------------------------------------------ 4. FAILURE ANALYSIS */
async function viewFailures(root) {
  const choices = META.agents.filter((a) => a.kind !== "baseline");
  root.innerHTML = `
    <div class="panel">
      <div class="panel-head">
        <h2 class="panel-title">Decision Distribution by Family</h2>
        <select id="agentpick">
          ${choices.map((a) => `<option value="${esc(a.agent)}" ${a.agent === "sentinel" ? "selected" : ""}>${esc(a.label)}</option>`).join("")}
        </select>
      </div>
      <div id="breakdown"></div>
    </div>

    <div class="panel">
      <h2 class="panel-title" style="margin-bottom:12px">Highest-Cost Mistakes</h2>
      <div class="tablewrap" id="worst"></div>
    </div>`;

  const load = async () => {
    const agent = $("#agentpick").value;
    const b = await getJSON(`/api/breakdown?agent=${encodeURIComponent(agent)}`);
    $("#breakdown").innerHTML = META.families.map((f) => {
      const x = b.families[f];
      if (!x || !x.n) return "";
      const segs = META.decisions.filter((d) => x.counts[d] > 0).map((d) =>
        `<span class="seg t-${d}" style="flex:${x.counts[d]}" title="${DECISION_LABEL[d]}: ${x.counts[d]}">${x.counts[d] / x.n >= 0.08 ? x.counts[d] : ""}</span>`
      ).join("");
      return `<div class="stackrow"><div>${esc(FAMILY_LABEL[f])}</div><div class="stack">${segs}</div><div class="muted small">${x.n} alerts</div></div>`;
    }).join("");

    const r = await getJSON(`/api/failures?agent=${encodeURIComponent(agent)}&limit=20`);
    $("#worst").innerHTML = r.worst.length
      ? `<table><thead><tr><th>Alert ID</th><th>True Family</th><th>Decision</th><th>Penalty</th><th>Reason</th></tr></thead><tbody>
        ${r.worst.map((w) => `<tr><td class="mono">${esc(w.card_id)}</td><td>${esc(FAMILY_LABEL[w.family] || w.family)}</td><td>${tag(w.decision)}</td><td>${fmt(w.cost, 1)}</td><td class="muted">${esc(w.reason || "—")}</td></tr>`).join("")}
      </tbody></table>`
      : `<div class="empty">Zero high-cost mistakes for this agent.</div>`;
  };

  $("#agentpick").addEventListener("change", () => load().catch((e) => showError(root, e)));
  await load();
}

/* ------------------------------------------------------------ ROUTER */
const VIEWS = { protect: viewProtect, desk: viewDesk, results: viewResults, failures: viewFailures };

async function route() {
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  const raw = (location.hash || "#protect").slice(1);
  const current = VIEWS[raw] ? raw : "protect";
  $$(".nav a").forEach((a) => a.dataset.view === current ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  const [title, sub] = VIEW_HEADERS[current];
  $("#page-title").textContent = title;
  $("#page-sub").textContent = sub;
  const root = $("#view");
  root.innerHTML = `<div class="empty">Loading…</div>`;
  try { await VIEWS[current](root); } catch (e) { showError(root, e); }
}

async function start() {
  const root = $("#view");
  try {
    META = await getJSON("/api/meta");
    state.mix = META.mixes.some((m) => m.id === "natural") ? "natural" : META.mixes[0].id;
    state.agents = new Set(META.default_agents);
  } catch (e) { showError(root, e); return; }

  try {
    const s = await getJSON("/api/status");
    $("#status").textContent = `Model Ready · ${s.test_alerts} alerts`;
  } catch (_) {
    $("#status").textContent = "Model Ready";
  }

  const themeBtn = $("#theme");
  const applyTheme = (t) => {
    document.documentElement.dataset.theme = t;
    themeBtn.textContent = t === "dark" ? "Light mode" : "Dark mode";
    themeBtn.setAttribute("aria-pressed", String(t === "dark"));
  };
  applyTheme(document.documentElement.dataset.theme || "dark");
  themeBtn.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    applyTheme(next);
    try { localStorage.setItem("triagebench-theme", next); } catch (_) {}
  });
  $("#print").addEventListener("click", () => window.print());

  window.addEventListener("hashchange", route);
  route();
}
start();
