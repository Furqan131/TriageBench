import copy, json, hashlib
import numpy as np
import pandas as pd
import streamlit as st
from sklearn.ensemble import RandomForestClassifier
from scoring import SEVERITY, COST
import llm_agent as L          # only used to read saved answers, makes no API calls

st.set_page_config(page_title="TriageBench", layout="wide")
st.title("TriageBench: security alert triage agents")
st.caption("CIC-IDS2017 flows · six agents scored with a cost matrix (lower is better)")

BASELINES = ["always_allow", "always_escalate", "rules", "random_forest", "sentinel"]
REAL_AGENTS = ["llm_v2", "rules", "random_forest", "sentinel"]
FAMILY_TO_DECISION = {"benign": "allow", "port_scan": "monitor", "brute_force": "escalate",
                      "dos": "simulate_block", "web_attack": "escalate"}
CARD_FIELDS = ["protocol", "dst_port", "duration", "fwd_packets", "bwd_packets", "fwd_bytes",
               "bwd_bytes", "bytes_per_s", "packets_per_s", "syn_flags", "ack_flags",
               "rst_flags", "fin_flags", "psh_flags", "ctx_connections_60s",
               "ctx_distinct_ports_60s", "ctx_failed_ratio_60s"]


@st.cache_data
def load_static():
    cards = pd.read_parquet("data/cards/cards_test.parquet")
    labels = pd.read_parquet("data/cards/labels_test.parquet")
    natural = (pd.read_parquet("data/clean/test.parquet", columns=["family"])["family"]
               .value_counts(normalize=True).to_dict())
    dev_c = pd.read_parquet("data/cards/cards_dev.parquet")
    dev_l = pd.read_parquet("data/cards/labels_dev.parquet")
    return cards, labels, natural, dev_c, dev_l


@st.cache_data(ttl=60)
def load_llm(_cards):
    rows = []
    for _, c in _cards.iterrows():
        key = hashlib.sha256(
            f"{L.MODEL}|{L.PROMPT_VERSION}|{L.SYSTEM}|{L.card_to_text(c)}".encode()).hexdigest()
        if key not in L.cache:
            continue
        text = L.cache[key]["text"].strip()
        text = text.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        try:
            o = L.Output.model_validate(json.loads(text))
            rows.append({"card_id": c["card_id"], "decision": o.decision,
                         "reason": o.reason, "confidence": o.confidence})
        except Exception:
            rows.append({"card_id": c["card_id"], "decision": "invalid",
                         "reason": text[:200], "confidence": 0.0})
    return pd.DataFrame(rows, columns=["card_id", "decision", "reason", "confidence"])


cards, labels, natural, dev_c, dev_l = load_static()
FEATURES = [c for c in cards.columns if c != "card_id"]


@st.cache_resource
def get_rf():
    rf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                random_state=42, n_jobs=-1)
    rf.fit(dev_c[FEATURES], dev_l["family"])
    return rf


def rules_decision(c):
    if c["ctx_distinct_ports_60s"] >= 100: return "monitor"
    if c["ctx_connections_60s"] >= 5000: return "simulate_block"
    if c["dst_port"] in (21, 22) and c["ctx_connections_60s"] >= 50: return "escalate"
    return "allow"


def rule_family(c):
    if c["ctx_distinct_ports_60s"] >= 100: return "port_scan"
    if c["ctx_connections_60s"] >= 5000: return "dos"
    if c["dst_port"] in (21, 22) and c["ctx_connections_60s"] >= 50: return "brute_force"
    return "benign"


def sentinel_decision(rf_fam, c):
    rule_fam = rule_family(c)
    if rf_fam == rule_fam:
        return FAMILY_TO_DECISION[rf_fam], f"RF and rules agree ({rf_fam})"
    if {rf_fam, rule_fam} <= {"benign", "port_scan"}:
        return "monitor", f"mild disagreement (RF: {rf_fam}, rules: {rule_fam})"
    return "escalate", f"disagreement on a serious call (RF: {rf_fam}, rules: {rule_fam}), human review"


llm = load_llm(cards)
ids = set(llm["card_id"])
lab = labels[labels["card_id"].isin(ids)]

agents = {"llm_v2": llm[["card_id", "decision"]]}
for name in BASELINES:
    d = pd.read_parquet(f"results/decisions_{name}_test.parquet")
    agents[name] = d[d["card_id"].isin(ids)]

MIXES = {
    "Natural mix (as in the data)": natural,
    "SOC-like mix (95% benign, assumed)": {"benign": 0.95, "port_scan": 0.02,
                                           "brute_force": 0.01, "dos": 0.015,
                                           "web_attack": 0.005},
    "Balanced (20% per family)": {f: 0.2 for f in natural},
}

with st.sidebar:
    st.header("Settings")
    mix_name = st.selectbox("Traffic mix", list(MIXES))
    if st.button("Reload LLM answers"):
        st.cache_data.clear()
        st.rerun()
    st.write(f"LLM answered **{len(ids)} of {len(cards)}** test cards. "
             "All agents are scored on exactly these cards.")
    with st.expander("Cost matrix (drag to change)"):
        M = copy.deepcopy(COST)
        st.caption("Benign traffic")
        M["benign"]["monitor"] = st.slider("monitor", 0.0, 2.0, float(COST["benign"]["monitor"]), 0.05, key="b_m")
        M["benign"]["escalate"] = st.slider("escalate (false alarm)", 0.0, 10.0, float(COST["benign"]["escalate"]), 0.5, key="b_e")
        M["benign"]["simulate_block"] = st.slider("simulate_block", 0.0, 20.0, float(COST["benign"]["simulate_block"]), 0.5, key="b_s")
        st.caption("Low-severity attack (port scan)")
        M["low"]["allow"] = st.slider("allow ", 0.0, 20.0, float(COST["low"]["allow"]), 0.5, key="l_a")
        M["low"]["escalate"] = st.slider("escalate ", 0.0, 5.0, float(COST["low"]["escalate"]), 0.25, key="l_e")
        st.caption("High-severity attack")
        M["high"]["allow"] = st.slider("allow (missed attack)", 0.0, 30.0, float(COST["high"]["allow"]), 0.5, key="h_a")
        M["high"]["monitor"] = st.slider("monitor  ", 0.0, 15.0, float(COST["high"]["monitor"]), 0.5, key="h_m")
weights = MIXES[mix_name]


def cost_of(fam, dec):
    row = M[SEVERITY[fam]]
    return row.get(dec, max(row.values()))


frames = {}
for name, dec in agents.items():
    df = lab.merge(dec[["card_id", "decision"]], on="card_id")
    df["cost"] = [cost_of(f, d) for f, d in zip(df["family"], df["decision"])]
    frames[name] = df

rng = np.random.default_rng(0)
rows, per_family = [], {}
for name, df in frames.items():
    by = {f: g["cost"].values for f, g in df.groupby("family")}
    per_family[name] = {f: v.mean() for f, v in by.items()}
    point = sum(weights[f] * by[f].mean() for f in by)
    boots = [sum(weights[f] * rng.choice(by[f], len(by[f])).mean() for f in by)
             for _ in range(300)]
    lo, hi = np.percentile(boots, [2.5, 97.5])
    rows.append({"agent": name, "mean cost": round(point, 3),
                 "95% low": round(lo, 3), "95% high": round(hi, 3)})

tab1, tab2, tab3, tab4 = st.tabs(["Scoreboard", "Cost by attack family",
                                  "Failure cases", "Try an alert"])

with tab1:
    st.subheader(f"Mean cost per alert: {mix_name}")
    table = pd.DataFrame(rows).set_index("agent").sort_values("mean cost")
    st.dataframe(table, use_container_width=True)
    st.bar_chart(table["mean cost"])
    st.info("If two agents' 95% intervals overlap, the difference is not reliable. "
            "The balanced mix flatters 'always_escalate' because 80% of its alerts are attacks. "
            "Change the cost matrix in the sidebar to see whether the ranking flips.")

with tab2:
    st.subheader("Where each agent loses points (mean cost per card, by true family)")
    pf = pd.DataFrame(per_family).round(2)
    st.dataframe(pf, use_container_width=True)
    st.bar_chart(pf)
    st.caption("Web attacks cost 10 for the LLM and the rules: flow-level cards have no payload.")

with tab3:
    st.subheader("Failure cases: the biggest misses")
    agent = st.selectbox("Agent", REAL_AGENTS)
    worst = frames[agent].sort_values("cost", ascending=False)
    worst = worst[worst["cost"] > 0].head(25)
    worst = worst.merge(llm[["card_id", "reason"]], on="card_id", how="left")
    cols = ["card_id", "family", "subtype", "decision", "cost"] + (["reason"] if agent == "llm_v2" else [])
    st.dataframe(worst[cols], use_container_width=True)

    st.subheader("Missed by every real agent (cost 5 or more for all four)")
    cc = pd.DataFrame({n: frames[n].set_index("card_id")["cost"] for n in REAL_AGENTS})
    allmiss = cc[cc.min(axis=1) >= 5].index
    st.write(f"{len(allmiss)} of {len(cc)} cards.")
    if len(allmiss):
        st.dataframe(lab[lab["card_id"].isin(allmiss)]["subtype"].value_counts().rename("cards"),
                     use_container_width=True)

with tab4:
    st.subheader("Try an alert")
    st.caption("Start from a real test card, edit any number, and see what the rules, "
               "Random Forest and Sentinel decide.")
    fam = st.selectbox("Start from a test card of family", sorted(labels["family"].unique()))
    cid = st.selectbox("Card", labels[labels["family"] == fam]["card_id"].tolist())
    base = cards[cards["card_id"] == cid].iloc[0]

    vals = {}
    cols = st.columns(3)
    for i, field in enumerate(CARD_FIELDS):
        step = 0.01 if field == "ctx_failed_ratio_60s" else 1.0
        vals[field] = cols[i % 3].number_input(field, value=float(base[field]),
                                               step=step, key=f"{field}_{cid}")
    c = pd.Series(vals)

    rf = get_rf()
    proba = rf.predict_proba(pd.DataFrame([c])[FEATURES])[0]
    rf_fam = rf.classes_[proba.argmax()]
    s_dec, s_why = sentinel_decision(rf_fam, c)
    out = pd.DataFrame({
        "agent": ["rules", "random_forest", "sentinel"],
        "decision": [rules_decision(c), FAMILY_TO_DECISION[rf_fam], s_dec],
        "why": [f"rule evidence: {rule_family(c)}",
                f"RF predicts {rf_fam} ({proba.max():.0%})", s_why]}).set_index("agent")
    st.dataframe(out, use_container_width=True)
    st.write("Random Forest class probabilities")
    st.bar_chart(pd.Series(proba, index=rf.classes_))
    st.write(f"**True family of the starting card:** {fam}")
    saved = llm[llm["card_id"] == cid]
    if len(saved):
        r = saved.iloc[0]
        st.write(f"**LLM saved answer for the unedited card:** {r['decision']} "
                 f"(confidence {r['confidence']:.2f}). {r['reason']}")
    else:
        st.write("The LLM has no saved answer for this card yet.")