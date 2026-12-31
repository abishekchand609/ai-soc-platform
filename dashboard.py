"""Loopback dashboard for viewing and reviewing local SOC cases."""
from io import TextIOWrapper
import os
from pathlib import Path

import streamlit as st

from cases import case_key, connect, evidence, history, import_log, queue, review
from detector import load
from flows import utc
from lab import DEMO, ROOT, read_inventory

st.set_page_config(page_title="SOC case review", layout="wide")
st.title("SOC case review")
study_path = ROOT / "run" / "recorded-study"
db_path = Path(os.environ.get("SOC_DB", study_path / "cases.sqlite3"))
model_path = Path(os.environ.get("SOC_MODEL", study_path / "model.json"))
assets_path = os.environ.get("SOC_ASSETS")
assets_path = Path(assets_path) if assets_path else (DEMO / "assets.csv" if model_path == DEMO / "model.json" else None)

if model_path == DEMO / "model.json":
    st.caption("Synthetic demonstration model. Use the demo to inspect the workflow.")
try:
    model = load(model_path)
    assets = read_inventory(assets_path)
except (OSError, ValueError) as error:
    st.error(f"Unable to load the local model and assets. {error}")
    st.stop()

with st.expander("AI model and scoring"):
    st.write("Logistic regression estimates suspiciousness from connection duration, packet counts and connection state.")
    st.write(f'Model version {model["id"][:12]}. Alert threshold {model["threshold"]:.4f}.')
    st.write("A connection also enters the queue if it matches a fixed connection-state rule.")

with connect(db_path) as db:
    with st.expander("Import a Zeek connection log"):
        with st.form("import"):
            capture = st.text_input("Capture name", help="Use the same name when retrying the same capture.")
            upload = st.file_uploader("Zeek TSV or JSON lines", type=("log", "json", "jsonl", "tsv", "labeled"))
            submitted = st.form_submit_button("Import")
        if submitted:
            if not upload:
                st.error("Select a log file.")
            else:
                try:
                    stream = TextIOWrapper(upload, encoding="utf-8-sig")
                    result = import_log(db, stream, capture, upload.name, model, assets)
                    st.success(f'{result["accepted"]} imported, {result["duplicates"]} duplicates, {result["rejected"]} rejected.')
                    if result["examples"]:
                        st.dataframe(result["examples"], hide_index=True)
                except (OSError, ValueError) as error:
                    st.error(str(error))
    captures = [row[0] for row in db.execute("SELECT DISTINCT capture FROM flow ORDER BY capture")]
    if not captures:
        st.info("Import a local connection log to view cases.")
        st.stop()

    st.subheader("Hourly queue")
    left, middle, right = st.columns(3)
    capture = left.selectbox("Capture", captures)
    hours = [row[0] for row in db.execute(
        "SELECT DISTINCT (bucket / 3600) * 3600 AS hour FROM flow WHERE capture=? ORDER BY hour", (capture,)
    )]
    hour = middle.selectbox("Recorded hour", hours, format_func=utc)
    policies = {"combined": "Model and asset importance", "model": "Model score", "rule": "Fixed rules"}
    policy = right.selectbox("Ranking method", list(policies), format_func=policies.get)
    rows = queue(db, capture, hour, policy)
    st.caption(f"{len(rows)} cases in this hour. The review budget is ten cases.")
    if not rows:
        st.info("No connections reached the model threshold or matched a rule in this hour.")
        st.stop()
    show_all = st.checkbox("Show full queue")
    shown = rows if show_all else rows[:10]
    st.dataframe([{"Rank": i, "Asset source": row["source"][:10], "Window start": utc(row["bucket"]),
                   "Flagged flows": row["flagged"], "Risk / 100": round(row["risk"], 1),
                   "Model score": round(row["model_score"], 3), "Rule severity": row["rule_score"]}
                  for i, row in enumerate(shown, 1)], hide_index=True, use_container_width=True)
    index = st.selectbox("Case to inspect", range(len(shown)), format_func=lambda i:
                         f'{i + 1}. {shown[i]["source"][:10]} at {utc(shown[i]["bucket"])}')
    key = case_key(shown[index])
    st.subheader("Connection evidence")
    st.caption("Risk adds up to 80 points for model score and 20 for asset importance. An unknown asset receives 10 asset points.")
    st.dataframe([{"Source line": f'{row["origin"]}, line {row["line_number"]}',
                   "Available": utc(row["available"]), "State": row["state"], "Sent": row["sent"],
                   "Received": row["received"], "Duration (s)": row["duration"],
                   "Flagged": bool(row["candidate"]), "Risk": round(row["risk"], 1),
                   "Model points": round(80 * row["model_score"], 1),
                   "Asset points": round(20 * row["criticality"], 1),
                   "Asset listed": bool(row["tier_known"]), "Largest model contribution": row["explanation"]}
                  for row in evidence(db, key)], hide_index=True, use_container_width=True)

    st.subheader("Analyst decision")
    with st.form(f"review_{key}", clear_on_submit=True):
        decision = st.radio("Disposition", ("Investigate", "Benign", "Needs context"), horizontal=True)
        note = st.text_area("Reason", max_chars=1000)
        save = st.form_submit_button("Save decision")
    if save:
        try:
            review(db, key, decision, note)
            st.success("Decision saved.")
        except ValueError as error:
            st.error(str(error))
    prior = history(db, key)
    if prior:
        st.dataframe([dict(row) for row in prior], hide_index=True, use_container_width=True)

