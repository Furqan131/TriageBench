from pathlib import Path
from src.web_triage import WebTriageAgent

agent = WebTriageAgent(dry_run=True)
agent.follow_log(
    Path("logs/access.log"),
    out_jsonl=Path("results/live_alerts.jsonl"),
)