from src.web_triage import WebEvent, WebTriageAgent

agent = WebTriageAgent(dry_run=True)
agent.load()

for _ in range(30):
    res = agent.triage_event(
        WebEvent("POST /api/login HTTP/1.1", ip="198.51.100.50", status=401)
    )

print(res["rate_60s"], res["p_attack"], res["decision"])