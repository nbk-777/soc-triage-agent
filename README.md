# SOC Triage Agent

Agent Stack 48 hackathon, 11–13 Dec 2026, Track 01 (Specialized AI Agents).
Concept: an incident investigation agent for a SOC analyst. One alert in,
evidence collected, verdict + risk score + proposed actions out — and a
human approves any containment action before it runs.

## Status: working agent (built in the 48h window, 12 Dec 2026)

The investigation engine is live: tools collect evidence, every risk point
traces to a piece of evidence on the timeline, cross-incident correlation
links INC-001 ↔ INC-004 by shared IP, and containment actions are proposed
for human approval — never executed by the agent. If `GEMINI_API_KEY` is
set, Gemini writes only the analyst summary; the verdict and score come
from the transparent evidence engine, so the demo cannot die on a missing
key or a slow model. Without a key the summary is composed from findings.

What is ready now:

| Piece | File |
|---|---|
| FastAPI skeleton — real endpoint shapes, stub `/investigate` | `backend/app.py` |
| 5 synthetic incidents, realistic Microsoft format | `backend/incidents/INC-00{1..5}.json` |
| One-page UI shell — queue / timeline / verdict + Approve | `frontend/index.html` |
| 3-minute demo script | `DEMO-SCENARIO.md` |
| This README + MIT license | — |

## Run it

```bash
./run.sh
# then open http://127.0.0.1:8000
```

Or manually:

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app:app --port 8000
```

## Endpoints

- `GET /health` — `{"status": "ok", ...}`
- `GET /incidents` — the 5 synthetic incidents (metadata)
- `GET /incidents/{id}` — one incident with entities + evidence
- `POST /investigate {"incident_id": "INC-001"}` — full investigation:
  timeline with tool findings + risk deltas + evidence, verdict, risk
  score, summary, proposed actions.
- `POST /approve` — human approves/rejects a proposed action; execution is
  simulated in demo mode and written to the audit log (`GET /audit`).

## The 5 synthetic incidents

1. **INC-001 — Impossible travel** (Entra ID Protection, High). Sign-in
   Tbilisi 06:02, then Malta 08:11 — Tor exit node, unfamiliar properties.
2. **INC-002 — Malware** (Defender XDR, High). Phishing mail, quarantined
   payload on a finance laptop, device not isolated yet.
3. **INC-003 — Unusual admin action** (Entra audit, Medium). Service account
   assigns Global Admin at 03:12, outside the change window.
4. **INC-004 — Password spray** (Entra ID Protection, Medium). 412 failed
   sign-ins, 38 accounts, 0 successes, IP now blocked.
5. **INC-005 — Token replay** (Entra ID Protection, High). Refresh token used
   from an unmanaged Android in a new country; user confirms it wasn't him.

All data is fictional — tenant `contoso.com`, invented people and IPs.
INC-001 and INC-004 share one IP (185.220.101.9): a deliberate link the
agent should spot during the demo.

## What is mock and what is real

- **Mock:** incident data (5 synthetic JSON files, fictional tenant) and
  action execution (simulated, audit-logged).
- **Real:** the agent — tools (`get_signins`, `get_device`,
  `get_alert_history` with cross-incident IP correlation, `get_user_risk`,
  `propose_actions`), evidence-traced risk scoring, verdict, Approve flow,
  optional Gemini summary.
- **Connector interface (after):** the same `GET /incidents` shape maps
  1:1 onto Microsoft Graph / Sentinel APIs — swap the loader, keep the rest.

## Still to do before kickoff (11 Dec 17:00)

- [ ] **Discord → LabLab profile** (only Nika can do this): Safari on the
      phone → lablab.build dashboard → sign in with GitHub → Connect Discord.
      Registration closes **10 Dec 23:59 UTC**. Without it, no team.
- [ ] **Gemini API key** (free tier): Safari → aistudio.google.com →
      Get API key → Create API key. `GEMINI_API_KEY` env var at runtime.
      Backup: OpenRouter.
- [ ] **Empty GitHub repo**: public, README + LICENSE only, no code yet.
      (Then this scaffold goes in as the first commit.)

## 48-hour plan (from the winning plan)

Fri 17:00 kickoff + Discord Q&A 18:00 → Fri evening scaffold + agent core
→ Sat investigation engine + verdict → Sat UI + rehearsal → Sun polish,
demo video, submit by 17:00. Full table in the winning plan.

## Guardrail (the winning point)

Containment actions are **proposed, never executed** by the agent.
A human approves with one tap. "Human judgement stays in the loop" —
the jury scores this.
