"""SOC Triage Agent — Agent Stack 48 (11-13 Dec 2026), Track 01.

One alert in → evidence collected by tools → verdict + risk score +
proposed containment actions out. A human approves; the agent never
executes containment itself. See agent.py for the engine design and
README.md for what is mock (synthetic incident data) and what is real
(the investigation engine, correlation, scoring, approval audit log).

Run:  ./run.sh   then open http://127.0.0.1:8000
"""

import os
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import agent

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "..", "frontend")

app = FastAPI(
    title="SOC Triage Agent",
    description="Incident investigation agent — evidence in, verdict out, human approves.",
    version="1.0.0",
)

# In-memory audit log of human decisions (demo mode). Every approval and
# rejection lands here with a timestamp — nothing runs unseen.
AUDIT_LOG: list[dict] = []


class Entity(BaseModel):
    type: str = Field(examples=["user", "device", "ip"])
    value: str
    label: Optional[str] = None


class Alert(BaseModel):
    id: str
    title: str
    severity: str
    source: str
    received_at: str
    summary: str
    entities: list[Entity] = []


class ProposedAction(BaseModel):
    id: str
    label: str
    description: str
    risk: str
    requires_approval: bool = True


class Investigation(BaseModel):
    incident_id: str
    status: str
    timeline: list[dict] = []
    verdict: Optional[str] = None
    risk_score: Optional[int] = None
    summary: Optional[str] = None
    summary_source: Optional[str] = None
    proposed_actions: list[ProposedAction] = []
    investigated_at: Optional[str] = None


class InvestigateRequest(BaseModel):
    incident_id: str


class ApproveRequest(BaseModel):
    incident_id: str
    action_id: str
    decision: str = Field(examples=["approved", "rejected"])


@app.get("/health")
def health():
    return {"status": "ok", "version": "1.0.0", "agent": "evidence-engine",
            "gemini_summary": bool(os.environ.get("GEMINI_API_KEY"))}


@app.get("/incidents", response_model=list[Alert])
def get_incidents():
    return [Alert(**{k: d[k] for k in
                      ("id", "title", "severity", "source", "received_at", "summary", "entities")})
            for d in agent.load_all()]


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: str):
    inc = agent.load_incident(incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail=f"Unknown incident {incident_id}")
    return inc


@app.post("/investigate", response_model=Investigation)
def investigate(req: InvestigateRequest):
    result = agent.investigate(req.incident_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Unknown incident {req.incident_id}")
    return result


@app.post("/approve")
def approve(req: ApproveRequest):
    """Human decision on a proposed action. Demo mode: execution is
    simulated and logged; in production this calls Microsoft Graph /
    Defender APIs behind the same approval gate."""
    if req.decision not in ("approved", "rejected"):
        raise HTTPException(status_code=422, detail="decision must be approved or rejected")
    result = agent.investigate(req.incident_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Unknown incident {req.incident_id}")
    action = next((a for a in result["proposed_actions"] if a["id"] == req.action_id), None)
    if action is None:
        raise HTTPException(status_code=404, detail=f"Unknown action {req.action_id}")
    entry = {
        "incident_id": req.incident_id,
        "action_id": req.action_id,
        "action_label": action["label"],
        "decision": req.decision,
        "executed": "simulated (demo mode)" if req.decision == "approved" else "not executed",
        "decided_at": datetime.now(timezone.utc).isoformat(),
        "decided_by": "human approver",
    }
    AUDIT_LOG.append(entry)
    return entry


@app.get("/audit")
def audit():
    return AUDIT_LOG


if os.path.isdir(FRONTEND_DIR):
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
