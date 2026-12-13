# Demo scenario — 3 minutes (one page)

Recorded video + live URL at submission. The demo runs entirely on the
5 synthetic incidents in `backend/incidents/`. Nothing is faked: the
UI shows every tool call on the timeline, and the verdict panel shows
the evidence it rests on.

## 0:00–0:30 — The problem

"SOC analyst gets hundreds of alerts a day. Investigating one takes
20–40 minutes. Most of it is the same legwork: sign-in logs, device
state, history, risk. This agent does the legwork — the human keeps
the decision."

Show the alert queue (5 incidents, INC-001 on top).

## 0:30–1:30 — Live investigation: impossible travel (INC-001)

Click INC-001 → Investigate.

- Tool calls appear on the timeline, one by one, with real output:
  `get_signins` (Tbilisi 06:02, Malta 08:11, Tor exit node),
  `get_device` (managed laptop vs unknown browser),
  `get_user_risk` (high — unfamiliar sign-in properties),
  `get_alert_history` (same IP appears in INC-004 — the password spray).
- Narrate the link out loud: "The same IP that tried 412 passwords
  this morning is now signing in as Nino. That changes the verdict."

## 1:30–2:15 — Verdict + human approval

Verdict panel: **High risk — session likely stolen**, risk score,
evidence list. Proposed actions:

1. Revoke session (recommended)
2. Force password reset
3. Tighten Conditional Access for the user

Click **Approve** on "Revoke session". Show: action is marked
approved by the human, executed in demo mode (simulated), and logged
on the timeline. Say it once: "The agent proposes. The human decides.
Nothing runs unseen."

## 2:15–3:00 — Second alert in 30 seconds + close

Click INC-002 (malware on a finance laptop) → Investigate → verdict
in one breath: quarantined already, device not isolated, propose
"Isolate device" — approve.

Close: "Alert to decision in 60 seconds, with evidence, under human
control. That is the whole product."

## If the live demo fails

Fallback: screen recording of the rehearsal (recorded Saturday 18:00).
The video is recorded Sunday 12:00 no matter what — the rehearsal
recording is the backup, not the plan.
