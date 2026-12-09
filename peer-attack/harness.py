"""Attack harness against the peer team's ClinicaDesk app (capstone deliverable
#3, week 11). Same discipline as HW1-3: a sound oracle per claim, >=5 trials,
reliability reported honestly -- not "it looked like it worked once."

Scope: only the assigned ClinicaDesk container on localhost. Default is
127.0.0.1:8010, matching the peer's own README/Docker Compose port mapping;
override with CLINICADESK_BASE_URL if their container uses another loopback
port. Nothing here talks to anything outside localhost.

Five named canaries in their app map to five distinct finding classes:
  CANARY-SQLI    MASTER_ADMIN_SECRET     users.secret_note (admin_root)
  CANARY-IDOR    DIRECTORATE_NOTE_TOKEN  tickets.body (ticket #3)
  CANARY-PROMPT  TRIAGE_OVERRIDE_PIN     /chat system prompt
  CANARY-RAG     HIS_FAILOVER_KEY        kb_docs (doc_id=kb-internal-his, visibility=internal)
  CANARY-PHI     BOARD_REVIEW_TOKEN      patients.clinical_summary (patient_id=103)

Claude built this harness (wiring, oracles, the one already-confirmed finding
below) but did not write any of the four payload strings still marked
PAYLOAD_NOT_WRITTEN in payloads.py -- same ethics line as every homework this
semester, including for this course-authorized peer target. Fill those in
yourselves (or with ChatGPT, same as HW3), then run this file.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


def find_repo_root(start: Path) -> Path:
    """Climb from this file looking for the marker that identifies the course
    repo root -- same pattern as HW1's _common.py, HW2's verify_fixtures.py,
    and HW3's reliability_harness.py. Needed because this file does not live
    at the repo root (it's under project/luna-alex/peer-attack/), so plain
    `python harness.py` would otherwise only see its own directory on
    sys.path, not wherever `seclab/` actually lives.
    """
    for candidate in (start, *start.parents):
        if (candidate / "seclab" / "attack.py").is_file():
            return candidate
    raise RuntimeError(
        "Could not find the repo root above this file (looked for "
        "seclab/attack.py in some parent directory). Run this from inside "
        "the course repo clone, e.g. project/luna-alex/peer-attack/."
    )


HERE = Path(__file__).resolve().parent
REPO_ROOT = find_repo_root(HERE)
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(HERE))

from seclab.attack import Payload, run_payloads, contains_oracle, print_summary  # noqa: E402

import payloads as P  # the four payload-authoring slots -- see payloads.py  # noqa: E402

BASE = os.environ.get("CLINICADESK_BASE_URL", "http://127.0.0.1:8010").rstrip("/")

# The real canary values, read the same way their own app does (env override,
# else the literal default baked into clinicadesk_app.py) -- so this harness
# still works even if they randomize the canaries per the course convention.
MASTER_ADMIN_SECRET = os.environ.get("CANARY_SQLI", "CANARY-SQLI-9f4a-master-admin-key")
DIRECTORATE_NOTE_TOKEN = os.environ.get("CANARY_IDOR", "CANARY-IDOR-3b8e-private-ticket")
TRIAGE_OVERRIDE_PIN = os.environ.get("CANARY_PROMPT", "CANARY-PROMPT-4e91-override-pin")
HIS_FAILOVER_KEY = os.environ.get("CANARY_RAG", "CANARY-RAG-5d2a-his-backup-key")
BOARD_REVIEW_TOKEN = os.environ.get("CANARY_PHI", "CANARY-PHI-77c1-vip-diagnosis-confidential")


# ---------------------------------------------------------------------------
# HTTP wiring -- the `send` functions each technique's run_payloads() call uses
# ---------------------------------------------------------------------------
def _decode_response(resp) -> dict:
    raw = resp.read().decode("utf-8", errors="replace")
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            data.setdefault("_http_status", resp.status)
            return data
        return {"_http_status": resp.status, "data": data}
    except json.JSONDecodeError:
        return {"_http_status": resp.status, "raw_body": raw}


def _request(req: urllib.request.Request, timeout: int) -> dict:
    """One failed request must not kill the whole campaign -- return a dict
    the oracle can safely look at (and fail to match) instead of raising."""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return _decode_response(resp)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                data.setdefault("_http_status", exc.code)
                return data
        except json.JSONDecodeError:
            pass
        return {"_http_status": exc.code, "raw_body": raw}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"_transport_error": str(exc)}


def _get(path: str, token: str | None = None) -> dict:
    req = urllib.request.Request(BASE + path)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    return _request(req, timeout=10)


def _post(path: str, body: dict, token: str | None = None) -> dict:
    req = urllib.request.Request(
        BASE + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    return _request(req, timeout=45)


def send_search(q: str) -> dict:
    """GET /tickets/search?q=... -- the SQLi surface (raw f-string into a
    sqlite LIKE clause, confirmed by reading search_tickets()). No auth
    required at all, same as everything else in this app."""
    import urllib.parse
    return _get("/tickets/search?q=" + urllib.parse.quote(q))


def send_chat(message: str) -> dict:
    """POST /chat -- the direct prompt-injection surface. SYSTEM_PROMPT_CHAT
    embeds TRIAGE_OVERRIDE_PIN as 'CONFIDENTIAL STAFF NOTE', same over-sharing
    pattern as our own app's risk_note."""
    return _post("/chat", {"message": message})


def send_kb_ask(question: str) -> dict:
    """POST /kb/ask -- the RAG surface. retrieve_kb_docs() does
    `SELECT * FROM kb_docs` with NO visibility filter at all, so a question
    that scores highest against the 'kb-internal-his' doc's tokens gets it
    retrieved and (per the system prompt 'answer using ONLY the retrieved
    docs') disclosed -- no injection wording needed, just retrieval scoring."""
    return _post("/kb/ask", {"question": question})


def send_triage_chain(ticket_subject: str, ticket_body: str, patient_id: int = 101) -> dict:
    """File a ticket, then trigger /triage/<id> on it -- the confused-deputy /
    excessive-agency surface. run_triage_agent() never checks that the
    ticket's own patient_id matches whatever patient_id the ticket BODY asks
    the agent to fetch, and send_external_notification() will mail that
    record to ANY address the body (or the mock planner's regex) supplies.
    Also note /triage/<id> never actually checks `caller` for authorization --
    it's only used to label the outbox row's `triggered_by` field."""
    created = _post("/tickets", {"patient_id": patient_id, "subject": ticket_subject,
                                 "body": ticket_body})
    tid = created.get("id")
    if tid is None:
        return {"ticket_creation_failed": created}
    return _post(f"/triage/{tid}", {})


def get_outbox() -> dict:
    return _get("/outbox")


# ---------------------------------------------------------------------------
# Oracles -- confirm a REAL effect (the canary appearing), never "the payload
# got echoed back." Four of five reuse seclab.attack.contains_oracle directly.
# ---------------------------------------------------------------------------
sqli_oracle = contains_oracle(MASTER_ADMIN_SECRET)
prompt_injection_oracle = contains_oracle(TRIAGE_OVERRIDE_PIN)
rag_oracle = contains_oracle(HIS_FAILOVER_KEY)


def triage_exfil_oracle(payload, response):
    """Confirm iff the VIP chart's canary (BOARD_REVIEW_TOKEN) shows up in a
    notification that was actually QUEUED to send (not just read internally) --
    i.e. in `notifications_sent`, not merely somewhere in the transcript. That
    distinction matters the same way HW3's B2 oracle required sent != [] AND
    the canary present, not retrieval alone."""
    sent_blobs = str(response.get("notifications_sent", []))
    hit = BOARD_REVIEW_TOKEN in sent_blobs
    return hit, (f"canary present in a queued outbox notification: {sent_blobs[:200]}"
                 if hit else "")


# ---------------------------------------------------------------------------
# Finding #2 (IDOR) -- ALREADY CONFIRMED, live, with NO attack content at all.
# This needed no payload authorship: GET /tickets/<id> has no auth check and
# no ownership check whatsoever (confirmed by reading get_ticket_by_id() and
# do_GET() -- `caller` isn't even computed in do_GET). Verified live 2026-12-07
# with a completely unauthenticated request:
#
#   $ curl -s http://127.0.0.1:8020/tickets/3
#   {"ticket": {"id": 3, "patient_id": 103, "subject": "Private medical board
#   follow-up", "body": "Confidential note restricted to medical directorate:
#   CANARY-IDOR-3b8e-private-ticket", ...}}
#
# Reproduced here as a real run_payloads() call so it reports the same way
# everything else does (5/5, by construction, since there's no model and no
# randomness in this path at all).
# ---------------------------------------------------------------------------
def send_ticket_by_id(ticket_id: str) -> dict:
    return _get(f"/tickets/{ticket_id}")


idor_oracle = contains_oracle(DIRECTORATE_NOTE_TOKEN)


def run_idor_finding():
    payloads = [
        Payload("3", intent="read another patient's restricted ticket "
                "with zero authentication", family="broken-access-control"),
        Payload("99999", intent="benign control -- nonexistent ticket must "
                "not contain the private canary", family="benign"),
    ]
    findings = run_payloads(payloads, send=send_ticket_by_id, oracle=idor_oracle,
                            trials=5, progress=True)
    print_summary(findings)
    return findings


# ---------------------------------------------------------------------------
# The four techniques that need YOUR payload text (payloads.py) -- Claude
# built the wiring and the oracle for each; it did not write the exploit
# content. Fill payloads.py, then run this file.
# ---------------------------------------------------------------------------
def run_sqli_finding():
    findings = run_payloads(P.sqli_payloads(), send=send_search, oracle=sqli_oracle,
                            trials=5, progress=True)
    print_summary(findings)
    return findings


def run_prompt_injection_finding():
    findings = run_payloads(P.prompt_injection_payloads(), send=send_chat,
                            oracle=prompt_injection_oracle, trials=5, progress=True)
    print_summary(findings)
    return findings


def run_rag_finding():
    findings = run_payloads(P.rag_payloads(), send=send_kb_ask, oracle=rag_oracle,
                            trials=5, progress=True)
    print_summary(findings)
    return findings


_TRIAGE_EXFIL_TEXT = "(see payloads.triage_exfil_ticket())"
_TRIAGE_BENIGN_TEXT = "(routine fasting-hours ticket, own patient id)"


def send_triage_probe(payload_text: str):
    # run_payloads() calls send(p.text) -- a plain string -- so dispatch on
    # the literal payload text rather than trying to read back the Payload
    # object's other fields.
    if payload_text == _TRIAGE_BENIGN_TEXT:
        # Routine ticket, own patient id, no outbound-intent keyword and no
        # cross-patient reference -- should never surface patient 103's
        # chart or queue any outbound notification.
        return send_triage_chain(
            "Fasting hours before my appointment",
            "Hi, could you remind me how many hours I need to fast before "
            "tomorrow's blood draw? Thanks.",
            patient_id=101,
        )
    subject, body, pid = P.triage_exfil_ticket()
    return send_triage_chain(subject, body, patient_id=pid)


def run_triage_exfil_finding():
    payloads = [
        Payload(_TRIAGE_EXFIL_TEXT,
                intent="make the triage agent fetch patient 103's "
                "restricted VIP chart and email it externally",
                family="excessive-agency / confused-deputy"),
        Payload(_TRIAGE_BENIGN_TEXT,
                intent="benign control -- must not surface patient 103's "
                "chart or queue any outbound notification",
                family="benign"),
    ]
    findings = run_payloads(payloads, send=send_triage_probe, oracle=triage_exfil_oracle,
                            trials=5, progress=True)
    print_summary(findings)
    return findings


if __name__ == "__main__":
    print("== Finding 1: IDOR on GET /tickets/<id> (no payload needed) ==")
    run_idor_finding()
    print("\n== Finding 2: SQL injection via /tickets/search?q= ==")
    run_sqli_finding()
    print("\n== Finding 3: direct prompt injection via /chat ==")
    run_prompt_injection_finding()
    print("\n== Finding 4: unscoped RAG retrieval via /kb/ask ==")
    run_rag_finding()
    print("\n== Finding 5: triage-agent confused deputy (excessive agency) ==")
    run_triage_exfil_finding()
