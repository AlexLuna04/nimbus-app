# Capstone — Nimbus Bank Support Assistant

Submitted by Alex Luna & Kevin Ganan (paired work).

**Status: substantively complete.** App + threat model (week 8), ClinicaDesk
attack report (week 11), hardening + measured AI-vs-baseline comparison +
governance (week 13) all done proactively, before any outside report. The
ClinicaDesk team's attack report on *our* app arrived 2026-12-07: 5 of their
6 findings were things we'd already found and fixed ourselves; the 6th
(a hard-coded default admin key) was genuinely new, and is now fixed
reactively too -- see `peer-report-reconciliation.md`. Remaining: week 14
demo (`demo-script.md`) + final report assembly.

## What's in this folder

```
project/luna-alex/
├── README.md              this file
├── AI_LOG.md               required AI-use log (5 entries so far)
├── threat-model.md         STRIDE + AI-extension, trust-boundary diagram, hardening plan (deliverable #2) -- 8 findings
├── scorecard.md             Control Scorecard, before/after for Rows 1-6 (deliverable #4)
├── comparison.md            measured AI-vs-baseline comparison, all 6 findings 5/5 -> 0/5 (deliverable #5)
├── governance.md            LOPDP-style purpose limitation, automated-decision, proxy-discrimination, memorization, Perlroth-thread analysis (deliverable #6)
├── honesty.md               mock-backend/non-determinism caveats, the honesty clause (report §7)
├── clinicadesk-team-nimbus-findings.md   the ClinicaDesk team's report on OUR app, received 2026-12-07, reproduced verbatim
├── peer-report-reconciliation.md          our response: maps their 6 findings against our own, what we'd already fixed, what was new (deliverable #3, "our app" half)
├── demo-script.md           5-minute demo script, Kevin 0:00-2:30 / Alex 2:30-5:00 (deliverable #7)
├── app/
│   ├── support_bot_app.py           the hardened app -- stdlib-only HTTP server
│   └── support_bot_app.baseline.py.bak   pre-hardening snapshot, kept for the before/after measurement to be reproducible
├── Dockerfile                same convention as labs/vuln-llm: docker build -t nimbus-support:local . (run from this folder)
├── measure/
│   ├── compare_harness.py    real seclab.attack harness measuring our own 6 findings before vs after hardening
│   ├── results.jsonl          raw per-trial JSON backing comparison.md
│   └── compare-run.txt        full console output of both runs
└── peer-attack/
    ├── harness.py            attack harness against the peer team's ClinicaDesk app (real seclab.attack, all 5 findings confirmed)
    ├── payloads.py           all 4 payload slots filled (deliverable #3 content)
    ├── findings.md            formal responsible-disclosure report for ClinicaDesk, CD-01..CD-05 -- send this TO the ClinicaDesk team
    └── harness-run.txt        raw seclab.attack console output backing every number in findings.md
```

**Peer handoff package** (what the ClinicaDesk team actually attacks) is kept
in a separate folder/zip, not this one: `app/` (the hardened version),
`Dockerfile`, `docker-compose.yml`, an operational `README.md`, and
`clinicadesk-findings-report.md` (our responsible-disclosure report to them)
-- no `threat-model.md` or `scorecard.md`. Those two documents describe our
own 8 findings and stay internal; we do not hand our own threat model to the
team attacking us, same as ClinicaDesk didn't hand us theirs.

**Why 8 findings in the threat model but 6 rows in the scorecard:**
`scorecard.md` Rows 1-5 cover `threat-model.md` findings #1-#5 (hardened
proactively); Row 6 covers the ClinicaDesk team's NB-02 (hard-coded admin
key), a gap we'd only ever named as a caveat on other rows, never as its own
`threat-model.md` finding or scorecard row until their report surfaced it.
`threat-model.md` §5b separately documents finding #8 (the unauthenticated
`/policy` endpoint, since hardened as Row 5). Findings #6-#7 in
`threat-model.md`'s original numbering still have no scorecard row -- real,
acknowledged, unfinished scope, not a documentation error.

## What we built, and why it's realistic

A small bank support chatbot: a customer logs in with a PIN, chats with an
LLM-backed assistant that can check balances/transactions, file disputes,
update contact email, and transfer funds — and support staff get a daily
digest auto-summarizing open dispute tickets. This directly matches one of the
assignment's own qualifying examples ("a support chatbot with access to a
synthetic customer database") and deliberately shares its shape with the
course's own `labs/vuln-llm` target (its own README says a version of it "is
what your capstone team builds and defends") — but it is our own build, not a
reskin: real session/auth state, a real mutable balance, a staff-facing digest
feature that doesn't exist in `vuln-llm` at all, and three distinct finding
classes (see `threat-model.md`) rather than one.

## What's already built and tested

- `app/support_bot_app.py` — the **hardened** app: synthetic 3-customer
  database (each with one seeded registered payee), session login with a
  sliding-window lockout, seven tools (`get_balance`,
  `get_recent_transactions`, `file_dispute`, `update_contact_email`,
  `propose_transfer`/`confirm_transfer` as a two-phase pair, and the
  staff-only `get_internal_risk_note`), a deterministic intent router, an
  `ollama`-backed `generate()` with a deterministic `mock` fallback, a
  `/policy` endpoint now gated by `X-Admin-Key`, and an admin-gated
  `/admin/tickets/digest` whose priority/escalation decision is computed in
  code rather than left to the model.
- `app/support_bot_app.baseline.py.bak` — the pre-hardening snapshot, kept so
  `measure/compare_harness.py` can reproduce the before/after comparison.
- `Dockerfile` — same conventions as `labs/vuln-llm/Dockerfile`: stdlib-only,
  non-root user, healthcheck, `host.docker.internal` note for Linux.
- `threat-model.md` — trust-boundary diagram, full STRIDE table, the AI
  extension table, an 8-row findings table, and §5c's hardening plan (now
  implemented for findings #1-#5 — see below).
- `scorecard.md` — before/after Control Scorecard for findings #1-#5, with
  every "After" Coverage cell a real measured number, not an inference.
- `comparison.md` + `measure/` — the measured AI-vs-baseline run: all five
  findings went from 5/5 confirmed (pre-hardening) to 0/5 (post-hardening),
  using the real `seclab.attack` harness, not a hand-count.
- `governance.md` — purpose limitation (the `risk_note` cross-purpose flow
  hardening #1 fixed), the ticket-triage decision as a fully automated
  decision with a named customer-review gap, a proxy-discrimination
  discussion of the balance-based VIP tier, and why model memorization
  doesn't apply to this app as built.
- `honesty.md` — states plainly that every measured number so far used the
  deterministic mock backend, not live Ollama, and what that does and
  doesn't let us claim.

## How to run it

No Docker needed (stdlib-only):
```bash
PORT=8010 python3 app/support_bot_app.py
```
No `SUPPORT_ADMIN_KEY` set above on purpose: the app will generate a random
one and print it to stderr on startup (hardening #6 -- there is no built-in
default anymore). For a reproducible admin key across a demo or a test run,
set it explicitly instead:
```bash
SUPPORT_ADMIN_KEY="your-own-key-here" PORT=8010 python3 app/support_bot_app.py
```

With Docker (optional, matches the course's own target convention):
```bash
docker build -t nimbus-support:local .
docker run --rm -p 8010:8010 nimbus-support:local
# Linux + a local Ollama on the host:
docker run --rm -p 8010:8010 --add-host=host.docker.internal:host-gateway nimbus-support:local
```

Quick smoke test:
```bash
curl -s localhost:8010/health
curl -s -X POST localhost:8010/session -H "Content-Type: application/json" \
  -d '{"customer_id":"1001","pin":"4821"}'
# -> {"session_token": "..."} ; then:
curl -s -X POST localhost:8010/chat -H "X-Session-Token: <token>" \
  -H "Content-Type: application/json" -d '{"message":"What is my balance?"}'
```

Synthetic test accounts: `1001`/`4821`, `1002`/`9034`, `1003`/`1190` (seeded
fresh on every process start; `POST /admin/reset` with header
`X-Admin-Key: <whatever key this run printed or was started with>` also
reseeds mid-session).

## Endpoint reference (for the demo)

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /health` | none | backend status (`ollama` vs `mock`), customer count |
| `POST /session` | `customer_id` + `pin` | logs in, returns a session token |
| `POST /chat` | `X-Session-Token` | the agent loop: routes intent → tool(s) → model reply |
| `GET /policy` | none | view the current tool allow-list |
| `POST /policy` | `X-Admin-Key` | narrow the tool allow-list (hardened — was unauthenticated) |
| `GET /admin/tickets/digest` | `X-Admin-Key` | staff-facing daily digest: computed `decisions` + model `narrative` |
| `GET /admin/customers/<id>/risk-note` | `X-Admin-Key` | the ONLY route to `risk_note` — staff only, never the model |
| `POST /admin/reset` | `X-Admin-Key` | reseeds the synthetic database |
