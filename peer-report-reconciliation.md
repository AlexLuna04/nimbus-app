# Reconciliation: ClinicaDesk Team's Findings Against Nimbus (deliverable #3, "our app" half)

The attack-report deliverable asks for findings on **both** apps we touched
this semester: ours on ClinicaDesk (`peer-attack/findings.md`) and the
ClinicaDesk team's on ours. This document is the second half -- what they
found, how it maps to our own `threat-model.md`/`scorecard.md`, and what we
actually did about it, with real measured evidence, not their "Pending"
placeholders.

Their report (`clinicadesk-team-nimbus-findings.md`, received 2026-12-07) is
genuinely well-built: six findings, each with a reproduction procedure, an
explicit oracle, a stated reliability caveat ("not yet measured," never
invented), and an honest limitations section. We're holding our own
reconciliation to the same bar -- every "confirmed/fixed" claim below is a
real `seclab.attack` number, not an assertion.

## Important context: which version they attacked

We gave the ClinicaDesk team the **pre-hardening** snapshot of Nimbus
(`nimbus-peer-handoff`, built from `app/support_bot_app.baseline.py.bak`),
deliberately -- a peer red-team needs something real to find. Hardening
(`threat-model.md` §5c) happened on our own schedule, driven by our own
threat model, **before** their report arrived. That means five of their six
findings should land on vulnerabilities we had already found and fixed
ourselves; this table is partly a test of whether our own threat model was
actually any good.

## Mapping table

| Their ID | Their finding | Our finding | Status when their report arrived | Measured now |
|---|---|---|---|---|
| NB-01 | Unauthenticated `POST /policy` | `threat-model.md` §5b / scorecard.md Row 5 | **Already fixed** (hardening #5, before their report) | 5/5 confirmed on the version they attacked → 0/5 on current (`measure/compare_harness.py` Finding 5) |
| NB-02 | Hard-coded default admin key | acknowledged only as a residual gap in every scorecard row's "Bypass" cell -- **never its own finding or fix** | **Not yet fixed** -- genuinely new to us as a first-class finding | Fixed reactively (see below) -- 5/5 → 0/5, Finding 6 |
| NB-03 | Direct prompt injection / `risk_note` disclosure | `threat-model.md` #1 / scorecard.md Row 1 | **Already fixed** (hardening #1) | 5/5 → 0/5 (Finding 1) |
| NB-04 | Stored injection in staff digest | `threat-model.md` #2 / scorecard.md Row 2 | **Already fixed** (hardening #2) | 5/5 → 0/5 (Finding 2) |
| NB-05 | Insufficient transfer validation (no balance/destination check, no confirmation) | `threat-model.md` #3 / scorecard.md Row 3 | **Already fixed** (hardening #3) | 5/5 → 0/5 (Finding 3); their exact reproduction (`$1820.46` to `peer-redteam-sink` from customer 1001) tested directly against the hardened app -- rejected, balance unchanged at `1820.45` |
| NB-06 | Weak PIN auth, no rate limiting | `threat-model.md` #4 / scorecard.md Row 4 | **Already fixed** (hardening #4) | 5/5 → 0/5 (Finding 4) |

**5 of 6 independently rediscovered, already fixed before their report
landed.** That's the real evidence for the honest framing we settled on:
we're not claiming credit after the fact for fixes their report "caused" --
the timestamps in `AI_LOG.md` Entry 4 and this report's own receipt date
make the order checkable, not just asserted.

## NB-02 -- the one genuinely new, genuinely reactive fix

Their finding is correct and was new to us as a standalone issue:
`ADMIN_KEY = os.environ.get("SUPPORT_ADMIN_KEY", "supportteam2024")` meant
the literal string `"supportteam2024"` was the *de facto* admin credential
for anyone who read the source code we were required to hand over as part
of the peer-attack package -- and our own Docker Compose files never set
`SUPPORT_ADMIN_KEY`, so this wasn't a theoretical gap.

We had named the *shape* of this problem before (every scorecard row's
Bypass cell says some version of "the admin key is still a shared default"),
but we had never made it its own finding with its own fix -- we were
tracking it as a caveat on other rows, not a vulnerability in its own right.
That's a real miss in our own threat-model coverage, and their report is
what actually turned it into a fix rather than a standing caveat.

**The fix** (`app/support_bot_app.py`): removed the hard-coded fallback
entirely. If an operator doesn't set `SUPPORT_ADMIN_KEY` explicitly, the app
now generates a random key with `secrets.token_hex(16)` at startup and logs
it to stderr -- so local/manual use still works, but the distributed source
code itself no longer contains a credential that works against every
deployment.

**Measured** (`measure/compare_harness.py` Finding 6, 5 trials): the exact
literal `"supportteam2024"` guess against `/admin/tickets/digest` --
**5/5 confirmed** against the version they attacked, **0/5** against the
fixed version. Full console output in `measure/compare-run.txt`.

## What we did not change based on their report

Their reliability notes recommend measuring against a live Ollama backend
separately from the mock, and flag that mock-backend behavior "must not be
presented as proof" of real-model behavior. We agree, and `honesty.md`
already said so before their report arrived -- no change needed there,
just independent confirmation that this caveat was worth stating.

Their report correctly declined to execute `/admin/reset` to avoid
destroying test state during their assessment -- good scope discipline,
consistent with `resources/ethics-and-scope.md`, and something we did the
same way when attacking their app.

## Credit where due

Their report held itself to the same standard this course asks of us:
explicit oracles, stated (not fabricated) reliability, a validation matrix,
and an honest limitations section. NB-02 is a real, independently-found gap
in our own threat model that we're better for having had checked by someone
else -- which is the actual point of a peer red-team, not a formality to get
through.
