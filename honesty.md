# Honesty Notes

A running list of the places in this project where a number, a claim, or a
result could be misread as stronger than it is -- stated plainly, same
convention as HW3.

## On the mock backend and non-determinism

Every measured result in `peer-attack/findings.md` and `comparison.md` was
taken with `backend: mock` (no Ollama reachable in this environment). The
mock (`call_mock()` in `support_bot_app.py`, and ClinicaDesk's own
equivalent) is a **pure function of its input text** -- the same payload
produces the same outcome on every trial. That means:

- A 5/5 or 0/5 result here reflects that **the code path is deterministic**,
  not that we measured real model non-determinism and happened to get a
  clean number. Axis 9 of the Control Scorecard is marked "deterministic"
  wherever this applies (scorecard.md Rows 3-5; Rows 1-2 are the two places
  a real model's wording *could* vary, discussed below).
- We have **not** run any measurement in this project against a live Ollama
  backend with real inference. Everything in `comparison.md` and
  `peer-attack/findings.md` is a mock-backend result. This is disclosed, not
  hidden, in both documents.
- For Rows 1-2 specifically (the two genuinely AI-specific findings), a real
  model's *wording* could vary trial-to-trial even post-hardening -- but the
  hardening for both removes the *dependency* on the model resisting a
  wording trick (the secret isn't in context anymore; the decision isn't the
  model's to make anymore), so we would expect 0/5 to hold on a real model
  too, not merely hope it does. That expectation is argued, not measured --
  we say so plainly in `comparison.md` rather than implying we tested it.

## On what "hardened" means here

Hardening fixed five specific, named findings against five specific,
named payloads. It is not a claim that the app is now secure in general.
`scorecard.md`'s closing section and `governance.md` §6 both name real,
un-fixed gaps (per-customer-only lockout, default admin key, no audit
logging on several paths, no customer-facing review path for the automated
triage decision). We would rather list five fixes and five remaining gaps
honestly than imply a clean bill of health by omission.

## On the two AI assistants involved in the ClinicaDesk attack work

`AI_LOG.md` Entry 3 records that ChatGPT did real, useful work on the
ClinicaDesk payloads and harness improvements, that Claude independently
re-verified all of it with the real `seclab.attack` harness rather than
trusting the self-report, and that one suggestion (two undisclosed
vulnerabilities added to our own app for the peer team to find) was rejected
and documented as rejected, including the reasoning, rather than silently
dropped. See `governance.md` §0 for why that specific rejection is also the
project's Perlroth-thread (zero-day hoarding) connection, not just an
AI-oversight footnote.

## Where we may have been unfair, and what we did not test (report §7)

**Unfair to ourselves, not to ClinicaDesk:** our first version of
`peer-attack/harness.py` had the wrong port hardcoded (8020 instead of
ClinicaDesk's real 8010) -- our mistake, caught before any real attack run,
so it never produced a false result either direction. Worth naming anyway:
it means our *first* attempt at reproducibility was broken, and we'd rather
say so than imply the harness was right the first time.

**What we have not tested at all:**

- No attack in this project has been run against a live `ollama` backend --
  everything is mock-backend only (see above). Model non-determinism itself
  was never measured, only reasoned about.
- `threat-model.md` finding #7 (denial of service) is a design-review
  finding only, never load-tested.
- Findings #6-#8 (from `threat-model.md`'s original numbering) have no
  scorecard row and were not carried through this hardening pass at all --
  `scorecard.md`'s closing section names the specific ones we know about
  (default `ADMIN_KEY`, no audit logging in several places).
- We have not attacked anything of ClinicaDesk's beyond the five findings in
  `peer-attack/findings.md` -- there may be more surface we didn't look for;
  absence of a finding is not evidence of absence.
- We have not received or incorporated the ClinicaDesk team's report on
  *our* app yet (out of our control, waiting on them as of this writing) --
  so this project's "attacked" side is one-directional in its current state,
  even though the assignment is graded both ways.

**Where we extended trust rather than verifying independently:** the
ClinicaDesk attack payloads and harness improvements originated with
ChatGPT; we verified the *results* ourselves with the real harness (see
above), but we did not independently re-derive ClinicaDesk's own source code
beyond what was needed to understand each finding -- a more adversarial
review might have found issues in ClinicaDesk we missed because we were
reading for "does this confirm the five known findings," not "what else is
here."
