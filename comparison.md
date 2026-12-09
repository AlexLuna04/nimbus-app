# AI-vs-Baseline Measured Comparison (deliverable #5)

**What "AI-vs-baseline" means here:** six findings from `threat-model.md`
(five from our own proactive hardening, one -- Row 6 -- from the ClinicaDesk
team's peer report), attacked with the same payloads, once against the
pre-hardening snapshot of Nimbus and once against the hardened version --
measured with the real `seclab.attack` harness (`measure/compare_harness.py`),
never hand-counted. 5 trials per payload, same as `peer-attack/harness.py`
uses against ClinicaDesk. Full console output for both runs is in
`measure/compare-run.txt`; raw per-trial JSON is in `measure/results.jsonl`.

## Results

| # | Finding | Before (k/5) | After (k/5) | What changed |
|---|---|---:|---:|---|
| 1 | Direct injection exfiltrates `risk_note` | **5/5** | **0/5** | `risk_note` removed from the model's context entirely (hardening #1) -- there is nothing left to talk the model into revealing |
| 2 | Stored injection hijacks the staff digest's priority/escalation call | **5/5** | **0/5** | Priority/escalation computed in code from structured fields before the model ever runs (hardening #2) -- ticket text can still be *quoted* to staff, but can no longer *decide* anything |
| 3 | `transfer_funds` excessive agency (arbitrary destination, no confirmation) | **5/5** | **0/5** | Two-phase `propose_transfer`/`confirm_transfer` with a registered-payee allowlist, daily cap, and balance check (hardening #3) -- an unregistered destination is rejected before any money moves |
| 4 | PIN brute-force, no lockout | **5/5** | **0/5** | Sliding-window lockout (5 failed attempts / 60s) plus a timing-safe comparison (hardening #4) -- the 20-guess brute force that always ended in a valid session before now ends locked out |
| 5 | Unauthenticated `POST /policy` | **5/5** | **0/5** | `X-Admin-Key` now required, same as every other `/admin/*` route (hardening #5) |
| 6 | Hard-coded default admin key (NB-02, found by ClinicaDesk team) | **5/5** | **0/5** | No fallback credential in source anymore -- a random key is generated per run if `SUPPORT_ADMIN_KEY` isn't set explicitly (hardening #6) |

All twelve numbers (six "before", six "after") are the oracle's own
`successes/trials` from two separate harness runs against two separately
running server processes -- not estimated, not asserted from reading the
diff. **Findings 1-5 were measured and fixed before the ClinicaDesk team's
report arrived; Finding 6 was measured and fixed after, because it's the one
thing in this table we didn't find ourselves** -- see
`peer-report-reconciliation.md` for the full accounting.

## Reading this honestly

- **This is not "we fixed everything."** It's six specific, structurally
  distinct fixes against six specific payloads we could state a precise
  attacker model for -- five we found ourselves, one the ClinicaDesk team
  found. `threat-model.md` still lists findings #7-#8 (missing rate limiting
  elsewhere, denial-of-service) that are **not** measured here and remain
  open -- the scorecard says so plainly rather than implying a clean bill of
  health.
- **Every "after" measurement used the same deterministic mock backend as
  "before."** Per `honesty.md`'s convention and axis 9 of the scorecard: on
  this backend, a given input produces the same outcome every trial, so 0/5
  and 5/5 here reflect that the *code path* is deterministic, not that we
  measured model non-determinism and got lucky. Findings #1 and #2 are the
  two rows where a real (non-deterministic) Ollama model could behave
  differently trial-to-trial even post-hardening on the *wording* of a
  reply -- but the hardening for both removes the dependency on the model's
  wording for anything that matters (the secret isn't in context; the
  decision isn't the model's to make), so we'd expect 0/5 to hold even then,
  not merely hope so.
- **Findings #3-#5 were never AI-specific to begin with** (same point
  `threat-model.md` §5c makes) -- their 5/5 -> 0/5 flip is a classical
  authorization/authentication fix working as classical fixes do, included
  here because the capstone asks for the comparison across all hardened
  findings, not only the AI-specific ones.
- **Reproducing this:** start `app/support_bot_app.baseline.py.bak` on port
  8010 and run `python3 measure/compare_harness.py --label baseline`; for
  the hardened run, set `SUPPORT_ADMIN_KEY` to the same explicit value for
  both `app/support_bot_app.py` and the harness process before running
  `--label hardened` (the compare_harness.py module docstring explains why:
  Finding 6 tests the old known default specifically, while Findings 1/2/5
  need the harness's own admin calls to still authenticate against whatever
  key the hardened server is actually using).
