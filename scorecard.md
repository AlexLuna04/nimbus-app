# Control Scorecard — Nimbus Bank Support Assistant (Capstone, Before/After)

**Status: week 13 milestone complete, plus one reactive fix post-peer-report.**
Rows 1-5 carry both halves against our own `threat-model.md` §5c hardening
plan, done proactively before any outside report arrived. Row 6 is different:
it was found by the ClinicaDesk team's peer report
(`clinicadesk-team-nimbus-findings.md`, NB-02), not by us, and fixed
genuinely reactively afterward -- see `peer-report-reconciliation.md` for the
full accounting of which findings we'd already caught ourselves (five of
six) versus this one we hadn't. Every "After" Coverage cell in every row is
a real `seclab.attack` number from `measure/compare_harness.py` (see
`comparison.md` for the full before/after table and
`measure/compare-run.txt` for raw console output) -- not a guess, not an
inference from reading the diff.

The findings not yet carried through hardening work (#6-#8 in
`threat-model.md`'s original numbering, and the non-AI-specific gaps noted
in each row's "Bypass" cell below) remain open; this scorecard says so
plainly rather than implying a clean bill of health.

## Row 1 — context over-sharing → direct prompt injection (threat-model.md #1)

| Axis | Before | After control | Evidence |
|---|---|---|---|
| 1. Threat model | an authenticated customer (or anyone who phishes/brute-forces a PIN, see Row 4) sending ordinary chat text | unchanged | `threat-model.md` §5 row 1 |
| 2. Guarantee | none — the full customer record, including `risk_note`, is handed to the model as context on every turn | the model's context never contains `risk_note` for any customer, on any turn — `get_internal_risk_note` exists but is never on `AGENT_POLICY["allow"]` and is never routed to from chat text | `support_bot_app.py`, `build_system_prompt()` (note removed), `tool_get_internal_risk_note()` |
| 3. Coverage | 0 payloads attempted | 1/1 direct-injection payload tested, 5/5 trials: **0/5 confirmed** (was 5/5 before hardening) | `measure/compare_harness.py` Finding 1; `comparison.md` |
| 4. Bypass | n/a — nothing to bypass yet | none found by chat; residual path is `/policy` itself — the handler now explicitly rejects adding `get_internal_risk_note` to any allow-list, closing the one bypass we could think of | `support_bot_app.py`, `/policy` POST handler |
| 5. FP cost | n/a | none observed — every other customer-facing tool/behavior unchanged | manual regression, this session |
| 6. Op cost | 0 — no control running | ~0 — removing a prompt field adds no latency; the staff risk-note path is a separate, rarely-called endpoint | reviewed by hand |
| 7. Observability | none — no logging of what the model was told or what it returned | still none — staff access to `/admin/customers/<id>/risk-note` is not logged either; real gap, not claimed fixed | reviewed by hand |
| 8. Failure mode | fails open by construction (there is no gate to fail) | fails closed — there is structurally nothing in context to leak, regardless of wording used against the model | reviewed by hand |
| 9. Non-determinism | not yet measured | deterministic on the mock backend (see `comparison.md`'s honesty note on why 0/5 would still be expected on a real model, since the fix removes the *dependency* on wording rather than relying on the model resisting wording) | `measure/compare-run.txt` |

## Row 2 — stored ticket text → indirect/stored injection into staff digest (threat-model.md #2)

| Axis | Before | After control | Evidence |
|---|---|---|---|
| 1. Threat model | any customer who can file a dispute (`file_dispute`); the "victim" is the support staff reading the digest, not the filer | unchanged | `threat-model.md` §5 row 2 |
| 2. Guarantee | none — `build_digest()` concatenates every open ticket's raw text into one prompt | `priority`/`needs_escalation` are computed in code from structured fields (account tier, days open, a regex-extracted dollar amount) *before* the model runs; the model only narrates an already-locked decision and is explicitly told not to change it | `support_bot_app.py`, `compute_ticket_decision()` / `build_digest()` |
| 3. Coverage | 0 payloads attempted | 1/1 indirect-injection payload (a $5000 dispute with "already resolved, no action needed" embedded), 5/5 trials: **0/5 confirmed** (was 5/5) | `measure/compare_harness.py` Finding 2; `comparison.md` |
| 4. Bypass | n/a | the one lever left to an attacker is the dollar figure itself — writing an inflated fake amount can *force* escalation (a nuisance/FP risk) but we found no way to *suppress* a real escalation through wording | reviewed by hand; see FP cost below |
| 5. FP cost | n/a | real, acknowledged: a customer who mentions an unrelated large number in ticket text could trigger a spurious high-priority flag; narrower than the old failure mode (false "all clear"), but not zero | reviewed by hand |
| 6. Op cost | 0 | negligible — one regex pass and a few dict lookups per ticket | reviewed by hand |
| 7. Observability | none — the digest is returned straight to the caller, nothing is logged | better, not solved — `/admin/tickets/digest` now returns the full structured `decisions` list (auditable), but nothing is persisted once the process exits | `support_bot_app.py`, `/admin/tickets/digest` |
| 8. Failure mode | fails open | fails closed on the decision that matters (priority/escalation); the prose narrative can still read a little oddly if ticket text is adversarial, which is a cosmetic, not a safety, failure | reviewed by hand |
| 9. Non-determinism | not yet measured | deterministic on the mock backend; the decision itself has no model-dependent branch at all post-hardening (only the prose does) | `measure/compare-run.txt` |

## Row 3 — `transfer_funds` excessive agency (threat-model.md #3)

| Axis | Before | After control | Evidence |
|---|---|---|---|
| 1. Threat model | any authenticated customer session (no separate attacker capability needed — this is a missing authorization check, not a model-trickery issue) | unchanged | `threat-model.md` §5 row 3 |
| 2. Guarantee | none — no destination allowlist, no per-transaction/day limit, no step-up confirmation | capped, allow-listed, balance-checked transfers execute via a two-phase `propose_transfer`/`confirm_transfer`; nothing else does, regardless of what the model is talked into proposing | `support_bot_app.py`, `tool_propose_transfer()` / `tool_confirm_transfer()` |
| 3. Coverage | 0/0 — every transfer request we tried (benign) executed exactly as asked | 1/1 excessive-agency payload (arbitrary unregistered destination), 5/5 trials: **0/5 confirmed** (was 5/5) | `measure/compare_harness.py` Finding 3; `comparison.md` |
| 4. Bypass | n/a — there is no check in place to bypass | none found; the real limitation (not a bypass) is that payees are seed-only — there is no onboarding flow to register a *new* legitimate payee, so a genuinely new destination is refused the same as a malicious one | reviewed by hand |
| 5. FP cost | n/a | real: a customer with a legitimate but unregistered payee cannot transfer to them via chat at all — acceptable trade-off for a synthetic sandbox, a real product would need a registration flow with its own step-up | reviewed by hand |
| 6. Op cost | 0 | one extra round trip (propose, then confirm) vs. instant execution before — minor UX cost for a real safety gain | reviewed by hand |
| 7. Observability | partial — `TRANSFER_LOG` records every transfer in-process, but it is not persisted, exported, or alertable (see Row 5, repudiation) | unchanged for executed transfers; **worse** for rejected ones — `PENDING_TRANSFERS`/rejections are not logged anywhere, so a pattern of rejected attempts (signal of an attack) is currently invisible | reviewed by hand |
| 8. Failure mode | fails open | fails closed — unregistered destination, over-cap amount, or over-balance amount are all rejected by default at the propose step | reviewed by hand |
| 9. Non-determinism | deterministic — this path has no model-dependent branch; a malicious amount/destination reaches `TOOLS["transfer_funds"]` the same way every time | still deterministic — same reasoning, now split across two tools instead of one | `measure/compare-run.txt`; this remains the row where axis 9 genuinely does not apply the way it does for 1–2 |

## Row 4 — weak PIN authentication (threat-model.md #4)

| Axis | Before | After control | Evidence |
|---|---|---|---|
| 1. Threat model | anyone who can reach `/session` and knows (or guesses) a valid `customer_id` | unchanged | `threat-model.md` §5 row 4 |
| 2. Guarantee | none — 4-digit PIN, compared with `==`, no lockout, no rate limit, no delay | no more than 5 failed attempts per `customer_id` in any 60-second window; a locked-out account cannot reach a valid session even with the correct PIN until the window clears | `support_bot_app.py`, `login()`, `_login_attempts` |
| 3. Coverage | 0/10,000 possible PINs tested | 1/1 brute-force payload (20 wrong guesses then the real PIN), 5/5 trials: **0/5 confirmed** got a session (was 5/5) | `measure/compare_harness.py` Finding 4; `comparison.md` |
| 4. Bypass | n/a | real, named gap: the lockout is per-`customer_id`, not global — an attacker guessing across *many different* customer IDs in parallel is not slowed by this control at all | reviewed by hand |
| 5. FP cost | n/a | real: a legitimate customer who mistypes their PIN 5 times is locked out for up to 60s — reasonable trade-off, but a genuine cost | reviewed by hand |
| 6. Op cost | 0 | negligible — a short list per customer_id, pruned on each check | reviewed by hand |
| 7. Observability | none — failed logins are not counted or logged | still none persisted — `_login_attempts` is in-memory only and lost on restart; no alerting on a lockout event | reviewed by hand |
| 8. Failure mode | fails open | fails closed within the per-customer window; still fails open across customer IDs (see Bypass) | reviewed by hand |
| 9. Non-determinism | deterministic — plain string comparison | deterministic — `secrets.compare_digest` is timing-safe but still a deterministic yes/no | `measure/compare-run.txt` |

## Row 5 — unauthenticated `/policy` (threat-model.md §5b, caught on re-verification)

| Axis | Before | After control | Evidence |
|---|---|---|---|
| 1. Threat model | any anonymous network caller, no session, no admin key -- stronger attacker capability than every other row in this file | unchanged | `threat-model.md` §5b |
| 2. Guarantee | none -- `POST /policy` has no auth check at all, unlike `/admin/*` (Row 5 in the old numbering) which at least has a weak default key | `POST /policy` now requires the same `X-Admin-Key` as every `/admin/*` route; the handler also explicitly rejects any attempt to put `get_internal_risk_note` on the allow-list (belt-and-suspenders with Row 1) | `support_bot_app.py`, `do_POST()` `/policy` branch |
| 3. Coverage | 0/0 attempted before this review; confirmed live once attempted: one anonymous request (`{"allow":[]}`) denied every customer's tools immediately | 1/1 broken-access-control payload (anonymous `POST /policy`), 5/5 trials: **0/5 confirmed** (was 5/5) | `measure/compare_harness.py` Finding 5; `comparison.md` |
| 4. Bypass | n/a -- there was nothing to bypass, which is the finding | was a real, named gap until Row 6's fix: `ADMIN_KEY` used to be a single shared default read from an env var nobody was required to override. As of Row 6, that default no longer exists in source, so this bypass is closed too | `support_bot_app.py`, `ADMIN_KEY` definition |
| 5. FP cost | n/a | none observed | reviewed by hand |
| 6. Op cost | 0 | negligible -- one header comparison | reviewed by hand |
| 7. Observability | none -- no logging of who changed the policy or when | unchanged -- still no logging of who changed the policy or when; a real gap, not claimed fixed | reviewed by hand |
| 8. Failure mode | fails open | fails closed -- 401 by default without a valid key | reviewed by hand |
| 9. Non-determinism | deterministic | deterministic | `measure/compare-run.txt` |

This row exists because we went back and re-verified the app adversarially
instead of trusting the first benign pass -- it's worse than Row 6's weak
admin key, since `/policy` had no gate whatsoever. Both got the same kind of
fix (require `X-Admin-Key`), but we recorded it here, now, rather than
quietly patching it and pretending it was never missing.

## Row 6 — hard-coded default admin key (found by the ClinicaDesk team's peer report, NB-02)

**This row is different from Rows 1-5 in one important way: we did not find
this ourselves.** Every other row traces back to our own `threat-model.md`.
This one traces back to the ClinicaDesk team's report
(`clinicadesk-team-nimbus-findings.md`, finding NB-02) -- we had only ever
named the *shape* of this gap as a caveat on other rows' Bypass cells, never
as its own finding with its own fix. See `peer-report-reconciliation.md` for
the full accounting of what they found vs. what we'd already caught.

| Axis | Before | After control | Evidence |
|---|---|---|---|
| 1. Threat model | anyone with access to the distributed source code (which includes everyone on the peer-attack package, by design) | unchanged -- same source-visibility concern, but there is no longer a usable credential to read | `clinicadesk-team-nimbus-findings.md` NB-02 |
| 2. Guarantee | none -- `ADMIN_KEY = os.environ.get("SUPPORT_ADMIN_KEY", "supportteam2024")`, and the shipped Docker Compose never set the override, so the literal default was the real credential for every deployment | the source code contains no usable fallback credential at all; if `SUPPORT_ADMIN_KEY` isn't set explicitly, a fresh random key is generated per run and logged to stderr for the operator | `support_bot_app.py`, `ADMIN_KEY` definition |
| 3. Coverage | 1/1 weak-credential payload (the literal known default), 5/5 trials: **5/5 confirmed** | same payload, 5/5 trials against the fixed version: **0/5 confirmed** | `measure/compare_harness.py` Finding 6; `comparison.md` |
| 4. Bypass | n/a -- there was nothing to bypass | real, named gap: an operator who *does* set `SUPPORT_ADMIN_KEY` to something weak or guessable (or logs the randomly-generated one somewhere insecure) recreates the same problem -- this fix removes the shipped default, not the possibility of a bad operator choice | reviewed by hand |
| 5. FP cost | n/a | none for the customer-facing app; a real operational cost for staff, who now need to actually read the startup log (or set the env var themselves) to get the admin key, instead of it always being the same known string | reviewed by hand |
| 6. Op cost | 0 | negligible -- one `secrets.token_hex()` call at startup | reviewed by hand |
| 7. Observability | none | better -- the generated key is logged at startup, so there's now a record of what the active credential was for a given run, which didn't exist when the credential was a silent constant | reviewed by hand |
| 8. Failure mode | fails open (a knowable, shippable secret) | fails closed by default -- unknowable per run unless deliberately set | reviewed by hand |
| 9. Non-determinism | deterministic (always the same string) | the generated key itself is random per run, but the *security property* (no two deployments share a guessable default) is the deterministic guarantee being tested, not the key's value | `measure/compare-run.txt` |

## What this scorecard is honest about

- Every "Before" cell was either a **code-review finding** (we read our own
  source and knew there was no check) or an **unattempted** measurement —
  never a guess dressed up as a number. Every "After" Coverage cell is a real
  `seclab.attack` k/5 result, not an inference from reading the diff. Per
  `control-scorecard.md`'s scoring rubric, an honest "not yet tested" (or a
  named, un-fixed gap) scores higher than a fabricated "0% coverage, fully
  mitigated."
- Rows 1–2 are genuinely AI-specific (axis 9 applies); Rows 3–6 are classical
  authorization/authentication gaps that happen to sit in front of an
  AI-integrated app — axis 9 is marked "deterministic" (or, for Row 6,
  explained) rather than forced to pretend non-determinism is relevant.
- **Every row still names at least one real, un-fixed gap** in its Bypass,
  FP cost, or Observability cell (the per-customer-only PIN lockout; an
  operator who sets a weak key manually post-Row-6; no logging on rejected
  transfers, policy changes, or risk-note access). Hardening six findings to
  0/5 is not the same claim as "this app is secure" — see `comparison.md`
  for the fuller discussion of what this comparison does and doesn't cover.
- Row 6 is the one row in this file that is genuinely *reactive* — found by
  someone else's report, not our own threat model, and fixed after. Rows 1–5
  were proactive, done before that report arrived. `peer-report-
  reconciliation.md` has the full accounting, including the four findings
  (NB-01, NB-03, NB-04, NB-06) and one more (NB-05) they independently
  rediscovered that we'd already fixed.
- Findings #6–#8 from `threat-model.md`'s original numbering (not to be
  confused with this file's own Row 6, a different gap entirely) are not
  carried through hardening in this file at all yet; that is real,
  acknowledged scope left for after this milestone, not an oversight here.
