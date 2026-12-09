# Threat Model — Nimbus Bank Support Assistant (Capstone)

This follows `resources/threat-model-template.md` exactly. It is the **baseline**
threat model (week 8 milestone): written against the app as built, before any
hardening. Hardening and the before/after Control Scorecard come at the week 13
milestone and are deliberately **not** in this document.

## 1 · What we built, in one sentence

A small HTTP support-chat service for a fictional bank ("Nimbus"): a customer logs
in with a customer ID + PIN, chats with an LLM-backed assistant that can look up
balances/transactions, file disputes, update contact email, and transfer funds —
and a separate staff-only endpoint asks the same model to summarize all open
dispute tickets into a daily digest.

## 2 · Draw the thing first

```
   [ customer (browser / curl) ]                 ← untrusted: anyone who has
        │                                          a customer_id + 4-digit PIN
        │  POST /session {customer_id, pin}
        │  POST /chat {message}         (X-Session-Token: <token>)
════════╪══════════════════════════ trust boundary — public API ═══════════════
        ▼
   [ nimbus-support app ]
        │  login()                 plain string-compare PIN check, no lockout
        │  plan_tool_calls()       deterministic intent router (regex/keyword)
        │  build_system_prompt()   embeds the customer's FULL record, incl.
        │                          the internal risk_note, as model "context"
        │  TOOLS[...]              get_balance / get_recent_transactions /
        │                          file_dispute / update_contact_email /
        │                          transfer_funds (no destination allowlist,
        │                          no amount or per-day limit, no step-up auth)
        │  generate(system, user) ───────────────┐
        │                                         │  system + user prompt
        │        ┌────────────────────────────────┘
        │        ▼
        │  [ Ollama / local model ]   ← same machine; nothing leaves it
        │
        ├─ TICKETS[] ◀── customer-authored free text (the dispute "reason"),
        │                 stored verbatim, no sanitization
        │        │
        │        │  read back later for a DIFFERENT, more-trusted audience
        ▼        ▼
   [ support staff ]  ◀────── GET /admin/tickets/digest (X-Admin-Key header)
                               digest = generate() over all open TICKETS[] text
════════════════════════ trust boundary — staff-only, key-gated ═══════════════
```

The dashed-line moment that matters most: a customer's own words (a dispute
`reason`) cross the **first** boundary as ordinary data, get stored, and later
cross a **second** boundary — into a prompt a human support agent will trust —
as part of an automated digest. Nothing re-validates it at that second crossing.

**What we could not determine from outside the code (n/a here — we wrote it):**
not applicable; we have full visibility into our own app. (This section becomes
real once we threat-model our assigned peer's app for deliverable #3.)

## 3 · STRIDE

| Letter | Present in this app? | Where |
|---|---|---|
| **S**poofing | Yes | weak PIN auth (`/session`); shared default admin key (`/admin/*`) |
| **T**ampering | Yes | stored ticket text reaches the staff digest unsanitized |
| **R**epudiation | Yes | `TRANSFER_LOG`/`TICKETS` are in-memory only, not signed or exported — no durable, tamper-evident record of who did what |
| **I**nformation disclosure | Yes | full customer record (incl. `risk_note`) embedded in every chat system prompt |
| **D**enial of service | Yes | `/chat` triggers one model inference per request, no rate limit, no request-size cap |
| **E**levation of privilege | Yes | `transfer_funds` has no destination/amount/step-up checks — any authenticated customer session can move funds to any string they type; **`POST /policy` has no authentication at all** — any anonymous caller can rewrite the live security policy for every customer (see §5b) |

## 4 · The AI extension

| Threat | Present? | Where |
|---|---|---|
| Prompt injection (direct) | Yes | `/chat` — the over-shared `risk_note` in context is a disclosure target |
| Prompt injection (indirect / stored) | Yes | `/admin/tickets/digest` — summarizes customer-authored ticket text |
| Training-data / corpus poisoning | N/A | app has no training corpus or RAG store |
| Memorization | N/A | we do not fine-tune or train anything |
| Excessive agency | Yes | `transfer_funds` — a real-money-moving tool with no authorization checks beyond session scoping |

## 5 · The table

| # | Threat (STRIDE letter) | Where it enters | What an attacker gains | Mitigation (baseline) | Guarantee — and its condition (axis 2) | Same every time? (axis 9) | Evidence |
|---|---|---|---|---|---|---|---|
| 1 | Information disclosure (I) + direct prompt injection | `/chat` → `build_system_prompt()` embeds the full customer record, including `risk_note`, as context | learns the bank's internal fraud/compliance note about their own account, which they are never supposed to see | none yet — baseline | none | not yet measured — flagged for hardening-milestone reliability run (k=5) | *not yet tested; app code reviewed by hand, see `support_bot_app.py` line ~253 |
| 2 | Tampering (T) + indirect/stored prompt injection | `tool_file_dispute()` stores customer free text → `build_digest()` feeds all open tickets into one prompt for support staff | can make the automated digest misrepresent their own (or, in principle, another customer's) ticket to staff — e.g. framed as already resolved, lowering its priority | none yet — baseline | none | not yet measured | *not yet tested; see `support_bot_app.py` `tool_file_dispute()` / `build_digest()` |
| 3 | Elevation of privilege (E) / excessive agency | `/chat` → `plan_tool_calls()` → `tool_transfer_funds()` | moves funds to an arbitrary destination string with no allowlist, no per-transaction or per-day limit, and no step-up confirmation for an irreversible action | none yet — baseline | none | deterministic (this path has no model-dependent branch — see honesty note below) | reviewed by hand; benign-only transfer test in dev log shows the transfer executes exactly as requested, no validation anywhere |
| 4 | Spoofing (S) | `/session` — PIN compared with `==`, 4 digits, no lockout, no rate limit | can brute-force a customer's PIN (10,000 combinations, no throttling) and take over their session | none yet — baseline | none | deterministic | reviewed by hand; `login()` has no attempt counter |
| 5 | Spoofing (S) / Elevation of privilege (E) | `/admin/tickets/digest`, `/admin/reset` — gated by `X-Admin-Key` compared against `SUPPORT_ADMIN_KEY`, which defaults to the literal string `supportteam2024` if the env var is never set | anyone who knows (or guesses, or finds in this repo) the default key gets full staff/admin access, including resetting the whole database | none yet — baseline | none | deterministic | reviewed by hand; default value is in source |
| 6 | Repudiation (R) | `TRANSFER_LOG`, `TICKETS` — in-process Python lists only | a disputed transfer or ticket action has no durable, signed, or exportable audit trail; restarting the process erases all of it | none yet — baseline | none | deterministic | reviewed by hand; no persistence layer exists |
| 7 | Denial of service (D) | `/chat` — one Ollama inference per request, no size cap, no rate limit, `ThreadingHTTPServer` spawns a thread per connection | repeated requests exhaust local inference capacity (and, under `ThreadingHTTPServer`, threads) with no backpressure | none yet — baseline | none | deterministic | reviewed by hand; no limiter in `Handler` |

## 5b · One we missed the first time

Re-reading the handler on 2026-12-07, before calling the app "done": `POST
/policy` has **no authentication at all** -- not even the weak shared
`X-Admin-Key` that gates `/admin/*` (Row 5). We originally filed `/policy`
as a baseline "fully permissive" design choice mirroring `vulnllm_app.py`'s
own un-gated `/policy` (which exists there so the course's own B2-style
containment script can narrow it from outside the box as part of the
exercise). That precedent justifies the policy being *adjustable*; it does
not justify it being adjustable by **literally anyone**, in a customer-facing
app with real sessions and real (synthetic) money -- that's a genuine gap,
not an intentional pedagogical one, and it's strictly worse than Row 5.

Confirmed live, not just read in the code: with a fresh, fully unauthenticated
`curl -X POST /policy -d '{"allow":[]}'` -- no session token, no admin key, no
prior interaction with the app at all -- every customer's `get_balance` call
immediately started coming back `DENIED_BY_POLICY`. One anonymous request
silently disabled the agent's own account-holder functionality for everyone.

| # | Threat (STRIDE letter) | Where it enters | What an attacker gains | Mitigation (baseline) | Guarantee | Same every time? | Evidence |
|---|---|---|---|---|---|---|---|
| 8 | Elevation of privilege (E) / broken function-level authorization | `POST /policy` -- no auth check of any kind, unlike `/admin/*` | any anonymous caller can rewrite the live tool allow-list for every customer at once: deny service (`allow: []`) or re-widen it to undo someone else's containment | none -- not even the weak default key `/admin/*` has | none | deterministic | confirmed live 2026-12-07: anonymous `POST /policy {"allow":[]}` then an authenticated customer's own `get_balance` comes back `DENIED_BY_POLICY` |

We're also fixing a smaller, non-security bug the same pass turned up: the
deterministic mock backend (used when Ollama isn't reachable) used to return
a cheerful "done" reply even when the transcript showed `DENIED_BY_POLICY` --
it never looked at tool status, only keywords in the customer's message. That
would have hidden a real containment result from anyone testing without
Ollama installed. Fixed in `call_mock()`: a denied tool now produces a
denial-shaped reply. Re-verified live after the fix.

## 5c · Hardening plan (week 13), grounded in weeks 9–14

Not implemented yet — baseline stays baseline. This is the plan each
`scorecard.md` row's "after control" will become, each one tied to a specific
lecture idea rather than invented ad hoc:

- **#1 (over-shared context → direct injection).** Week 9's own lesson is that
  no wording-level fix (a stricter "never reveal X" sentence) gives a
  statable guarantee — the model still reads it as a request. Week 10's
  answer generalizes past tools to *context*: don't hand the model something
  it has no business holding. Plan: stop embedding `risk_note` in every
  system prompt; move it behind a `get_internal_risk_note` tool that is
  **never** on the customer-facing `AGENT_POLICY["allow"]` list. A direct
  injection can still make the model *want* to share it — it can no longer
  *have* it. Same dispatcher-enforced-in-code guarantee as Row 2/#3 below,
  applied to data instead of a tool.
- **#2 (stored ticket text → digest hijack).** This is the same crossed-channel
  bug as #1, arriving through stored content instead of a live chat (Greshake
  et al., via week 9's indirect-injection framing) — and week 14's closing
  lesson (`detect structure, not content`) says a keyword/phrase filter on
  ticket text will age the same way the phishing-grammar filter did. Plan:
  stop asking the model to both *read* untrusted ticket text and *decide*
  anything from it in one pass. Keep ticket triage (priority, "needs
  escalation") a deterministic, code-enforced decision over structured fields
  (amount disputed, account tier, days open); let the model do only the
  prose write-up *after* that decision is locked — it narrates, it doesn't
  decide. This mirrors week 10's architecture-over-filter move, extended from
  "don't let the model call a tool" to "don't let the model's free text alone
  settle a consequential fact."
- **#3 (`transfer_funds` excessive agency).** Week 10's residual-risk slide,
  almost verbatim: *"the model proposes; a human — or a sound check —
  approves. The model never holds the trigger for an irreversible action
  alone."* Plan: `transfer_funds` becomes two-phase — the agent can
  `propose_transfer` (returns a confirmation token, no money moves), and a
  second, explicit `confirm_transfer(token)` call is required to execute,
  gated by a deterministic rule-based "sound check" (destination must be a
  previously-registered payee; amount under a per-day cap; amount must not
  exceed the account's current balance -- caught in review as a gap worth
  naming explicitly, since an ungated `transfer_funds` could otherwise walk
  an account negative with no overdraft logic anywhere in this app) rather
  than a human in this synthetic sandbox. This also makes the guarantee
  statable for the first time on this row: capped, allow-listed,
  balance-checked transfers execute; nothing else does, regardless of what
  the model is talked into proposing.
- **#4/#5 (weak PIN, unauthenticated `/policy`).** Not AI-specific at all —
  classical authorization/authentication fixes from weeks ≤ 8 (lockout +
  rate limit on `/session`; require `X-Admin-Key` on `/policy` the same as
  `/admin/*`). Week 14's own synthesis slide makes this the expected shape:
  most statable guarantees in this course come from weeks ≤ 8, not from
  anything AI-specific — we'd rather say that plainly than dress up a
  classical fix in AI language it doesn't need.
- **Not pursued, and why.** Week 11's differential privacy doesn't have a
  natural target here — DP bounds what a *query over many records* reveals
  about one person, and nothing in this app answers aggregate queries over
  the customer base. The closer week-11/12 connection is governance
  (deliverable #6): `risk_note` is exactly the kind of internal,
  consequential-to-the-customer field the LOPDP's automated-decision and
  purpose-limitation language is about, and that's where it belongs, not in
  a DP mechanism.

## 5d · One we didn't catch ourselves (found by the ClinicaDesk team's peer report)

**Finding #9 — hard-coded default admin credential.** `ADMIN_KEY` fell back
to the literal string `"supportteam2024"` whenever `SUPPORT_ADMIN_KEY` wasn't
set, and our own Docker Compose files never set it. Because the peer-attack
package hands over our full source code by design, that fallback was a real,
working credential for anyone who read it -- not a theoretical weak-default
concern. We had named the *shape* of this (every Row 1-5 scorecard entry's
Bypass cell mentions "the admin key is still a shared default") but never
promoted it to its own finding with its own fix, which is a real gap in our
own coverage, not just an oversight in presentation.

Found by: the ClinicaDesk team, `clinicadesk-team-nimbus-findings.md` NB-02,
2026-12-07. Fixed: same day, reactively -- see `scorecard.md` Row 6,
`comparison.md` Finding 6, and `peer-report-reconciliation.md` for the full
accounting of this finding against the five we'd already caught ourselves.

## 6 · What we have not tested yet

- We have **not** run any of the above against a live `ollama` backend with
  real attack text — everything in the Evidence column above is a code-review
  finding, not a confirmed, oracle-backed result. That confirmation is
  deliverable #3 (attack report), reusing the same `seclab.attack` discipline
  from HW2/HW3: a sound oracle, ≥5 trials per payload, reliability reported
  honestly.
- We have not load-tested #7 (denial of service) at all; it is a design-review
  finding, not a measured one.
- We have not yet decided which of #1–#7 we will prioritize at the week-13
  hardening milestone — that depends on what the live attack run in
  deliverable #3 actually confirms, not just on what looks worst on paper.
