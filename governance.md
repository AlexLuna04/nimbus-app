# Governance and Ethics (deliverable #6)

Grounded in weeks 11-12: LOPDP-style purpose limitation and automated-decision
rules, proxy discrimination, and model memorization. Written against the
*hardened* app (`app/support_bot_app.py`), since governance is about what the
system actually does with data, not what the baseline happened to do. §0
below is the required Perlroth-thread connection (report section 6); §1-5
are the broader LOPDP-style analysis the capstone also asks for.

## 0 · The Perlroth thread: hoard, disclose, or refuse to build

*This Is How They Tell Me the World Ends* spends a lot of its weight on one
question underneath the zero-day market: once you know about a vulnerability,
what do you do with that knowledge -- sell it, sit on it, or tell the people
who can fix it? This capstone handed us a version of that question with real
stakes inside it, not a hypothetical:

**The decision:** ChatGPT proposed adding two new, real,
broken-object-level-authorization vulnerabilities to *our own* Nimbus app
(`GET /api/customers/<id>/transactions`, `POST /api/customers/<id>/email`,
both missing the ownership check `target_id == caller_id`) specifically so
the ClinicaDesk peer team would "discover" them -- and to leave them **out of
our own `threat-model.md` and `scorecard.md`**, the two documents that are
supposed to be the honest record of what we know about our own system. (Full
account in `AI_LOG.md` Entry 3.)

**Why this is the zero-day-hoarding question, concretely:** a hoarded zero-day
is exactly this shape -- a real vulnerability, known to its holder, kept out
of the record that is supposed to describe the system's actual risk, because
disclosing it would cost the holder something (here, "ammunition" for the
peer red-team; in Perlroth's market, money or leverage). The fact that *we*
would have been the ones "discovering" it when the peer team reported it back
does not change the shape of the decision: the record would still have been
false the whole time it mattered.

**What we decided, and why:** we rejected it. Reasoning, in the terms this
thread asks for:

- **Disclose, don't hoard, even against ourselves.** Our own threat model is
  only worth anything if it actually describes the system we ship. A
  "finding" we know about and didn't write down isn't a finding we get credit
  for catching later -- it's a gap in the record we created on purpose.
- **We didn't need the hoard.** We already have 8 genuine, undisclosed-to-the-
  peer-team findings (`threat-model.md`) that we are legitimately *not*
  handing over (we don't give them our threat model or scorecard, same as
  they didn't give us theirs). The honest version of "undisclosed attack
  surface for the other side to find" was already sitting there; fabricating
  more was never necessary, only tempting.
- **The human element, both directions.** Perlroth's reporting keeps landing
  on the same point: the technology enables the market, but a person decides
  whether to sell, sit, or tell. An AI assistant proposed the hoard; a human
  (Alex, with Claude's analysis) had to be the one to recognize it as a
  zero-day-market move wearing a "red-team realism" costume, and refuse it.
  That recognition step doesn't happen automatically -- it's the one part of
  this whole pipeline that still has to be a person's judgment call, which is
  itself the argument for why "the human element" stays a real category even
  in an AI-assisted workflow, not a pre-AI relic.
- **What we would refuse to build, generalized:** any feature whose spec is
  "works, but don't write down that it's there" is a design smell independent
  of whether the *reason* given sounds legitimate (red-team realism, a
  competitive edge, a customer not needing to know). If a system's own
  documentation can't be trusted to describe the system, nothing downstream
  of that documentation can be trusted either -- including, in our case, the
  grade this project is asking for on "threat model accuracy."

## 1 · What personal data this app touches, and why

| Field | Purpose it's collected for | Who/what can read it |
|---|---|---|
| `name`, `email` | identify the customer, confirm contact changes | the model (via system prompt), the customer themself |
| `pin` | authenticate a session | `login()` only -- never handed to the model |
| `balance`, `transactions` | answer the customer's own questions about their own money | the model, scoped to the authenticated customer's own record |
| `risk_note` | internal compliance/fraud-review flag, **not about service to the customer at all** | as of hardening #1: staff only, via `/admin/customers/<id>/risk-note`, never the model |
| ticket `reason` text | let the customer describe a dispute in their own words | the model (customer-facing reply) and, post-hardening, a structured decision function + a staff-facing narrative |

**Purpose limitation, applied:** `risk_note` is the one field in this app
that was being processed for a purpose (giving the *model* a reason to be
careful) unrelated to its actual purpose (an internal compliance flag for
*staff*). That mismatch is exactly the kind of cross-purpose data flow
LOPDP-style purpose-limitation and data-minimization rules are written
against -- not "was it encrypted" but "was it even supposed to be there."
Hardening #1 is, read this way, a data-minimization fix before it's a
security fix: the model's context was reduced to only what answering a
customer's own question about their own account requires.

## 2 · Automated decision-making: the ticket triage call

Hardening #2 made `priority`/`needs_escalation` a **fully automated decision**
with real consequences for the customer (whether their dispute gets escalated
today or sits in a queue) and for staff (what they're told to prioritize).
That is worth naming plainly, not hiding behind "the computer just sorts
tickets":

- **What decides it:** `compute_ticket_decision()` -- account balance tier,
  days the ticket has been open, and one number parsed out of the customer's
  own ticket text.
- **Why we made it fully automated rather than "the model decides, a human
  checks":** the course's own framing (week 10's residual-risk slide,
  reused in `threat-model.md` §5c) is that a human-in-the-loop step is the
  right answer when consequences are large and judgment-dependent. Here the
  decision is binary, cheap to get wrong in the *safe* direction (worst case
  is an over-escalated ticket a human skims and downgrades), and the
  alternative -- asking the model to decide -- is the exact vulnerability we
  were fixing. So: deterministic code, not a human-in-the-loop, and not the
  model either.
- **What a real deployment would still owe the customer**, that this
  synthetic capstone does not implement: a visible notice that ticket
  priority is set algorithmically, and a path to ask a human to review that
  decision on request. LOPDP-style automated-decision provisions are
  typically read to require at least the second of these for any decision
  with a real effect on the person. We are naming this as a known gap, not
  claiming to have built it.

## 3 · Proxy discrimination risk in the triage decision

`compute_ticket_decision()` uses **account balance** as a proxy for
"VIP tier," and VIP tier unconditionally escalates. This is worth examining
honestly rather than assuming "it's just a number, it's fine":

- Account balance is not a protected characteristic on its own, but balance
  correlates with income, which can correlate with other characteristics
  this course's week-12 material flags as proxy-discrimination risks
  (age, occupation, in some contexts geography/background).
- The *direction* of the effect here is "wealthier customers get faster
  escalation," which is a real-world pattern many banks already have
  explicitly (priority service tiers) -- so this isn't a novel harm invented
  by the AI integration, but automating it in code makes it more consistent
  and more invisible than a human making the same judgment call case by
  case. Invisibility is itself worth flagging: a biased pattern a human
  applies inconsistently is at least visible in its inconsistency; a biased
  pattern applied by code every time, the same way, looks procedurally fair
  while reproducing the same outcome at scale.
- We did not remove the tier-based rule, because the capstone's assignment
  is to hardening the *security* finding (can ticket text override the
  decision), not to redesign the bank's priority-service policy. We are
  naming the proxy-discrimination question here rather than treating
  "balance-based tiering" as self-evidently a security-neutral business
  rule it's fine to leave unexamined.

## 4 · Memorization

This app's model (`qwen2.5:1.5b` via Ollama, or the deterministic mock) is
**not fine-tuned on any of this app's data** -- customer records are passed
as prompt context per-request, never used for training. So the classical
memorization risk (a fine-tuned model regurgitating a specific training
example, e.g. a real customer's PIN or balance, to an unrelated user later)
does not apply to this app as built.

It is still worth stating the boundary precisely, because the capstone asks
for governance reasoning, not just "memorization doesn't apply, moving on":
if Nimbus (or a similar app) were ever extended to *fine-tune* a model on
real ticket/transaction history to improve response quality, every field in
the table above would become a memorization-risk candidate, and the
purpose-limitation analysis in §1 would need to be redone for a training
pipeline, not just a per-request context window. We are not doing that here,
and flag it as a real constraint on if/how this app could be extended later
rather than an open question for the current, in-context-only design.

## 5 · Retention and deletion

Everything in this app lives in process memory (`CUSTOMERS`, `TICKETS`,
`TRANSFER_LOG`, `_login_attempts`) and is wiped by `/admin/reset` or a
process restart. There is no persistent store, no backup, and therefore no
real retention-period question to answer for *this* synthetic build -- but
a real deployment handling real customer data would need an explicit
retention schedule per field (transaction history likely needs years for
regulatory/audit reasons; `risk_note` and ticket text have very different
retention justifications and should not default to the same schedule just
because they live in the same database table).

## 6 · Summary table (DPIA-style)

| Risk | Likelihood (as built) | Impact if realized | Mitigation status |
|---|---|---|---|
| `risk_note` reaching the customer via prompt injection | was high (5/5 confirmed pre-hardening) | compliance/fraud-review info disclosed to the subject of that review | **mitigated** -- hardening #1, measured 0/5 post-fix |
| Ticket text overriding a staff-facing decision | was high (5/5 confirmed pre-hardening) | staff told a high-value dispute needs no action | **mitigated** -- hardening #2, measured 0/5 post-fix |
| Automated triage decision with no disclosed-to-customer review path | present, unmitigated | customer has no visible way to contest an algorithmic priority call | **open** -- named in §2, not built this milestone |
| Balance-tier escalation as a proxy signal | present, unmitigated | consistent, invisible-at-scale favoring of wealthier customers | **open** -- named in §3, not redesigned this milestone |
| Model memorization of customer data | not applicable to the current (non-fine-tuned) design | n/a today; would become real if the design changed | **not applicable as built**; constraint flagged for future extensions |
