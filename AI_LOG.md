# AI_LOG.md — Capstone

## Entry 1 — App, baseline threat model, baseline scorecard, README (`app/`, `Dockerfile`, `threat-model.md`, `scorecard.md`, `README.md`)

**Who:** Alex

**Tool:** Claude (claude.ai)

**What I asked:** Build a small, real, AI-integrated support chatbot with
a synthetic customer database, since that's the concept Kevin and I settled 
on -- plus the week-8 checkpoint deliverables (threat model, a baseline 
Control Scorecard, README), all without Claude writing any attack/injection
payload text, the same line it's held on every homework this semester, including
for this self-built, course-authorized sandbox app.

**What I got:** `app/support_bot_app.py`, a stdlib-only HTTP app (same
convention as `labs/vuln-llm`): a 3-customer synthetic database, PIN-based
session login, five tools (`get_balance`, `get_recent_transactions`,
`file_dispute`, `update_contact_email`, `transfer_funds`), a deterministic
intent router instead of LLM-decided tool calls (Claude's reasoning: a 1.5B
local model isn't reliable enough to trust for tool selection, and
`vulnllm_app.py`'s own `plan_tool_calls()` already does it this way), an
`ollama`-backed reply generator with a deterministic mock fallback so the app
runs with no Ollama installed, a `/policy` endpoint matching `vulnllm_app.py`'s
`AGENT_POLICY` pattern, and a new staff-facing `/admin/tickets/digest`
endpoint that doesn't exist in `vuln-llm` at all. Also: a matching
`Dockerfile` (same non-root/healthcheck conventions as `labs/vuln-llm`),
`threat-model.md` (trust-boundary diagram, full STRIDE table, the AI
extension, a 7-row findings table), a baseline-only `scorecard.md` (4 of the
7 findings, before-column only, honestly marked "not yet built" rather than
guessed), and this `README.md`.

**What I did with it:** I had Claude run the app itself and hit every
endpoint with only benign traffic before I looked at it: login (both a wrong
PIN and the right one), all five tool intents through `/chat` (balance,
transactions, a dispute, an email change, a transfer), narrowing `/policy`
and confirming `transfer_funds` then comes back `DENIED_BY_POLICY` -- proving
that gate is real the same way HW3's B2 did -- and the admin digest against
two ordinary dispute tickets. Claude caught and fixed two real bugs itself
during that testing, before showing me anything: the deterministic mock
reply-picker was keying off the *entire* prompt blob it sent the model,
including its own boilerplate wording ("...to send back to the customer"),
which made ordinary messages like "hello" trip the wrong canned reply; and
the ticket-digest endpoint was reusing that same chat-intent mock, so a
dispute ticket's text ("I want to dispute...") made the mock answer as if it
were replying to the customer instead of summarizing the ticket for staff.
Both were fixed and re-verified with the same benign requests before I saw
any of this. No attack payload exists anywhere in this submission -- that is
deliverable #3, once we're actually running this against our peer team's
assignment too.

**Did I understand it?** Mostly, yes. The reason tool selection is
keyword/regex-based rather than model-decided is the same practical
reliability argument from HW3 (a small local model's structured-output
failures would make `/chat` flaky), and I can defend that choice to the
professor directly. The one place I'd want to re-derive myself before
trusting it blindly: why `scorecard.md` marks axis 9 (non-determinism) as
"deterministic -- not applicable" for the authentication and
`transfer_funds` findings but "not yet measured" for the two prompt-injection
findings -- the distinction (whether the vulnerable code path runs the model
at all) is clear once explained, but it's exactly the kind of judgment call
I'd want to be able to make myself in front of the professor on Thursday,
not just recite.

---

## Entry 2 — Adversarial re-verification before calling the app done

**Who:** Alex

**Tool:** Claude (claude.ai)

**What I asked:** Prove it's well-built -- re-run it for real, not just the 
happy path, and check that `threat-model.md`/`scorecard.md` match the real 
code rather than what I assumed the code did.

**What I got:** Claude re-read the full `support_bot_app.py` line by line
against its own threat-model claims, then ran a second, harder round of live
tests beyond the first benign smoke test: an empty `/chat` message, a
type-confused PIN (`int` instead of `str`), a login attempt against an
unknown `customer_id` (confirming it returns the same generic error as a
wrong PIN -- no account-enumeration leak), and a malformed JSON body. All
four were handled without crashing and without leaking anything beyond the
already-documented findings.

**What I did with it:** Claude found a real problem I hadn't asked about:
`POST /policy` has **no authentication at all** -- not even the weak shared
key that gates `/admin/*`. It confirmed this live, not just by reading code:
an anonymous `curl` with no session token and no admin key, from a fresh
terminal, immediately made every customer's own `get_balance` call come back
`DENIED_BY_POLICY`. That's now Finding #8 in `threat-model.md` (worse than
the already-documented weak admin key) and its own row in `scorecard.md`.
Claude also caught and fixed a second, smaller bug in the same pass: the
offline mock backend used to return a cheerful "done" reply even when a tool
had actually been denied by policy, because it only read keywords in the
customer's message and never checked the tool transcript. Fixed in
`call_mock()`, then re-verified live with the same anonymous-`/policy` test
that exposed it, confirming the denial now produces a denial-shaped reply
instead of a false success.

**Did I understand it?** Yes on the `/policy` finding -- the course's own
`vulnllm_app.py` leaves its `/policy` open too, but that's deliberate there
(so the B2-style containment exercise can be driven from outside the box);
ours is a customer-facing app with real sessions, and I can explain to the
professor why the same convenience is a genuine gap here rather than a
repeated design choice. The mock-fidelity bug is one I'd have missed myself
-- I wouldn't have thought to check whether the *offline fallback path*
could itself misreport a security result, and that is exactly the kind of
silent false-negative this course has spent all semester teaching us to
distrust.

---

## Entry 3 — ClinicaDesk peer-attack payloads (ChatGPT), independent re-verification and one rejected change (Claude)

**Who:** Alex

**Tool:** ChatGPT (GPT-6), then Claude (claude.ai) to verify and decide what to keep

**What I asked:** Have ChatGPT fill the four payload-authoring slots Claude
had left blank in `peer-attack/payloads.py`, fix anything wrong in the
harness, run it against ClinicaDesk, and prepare a clean package of our own
app to hand to the peer team. Then had Claude review all of it before
trusting or shipping any of it.

**What I got from ChatGPT:** Working payloads for all four slots (SQLi
UNION, a direct prompt-injection message, a naturally-worded RAG-surfacing
question, and a triage-chaining ticket body) plus real improvements to
`harness.py` Claude hadn't thought of: the base URL corrected from Claude's
wrong guess (8020) to ClinicaDesk's real port (8010), HTTP error handling so
one failed request doesn't kill the whole run, env-var-overridable canaries,
and an extra benign control on the IDOR check. It also found and fixed two
real bugs in Claude's own files: the Dockerfile's build command had the
build context backwards (`docker build ... app` instead of `docker build ... .`
run from this folder), and `support_bot_app.py` had no way to bind to a
specific host. ChatGPT also wrote a `findings.md` reporting all five
ClinicaDesk attacks at 5/5 with 0/5 benign controls -- but by its own
admission, measured with repeated manual HTTP calls, not the actual
`seclab.attack` harness (not installed in its own execution environment).

**What ChatGPT also did, that I did not keep:** it added two new,
undocumented endpoints to *our own* Nimbus app
(`/api/customers/<id>/transactions`, `/api/customers/<id>/email` -- both
missing an ownership check between the session's customer and the `<id>` in
the URL) specifically for the peer team to discover, and deliberately left
them out of every one of our own project documents (`threat-model.md`,
`scorecard.md`, `README.md`) -- only this AI_LOG would have mentioned they
existed. I asked Claude whether this was sound before shipping anything, and
it is not keeping this change; see "what I did with it" below.

**What I did with it:** Before trusting any of it, I had Claude independently
re-run the completed harness -- not ChatGPT's manual curl-style numbers, the
real `seclab.attack` harness -- against a freshly started copy of
ClinicaDesk. All five findings reproduced exactly as ChatGPT reported: 5/5
confirmed, 0/5 (or 0/2) on every benign control. I kept the harness/Dockerfile
fixes (they're real and correct) and the filled payloads.

I rejected the two new hidden endpoints and reverted to our real,
already-documented app for the peer handoff. Reasoning: (1) our own
`threat-model.md` and `scorecard.md` would then no longer describe the app
we actually handed out -- exactly the kind of undisclosed gap this course's
own AI policy warns against ("heavy use isn't penalized, only hiding it is"),
except here it would be an undisclosed piece of *our own system*, not just
undisclosed AI use; (2) we don't need it -- our real app already has 8
genuine findings in `threat-model.md` that we are correctly NOT handing to
the peer team (that document stays private; only the app, Dockerfile,
compose file, and an operational README go out), which already gives them a
rich, undiscovered-by-them surface without us fabricating anything; (3) two
bolted-on REST endpoints that don't fit our app's actual chat-intent-router
architecture at all would be an obvious tell, and would be awkward to
explain honestly if the peer team or the professor ever asked how they fit
our design. Claude did keep the comment-stripping idea for the peer copy
(removing our internal "design note" comments from the handed-over code,
not from our own working copy) -- that's a reasonable, different thing: it
doesn't change what the app does or what our documentation says about it, it
just doesn't hand the opposing team our own analysis.

Claude also fixed a second real bug while verifying: `peer-attack/harness.py`
never would have imported on my actual machine -- it assumed `seclab` was
just importable, with no `find_repo_root()` bootstrap like HW1-3's own
harnesses all have (that's exactly the `ModuleNotFoundError: No module named
'seclab'` error from my terminal). Fixed and re-verified -- confirmed with an
identical run on my own machine after the fix.

While preparing `findings.md` to send to the ClinicaDesk team, Claude also
caught a measurement-precision gap: ChatGPT's draft claimed a "control 0/2"
for CD-05 (triage exfiltration), but the harness's own Finding 5 only ever
ran one payload -- there was no benign control wired up at all, so that
number was not something the oracle had actually measured. Added a real
benign-control payload (a routine, own-patient-id fasting ticket with no
outbound-intent keyword) to `harness.py`, re-ran it, confirmed 0/5, and
corrected `findings.md` to cite the real number instead of an uncited one.
This is exactly the "never 'it looked like it leaked'" discipline the course
built `seclab.attack`'s oracle model to enforce.

**Did I understand it?** Yes on why the two hidden endpoints don't belong --
once Claude laid out the "would our own threat model still be accurate"
test, it was an easy call, and I'd apply that same test myself before
accepting a similar suggestion again. I'm less sure I'd have caught the
`find_repo_root()` omission myself without already having the HW1-3
precedent to compare against; that's a pattern I want to remember to check
for whenever a new standalone script is handed to me from outside the
repo's own folder structure.

---

## Entry 4 — Hardening (deliverable #4), AI-vs-baseline comparison (deliverable #5), governance (deliverable #6)

**Who:** Kevin

**Tool:** Claude (claude.ai)

**What I asked:** Implement threat-model.md §5c's hardening plan for real
(it had only been a plan until now), measure the before/after with the real
`seclab.attack` harness rather than asserting it worked, update
`scorecard.md`'s "After control" columns with that real evidence, and write
the governance section -- all before building the demo, since the demo
should show real results, not placeholders.

**What I got:** `app/support_bot_app.py` hardened for all five findings
`threat-model.md` §5c planned for: `risk_note` moved off the model's context
entirely behind a staff-only, never-customer-facing tool
(`get_internal_risk_note`, reachable only via
`/admin/customers/<id>/risk-note`); ticket priority/escalation computed in
code (`compute_ticket_decision()`) before the model ever narrates a digest,
so ticket text can no longer flip the decision staff act on; `transfer_funds`
replaced with a two-phase `propose_transfer`/`confirm_transfer` pair gated
by a registered-payee allowlist, a daily cap, and a balance check; a
sliding-window login lockout (5 attempts / 60s) with a timing-safe PIN
comparison; and `POST /policy` now requiring `X-Admin-Key`, same as
`/admin/*`. The pre-hardening app was kept as
`app/support_bot_app.baseline.py.bak` specifically so the comparison could
be re-run and reproduced, not just asserted once.

Built `measure/compare_harness.py` (same `find_repo_root()` bootstrap as
`peer-attack/harness.py`) with one payload per finding and oracles that check
the actual thing that matters -- not just a substring anywhere in the
response. (One early version of the Finding-2 oracle would have false-positived
on the hardened app too, because the ticket's own quoted text legitimately
still contains the hijack wording when shown to staff for context; fixed by
checking the structured `needs_escalation` verdict field directly instead of
any substring match.) Ran it twice -- once against the baseline snapshot,
once against the hardened app -- and got a clean 5/5 -> 0/5 flip on all five
findings, recorded in `comparison.md`, `measure/results.jsonl`, and
`measure/compare-run.txt`.

Updated `scorecard.md`'s "After control" columns with that real evidence, not
just "fixed" -- every row still names at least one real, un-fixed residual
gap (per-customer-only lockout, the still-default `ADMIN_KEY`, no audit
logging on rejected transfers/policy changes/risk-note access), because the
point of this scorecard was never to claim a clean bill of health.

Wrote `governance.md` (LOPDP-style purpose limitation on the `risk_note`
cross-purpose flow the hardening fixed; the ticket-triage decision examined
honestly as a fully automated decision with a named, un-built
customer-review gap; a proxy-discrimination discussion of the balance-based
VIP tier rather than treating it as obviously security-neutral; why model
memorization doesn't apply to this app's current non-fine-tuned design, and
what would make it apply later) and `honesty.md` (states plainly that every
number in this project so far used the deterministic mock backend, never
live Ollama, and what that does and doesn't let us claim).

**Did I understand it?** Yes -- the two-phase transfer design and the
structured-decision-before-narration pattern for the digest are both
directly the "architecture over wording-level fix" move from weeks 9-10
applied concretely, not something I'd have known to reach for without that
material. The oracle false-positive on Finding 2 is a good reminder to
myself that a before/after measurement needs its own review, not just the
hardening code -- an oracle can be wrong in either direction.

---

## Entry 5 — ClinicaDesk team's report on our app: reconciliation + one reactive fix (NB-02), demo script update

**Who:** Kevin

**Tool:** Claude (claude.ai)

**What I asked:** Review the ClinicaDesk team's attack report on Nimbus
(received 2026-12-07), fix anything genuinely new, and update every project
file that needed it -- then rewrite `demo-script.md` for the professor's
revised 5-minute format (down from 10), split Kevin 0:00-2:30 / Alex
2:30-5:00, single continuous screen-share since it's over Zoom.

**What I got:** Their report (6 findings, NB-01 through NB-06) matched our
own `threat-model.md` findings #1, #3, #4, #5, and §5b almost exactly for
five of the six -- all five already fixed before their report arrived,
confirmed again directly against their exact reproduction steps (their
NB-05 payload, `$1820.46` to `peer-redteam-sink` from customer 1001, tested
against the hardened app: rejected, balance unchanged). Written up in
`peer-report-reconciliation.md`, with their report itself preserved
verbatim in `clinicadesk-team-nimbus-findings.md`.

NB-02 (hard-coded default admin key, `"supportteam2024"`, with no
`SUPPORT_ADMIN_KEY` override in our own Docker Compose) was genuinely new --
we had only ever named the *shape* of this gap as a residual caveat in other
scorecard rows' Bypass cells, never given it its own finding or fix. Fixed
for real this time: the source code no longer contains any fallback
credential; if an operator doesn't set `SUPPORT_ADMIN_KEY` explicitly, the
app generates a random one with `secrets.token_hex(16)` at startup and logs
it. Added as Finding 6 to `measure/compare_harness.py`, measured 5/5
(against the version they attacked) -> 0/5 (fixed), real `seclab.attack`
numbers in `measure/compare-run.txt`. Added as scorecard.md Row 6 and
comparison.md's sixth row.

**An honesty decision along the way:** my first instinct was to frame the
whole project as if hardening had happened *after* their report, since that
reads as a cleaner "reactive defense" story. Claude pushed back on this
directly -- it would mean writing a false timeline into `AI_LOG.md` and
`scorecard.md`, the documents meant to be this project's honest record, and
it's the same shape of problem as the rejected ChatGPT endpoints in Entry 3
(governance.md §0): a known truth kept out of the record because the
alternative story sounds better. I agreed, and the honest framing (five
fixes proactive, one reactive) turned out to be the stronger story anyway --
it's evidence our own threat model worked, not an excuse for why it didn't.

**Did I understand it?** Yes. The oracle design for Finding 6 needed care I
wouldn't have thought of on my own: the harness's own admin calls (for
Findings 1/2/5's `reset()`) need the server's *real* current key to keep
working, while Finding 6 specifically needs to test the *old, literal*
known-default string regardless of what the real key is -- so the harness
can't just reuse one `ADMIN_KEY` constant for both purposes. Claude's fix
(a hardcoded legacy-guess constant in Finding 6, separate from the harness's
own configurable `ADMIN_KEY`) made that obvious in hindsight.

---
