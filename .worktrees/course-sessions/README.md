# Offline age-gate wallet — a worked design

A self-contained, dependency-free reference implementation for the exercise:
*"the ticket seller only needs to know whether the viewer cleared the age
threshold — what should the electronic credential hand over?"*

Everything runs offline, in pure standard-library Python 3.11+.

```bash
python3 -m festival.story assertion     # or: preissue
python3 -m festival.learning_story      # course sessions + offline continuation
python3 -m unittest discover -s tests -v
```

## The decision: which eligibility path

The brief offers two paths and asks to **pick one**. This repo implements *both*
so they can be compared, and the story is a single function parametrised by path.

| | Path A — pre-issued tokens | Path B — local proof service |
|---|---|---|
| How the desk learns the age is enough | a **finite** grid of `(date × tier)` tokens signed in advance | a **trusted local service** answers "met tier T on day D?" for one transaction |
| Door's conclusion | "this wallet cleared tier T exactly on date D" | same, signed `result = met-on-day` |
| Unknown / newly-added date | ❌ cannot sell or admit (no token on the grid) | ✅ works — the answer is derived from the DOB live |
| If the issuer/service is away | new dates are unpromisable | a proof **already issued** for that screening still admits; brand-new dates need the service back |
| Material each side retains | signed token + desk stub; the desk keeps its token grid + a sold-stub ledger | signed assertion + desk stub; the desk keeps per-screening assertions + a sold-stub ledger |
| DOB exposure | wallet + (during issue) the desk momentarily | wallet + the local proof service only |

`festival/paths.py` encodes this table and `plan_program()` reports, per show,
whether the current path can *promise* it — which is exactly the "when the issuer
is away, which shows can we commit to?" question.

**B is the recommended choice** because it survives ad-hoc date changes (the
story's "move the late show one day earlier" and "add a brand-new date" cases)
without pre-registering a grid. Path A is kept to demonstrate its precise failure
mode.

## What the credential hands to the seller/door

Never the birth date, never a festival-wide holder number independent of the
programme, never another counter's history. Instead:

* **rotating nullifier** `H(exercise_id ‖ program_id)` — same holder ⇒ same
  handle at every desk *of one programme* (so admission records line up), but a
  different handle in every other programme (so shops can't correlate people).
* **program-scoped binding key** — stubs and eligibility are pinned to it;
  non-transferability holds without exposing any cross-programme key.
* **the answer, not the input** — a token or assertion saying "tier cleared on
  this date", plus a per-stub secret commitment the presenter must reveal.

## Threat model covered by the tests

* **Stitching two viewers** — a bundle must come from one holder handle + one
  binding key (`MixedHolderError`), so "Carol's late proof + Alice's early proof"
  cannot become one double ticket.
* **Borrowing an early-show proof** — the wallet checks the age on the exact
  date; a buyer with a birthday *between* the two shows is refused the early
  18+ show and allowed the late 12+ show.
* **Replay at the door** — a stub admits at most once and never frees its seat;
  a second scan is refused, the screening's earlier receipts stay queryable.
* **Moved screening date** — the door compares the stub's date to *its own*
  current screening; the old eligibility is refused, no seat is allocated,
  already-posted receipts remain valid.
* **Non-transferability** — a stolen stub + leaked secret fails because the
  presented holder signature doesn't match the stub's binding key.
* **Tampering** — any edited stub field breaks the desk signature.
* **Retention audit** — `festival/audit.py` searches exactly what each counter
  and door retained for the DOB, the exercise id, the other programme's data, and
  attempts a cross-shop join. All come back clean; the door holds one date only.

## Course sessions: one-time exchange and offline continuation

`festival/learning.py` adds the course side on top of the ticket side.  The two
stay separate, as the brief requires: the admission eligibility (token or
assertion) only says "cleared tier T on day D for this programme", while the
`LearningProgram` independently owns its course sessions, their teaching state,
the one-time exchange ledger and the continuation grants.

**Design chosen — a pre-minted, session-bound continuation grant.** The brief
offers (a) a finite grant minted at first exchange, bound to a session, scope and
validity window, or (b) rebuilding a fresh permit on every resume from a live
admission + course check.  Option (b) needs the verifier online on every resume,
which the "one offline continuation seat, network gone overnight" scenario
cannot satisfy.  The grant keeps working from a snapshot and makes revocation an
explicit, named event instead of an implicit side effect of being offline.

A `ContinuationGrant` is signed by the learning program and pins:

* `issue_no` — so revocation/shutdown can name *which* issue of *which* course
  stops being usable;
* `session_id` + `scope` + a validity window — one session, one scope, one span;
* the holder's program-scoped handle and binding public key — non-transferable,
  still with no birth date and no festival-wide identifier.

The guarantees, each covered in `tests/test_learning.py`:

| Requirement | How it is enforced |
|---|---|
| A voucher redeems once | exchange keys on the eligibility reference (`token_id` / `assertion_id`); a second exchange raises `VoucherAlreadyRedeemed`, no second seat, even aimed at another session |
| Legitimate holder can open the course | holder's binding key signs a fresh nonce over `(issue_no, session_id)`; a stolen grant fails with `WrongHolder` |
| No carry-over to a different test session | grant is pinned to one `session_id`; presenting it elsewhere raises `WrongSession` and the other session's seat/progress stay untouched |
| Same holder, same session, repeat request | resume is idempotent — the held grant re-admits with the same progress archive and never consumes another seat |
| Selective revocation | `revoke_grant(issue_no)` lists one issue; other grants and the upstream ticket eligibility stay valid. The offline entrance refuses only after it syncs a snapshot, and the refusal names the issue |
| Genuine shutdown | `close_session` is separate from per-grant revocation and refuses every grant for that session |
| Offline resume | `StudentEntrance` holds only a snapshot (revoked issues, session states, program pubkey) plus its own admissions; no network and no identity material beyond the presentation |
| Expiry | resumes outside `valid_from..valid_until` are refused even before any revocation |

Run the narrative with:

```bash
python3 -m festival.learning_story
```

## Usher handover fix

`known_issues/history.py` failed because `DoorTerminal.seed_history` restored
the replay guard and seat numbers but not the actual scan records: the relief
terminal reported an occupied seat while `history()` was empty.  `seed_history`
now rebuilds the full log (entries *and* exits), restores the sequence counter,
reconstructs the inside/outside sets, and remains idempotent on duplicate
records. Regression tests live in `DoorHandoverTest`.

## Layout

```
festival/
  crypto.py        Schnorr signatures over RFC-3526 group 14; Pedersen generators
  calendar.py      deterministic test calendar + weekend programme
  credential.py    drill identity, per-programme nullifier & signing key, local mint
  preissue.py      PATH A: finite (date × tier) token grid
  assertion.py     PATH B: trusted local proof service, sign-only-the-answer
  wallet.py        DOB custody, path-specific proof acquisition, eligibility per show
  tickets.py       desk sale, single-holder bundles, stubs, reconciliation
  door.py          offline replay-safe terminal, entry/exit receipts, handover seeding
  paths.py         the path choice + per-show feasibility planner
  audit.py         "what did each party keep, and can it be joined?"
  story.py         the full narrative, parametrised by path
  learning.py      one-time exchange, session-bound continuation grants, revocation,
                   offline StudentEntrance
  learning_story.py  the offline-classroom continuation narrative
tests/
  test_festival.py   festival story under both paths + door/handover unit tests
  test_learning.py   exchange, idempotent resume, revocation, shutdown, expiry tests
```

## Note on the cryptography

Signatures are real asymmetric Schnorr signatures in a 2048-bit safe-prime
group, so a door can *verify* eligibility without being able to *mint* it. They
are not constant-time and are meant for an exercise, not production. The privacy
claims rest on the *structure* of what is signed (the rotating nullifier, the
programme-scoped key, the answer-only assertion), which is what the tests check;
a production system would add constant-time primitives and a vetted proof system
if it needed to hide the age itself rather than only the birth date.
