# Offline age-gate wallet — a worked design

A self-contained, dependency-free reference implementation for the exercise:
*"the ticket seller only needs to know whether the viewer cleared the age
threshold — what should the electronic credential hand over?"*

Everything runs offline, in pure standard-library Python 3.11+.

```bash
python3 -m festival.story assertion     # or: preissue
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

## Layout

```
festival/
  crypto.py      Schnorr signatures over RFC-3526 group 14; Pedersen generators
  calendar.py    deterministic test calendar + weekend programme
  credential.py  drill identity, per-programme nullifier & signing key, local mint
  preissue.py    PATH A: finite (date × tier) token grid
  assertion.py   PATH B: trusted local proof service, sign-only-the-answer
  wallet.py      DOB custody, path-specific proof acquisition, eligibility per show
  tickets.py     desk sale, single-holder bundles, stubs, reconciliation
  door.py        offline replay-safe terminal, entry/exit receipts
  paths.py       the path choice + per-show feasibility planner
  audit.py       "what did each party keep, and can it be joined?"
  story.py       the full narrative, parametrised by path
tests/
  test_festival.py   60 tests, story run under both paths + unit tests
```

## Note on the cryptography

Signatures are real asymmetric Schnorr signatures in a 2048-bit safe-prime
group, so a door can *verify* eligibility without being able to *mint* it. They
are not constant-time and are meant for an exercise, not production. The privacy
claims rest on the *structure* of what is signed (the rotating nullifier, the
programme-scoped key, the answer-only assertion), which is what the tests check;
a production system would add constant-time primitives and a vetted proof system
if it needed to hide the age itself rather than only the birth date.

---

# Repair bay — which folding-chair rows may be locked for self-test?

A second, self-contained exercise lives in `repairbay/` (same pure-stdlib,
same Schnorr primitives):

```bash
python3 -m repairbay.story dedicated     # or: just_in_time
python3 -m unittest discover -s tests -v
python3 known_issues/worktree_handover.py
```

## The answer, in one line

A maintenance seat may lock **only the rows the gate desk currently certifies
as a continuous empty run — backed by a signed, time-bounded empty-range proof
and a row/console-scoped maintenance permit — and only through the simulated
control entry for the load self-test**. Rows with a legal entry whose
departure is not yet confirmed are never certifiable, regardless of what an
inspector display says.

## Components and how the brief maps onto them

| Brief term | Code | Role |
|---|---|---|
| 门台 / 真实到离场 | `gateevents.py`, `gate.py` | Signed entry/departure ledger; issues empty-range proofs and short permits |
| 占座观测入口 | `observation.py` | Ingests readings, signs observation reports; exposes **no** control method |
| 维修席 / 检修端 | `console.py` (`MaintenanceConsole`) | Seat-lock state machine, one decision function for every action |
| 模拟控制入口 | `console.py` (`SimulatedControlEntry`) | Only place `self-test` can run; re-checks all evidence at action time |
| 本场记载 / 接班 | `handover.py`, `terminal.py` | Hash-chained signed log; successor verifies before trusting |
| 起点工作树 | `known_issues/worktree_handover.py` | The handover bundle is committed and read via a real `git worktree` |

## Rules enforced (each has a test)

1. **Conservative certification.** A row with an accepted entry but no
   confirmed departure is reported as *unconfirmable*, distinct from a row
   with no legal record; any range spanning it is refused.
2. **Evidence and authorisation are separate.** The empty-range proof says the
   row is empty *now and until `expires_at`*; the maintenance permit says
   *this console* may act on *these rows* in *this session*. Both signatures,
   windows, bindings and row coverage are re-checked for every action.
3. **Observations cannot actuate.** The observation channel has no
   lock/reopen/test API at all; an identical field reading arriving there
   cannot turn a refused (expired/tainted) request into an accepted one. The
   decision record only notes how many reports were visible.
4. **One decision function.** Physical console and simulated entry call the
   same `evaluate()`, so unauthorised, expired, tainted, unpowered or
   non-independent requests fail identically on both sides. The physical side
   additionally refuses to start any load self-test.
5. **Station mutual exclusion and real power.** A venue-wide `LockRegistry`
   makes a row locked by workstation `bay-7` visible to every other console;
   power loss or withdrawal of independent-operation right blocks all actions
   but never releases a held lock.
6. **Handover.** The replacement terminal verifies the predecessor's hash
   chain (dropped, reordered, edited or unknown-key records all fail), then
   replays the locks under the same workstation identity while carrying its
   own hardware label.
7. **Late data taints, never rewrites.** A delayed entry marks intersecting
   proofs/permits tainted and splits the certifiable runs (e.g. `8-11` becomes
   `6-8` and `10-11`); tainted credentials cannot be renewed or reused. A
   safety interval locked *before* the late event stays locked — losing
   evidence or control is never a reason to release it.

## The two authorisation paths (pick one; both are implemented)

* **Path A `dedicated` (recommended).** A short permit is issued up front for a
  verified continuous empty run and reused within its validity window.
* **Path B `just_in_time`.** No standing permit; each action application gets
  a segment approved against the live admission state. Applying without a
  freshly cut permit is refused.

## Layout

```
repairbay/
  clock.py        injectable monotone clock (deterministic expiry tests)
  gateevents.py   signed entry/departure ledger, occupancy and empty runs
  gate.py         empty-range proofs, maintenance permits, taint on late data
  observation.py  read-only observation ingress (no control surface)
  console.py      LockRegistry, seat-lock state machine, simulated entry
  handover.py     hash-chained signed log, chain verification/rehydration
  terminal.py     replacement terminal, evidence-only/control-only injections
  story.py        full narrative for both authorisation paths
```
