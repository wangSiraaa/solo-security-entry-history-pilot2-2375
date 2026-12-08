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
  test_recall.py     17 tests for the night equipment-recall pipeline
```

## Night-shift equipment recall (the door-change exercise)

A second, self-contained exercise lives on top of the same door/ticket stack:
after the night session's original gate (`gate-night-main`) is replaced by a
relief gate (`gate-night-relief`), the cinema withdraws a batch of synthetic
AV teaching aids (`AV-SYNTH-TEACH-0313`, area `HALL-A-INTERACTIVE`) and must
notify **only the viewers whose own session segment actually overlaps the
batch's real service window, who opted in to time-matched notices, and who
still have a usable channel** — sold ticket numbers are never auto-added.

Run the whole worked narrative (fixed deterministic clock, real signed tickets
and door scans across both gates, the handover, the record merge and the one
supplementary round):

```bash
python3 -m festival.night_recall        # prints the Chinese report + asserts
python3 known_issues/history.py         # the shipped handover example (now fixed)
```

The defect this starts from is documented in `known_issues/README.md`: the old
`DoorTerminal.seed_history` restored the seat tables but never reconstructed
`log`, so the replacement terminal's `history()` was empty ("seat occupied but
the original entry cannot be found").  It now rebuilds the `ScanRecord` log,
replays entry/exit state (so an entry at the old gate can be exited at the
relief gate), continues sequence numbers, and stamps each record with `at` and
`terminal_id`.  A pristine comparison worktree at the initial commit reproduces
the failure (`OLD_HISTORY_MISSING`, exit 1) while the fixed tree passes.

The implementation keeps the two posts' facts strictly separated
(`festival/recall.py`):

* **DoorGuard** consumes only accepted check-in/exit histories and the actual
  service *time windows*, and emits a signed-by-structure `DoorScopeFact` of
  original ticket numbers (`ticket_id#index`) with presence/overlap intervals.
  It never sees consent or contact codes.
* **MaterialsNoticePost** independently owns the area-tagged device records
  (`DeviceRecord` → `merge_device_records`, which applies late corrections),
  the `ConsentLedger` (opt-in + per-channel choice/revocation) and simulated
  contact codes (`sim:<channel>:<token>`).  It intersects the door scope with
  authorization and active channels to produce the minimal `NoticePlan`.
* **SimulatedNoticeBox** really posts signed notices and retractions into an
  append-only hash chain, records box-signed delivery receipts and immutable
  audience confirmations, and `audit_ref(label, post_public)` verifies delivery
  and confirmation against the **original ticket number**.

The narrative chooses **strategy A** (deliver first to the known-relevant,
explicitly consented set, then narrow on the merged evidence): the first round
notifies Lin Lan, Zhou Qing, Chen Mo, Wu Kai and Sun Yue on the first device
record; Lin Lan already replies `已取回设备` (her confirmation is snapshotted
and proven unchanged after the later round).  When the two shift records merge,
the late correction excludes an early staff-demo interval: Zhou Qing is removed
from scope and her original notice is retracted; the late 21:00–22:00 segment
adds He Jun, who gets the single supplementary notice.  Zheng Hao (sold only,
never checked in) and Qian Duo (time-matched but no consent) are never
contacted.  The report also runs the two required controls:

* changing **only** the window moves the set exactly by `{−Zhou Qing, +He Jun}`
  between the provisional and merged windows (plus other window variants);
* with the merged window fixed and Wu Kai's channel revoked, the retry round
  re-evaluates authorization and retries only Chen Mo; Wu Kai is recorded as
  legally owed but currently unreachable (`still_should_notify=["wu"]`), and an
  intact-channel control retries both.

The final lawful set for the night is therefore
`{林岚 T000001, 陈默 T000003, 吴凯 T000004, 孙悦 T000006, 何军 T000007}`;
all five have a current verified notice (Lin Lan additionally confirmed
retrieval), Zhou Qing's earlier notice is withdrawn, and nobody else is notified.

## Note on the cryptography

Signatures are real asymmetric Schnorr signatures in a 2048-bit safe-prime
group, so a door can *verify* eligibility without being able to *mint* it. They
are not constant-time and are meant for an exercise, not production. The privacy
claims rest on the *structure* of what is signed (the rotating nullifier, the
programme-scoped key, the answer-only assertion), which is what the tests check;
a production system would add constant-time primitives and a vetted proof system
if it needed to hide the age itself rather than only the birth date.
