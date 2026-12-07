"""Terminal replacement carried through a git worktree.

The brief asks the successor endpoint to keep the predecessor's verified local
records via a *worktree checked out from the starting point*.  This script runs
the full offline flow and uses an actual git worktree as the transport:

1. the original maintenance console locks an empty row and appends every
   decision to its hash-chained, signed handover log;
2. the chain, the lock snapshot and the gate's verification key are exported to
   a JSON file and committed on a ``handover`` branch;
3. ``git worktree add`` checks that branch out beside the repository -- the
   successor terminal's own working tree;
4. the replacement terminal verifies the whole chain *before* trusting it and
   replays the seat lock, proving the successor holds exactly the records the
   predecessor had verified.

The cryptography never depends on git: the worktree is only the tamper-evident
transport.  Run with:  python3 known_issues/worktree_handover.py
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from repairbay.clock import Clock
from repairbay.console import LockRegistry, LockState, MaintenanceConsole
from repairbay.gate import GateDesk
from repairbay.gateevents import GateEventLog
from repairbay.handover import verify_chain
from repairbay.terminal import ReplacementTerminal

BRANCH = "handover/repair-bay"
WORKTREE = ROOT / ".handover-worktree"
EXPORT = "repairbay/handover_export.json"
SESSION = "matinee-2026-12-07"


def _git(*args: str) -> str:
    out = subprocess.run(
        ["git", "-C", str(ROOT), *args], check=True, text=True,
        capture_output=True,
    )
    return out.stdout.strip()


def _cleanup() -> None:
    subprocess.run(["git", "-C", str(ROOT), "worktree", "remove", "--force",
                    str(WORKTREE)], check=False, capture_output=True)
    subprocess.run(["git", "-C", str(ROOT), "branch", "-D", BRANCH],
                   check=False, capture_output=True)


def check() -> None:
    base_ref = _git("rev-parse", "HEAD")
    base_branch = _git("branch", "--show-current")
    _cleanup()
    _git("checkout", base_ref)  # detach from any leftover handover branch

    # ---- predecessor side ---------------------------------------------- #
    clock = Clock(datetime(2026, 12, 7, 9, 0, 0))
    log = GateEventLog("gate-north", 12)
    log.record_entry(0, "T-101", clock.timestamp())
    gate = GateDesk("gate-north", log, clock)
    registry = LockRegistry()
    predecessor = MaintenanceConsole("M1", "bay-7", gate, clock,
                                     writeback_authorised=True,
                                     registry=registry)
    proof = gate.certify_empty_range(8, 10)
    permit = gate.issue_permit("M1", SESSION, 8, 10, scheduled=False,
                               writeback_authorised=True)
    decision = predecessor.lock_row(8, proof, permit)
    assert decision.accepted, "Control failed: the original lock was refused."
    assert predecessor.state_of(8) == LockState.LOCKED

    bundle = {
        "gate_id": gate.gate_id,
        "gate_public": gate.public.hex,
        "terminal_id": predecessor.console_id,
        "terminal_public": predecessor.chain.public.hex,
        "chain": predecessor.chain.export(),
        "locks": predecessor.export_locks(),
    }
    (ROOT / EXPORT).write_text(json.dumps(bundle, indent=2, sort_keys=True))

    # ---- commit onto a branch and check it out as its own worktree ----- #
    start_point = _git("rev-parse", "HEAD")
    _git("checkout", "-b", BRANCH)
    _git("add", "-f", EXPORT)
    _git("commit", "-m", "Export signed repair-bay handover bundle")
    # Detach the main working tree so the branch can be checked out by the
    # dedicated handover worktree (one branch cannot be checked out twice).
    _git("checkout", "--detach", BRANCH)
    _git("worktree", "add", str(WORKTREE), BRANCH)
    print(f"Worktree checked out from {start_point[:10]} at {WORKTREE}", flush=True)
    # ---- successor side: verify before trusting ------------------------ #
    received = json.loads((WORKTREE / EXPORT).read_text())
    from festival import crypto

    trusted = {
        received["terminal_id"]: crypto.PublicKey.from_hex(
            received["terminal_public"]),
    }
    ok, message = verify_chain(received["chain"], trusted,
                               expected_terminal=received["terminal_id"])
    assert ok, f"HANDOVER_CHAIN_INVALID: {message}"

    fresh_registry = LockRegistry()
    relief = ReplacementTerminal(received["terminal_id"], "bay-7", gate, clock,
                                 hardware_id="M1-relief",
                                 writeback_authorised=True,
                                 registry=fresh_registry)
    result = relief.take_over(
        received["chain"], trusted,
        predecessor_terminal_id=received["terminal_id"],
        predecessor_locks=received["locks"],
    )
    assert result.verified, "Control failed: successor rejected a valid handover."
    assert relief.console.state_of(8) == LockState.LOCKED, \
        "Control failed: the verified seat lock did not survive the swap."
    print(f"Control: {message}; locks restored on rows {result.locks_restored}.",
          flush=True)

    # A tampered copy of the transport must fail verification.
    tampered = json.loads(json.dumps(received))
    tampered["chain"][0]["body"]["row"] = 999
    bad, reason = verify_chain(tampered["chain"], trusted,
                               expected_terminal=received["terminal_id"])
    assert not bad, "Control failed: a tampered handover chain verified."
    print(f"Tamper detection works: {reason}.", flush=True)

    _cleanup()
    if base_branch:
        _git("checkout", base_branch)
    print("Control: worktree handover round-trip succeeded.", flush=True)


if __name__ == "__main__":
    check()
