"""Terminal replacement (换检票端) and handover.

A fresh maintenance terminal comes up after the ticket endpoint is replaced.
Before trusting anything it:

1. verifies the predecessor's hash-chained handover log (links, hashes,
   signatures) against the predecessor terminal's public key;
2. replays the accepted seat locks, keeping the *workstation* identity so the
   station mutual-exclusion rule survives the swap;
3. receives the gate's public key out of band, so evidence signed before the
   swap remains verifiable by the successor.

Two fault injections the tests rely on are kept orthogonal:

* ``refresh_evidence`` -- workstation rights and locks are kept, only the
  empty-seat proof is replaced (e.g. the old proof expired); the seat lock must
  stay in place, a *new* action waits for fresh evidence;
* ``withdraw_control`` -- the evidence is kept, only device control is
  withdrawn (power loss / operator right removed); the seat lock must again
  stay in place, but every control request fails until the right is restored.

Neither injection unlocks a seat: losing evidence or losing control is never a
reason to release a safety lock.
"""

from __future__ import annotations

from dataclasses import dataclass

from festival import crypto
from .clock import Clock
from .console import LockRegistry, MaintenanceConsole, SeatLock
from .gate import GateDesk
from .handover import HandoverChain, load_chain, verify_chain
from .observation import ObservationChannel


@dataclass
class HandoverResult:
    verified: bool
    message: str
    records_restored: int
    locks_restored: list[int]


class ReplacementTerminal:
    def __init__(self, new_console_id: str, station_id: str, gate: GateDesk,
                 clock: Clock, *, hardware_id: str | None = None,
                 powered: bool = True,
                 independent_operator: bool = True,
                 writeback_authorised: bool = False,
                 observation: ObservationChannel | None = None,
                 registry: LockRegistry | None = None):
        # The successor keeps the *logical* console identity of the seat it is
        # relieving (so gate permits stay bound), while carrying its own
        # hardware label for the audit trail.  It shares the venue registry so
        # workstation mutual exclusion survives the hardware swap.
        self.hardware_id = hardware_id or f"{new_console_id}-hardware"
        self.registry = registry or LockRegistry()
        self.console = MaintenanceConsole(
            new_console_id, station_id, gate, clock,
            powered=powered, independent_operator=independent_operator,
            writeback_authorised=writeback_authorised, observation=observation,
            registry=self.registry,
        )

    def take_over(self, exported_chain: list[dict],
                  trusted_terminal_keys: dict[str, crypto.PublicKey],
                  predecessor_terminal_id: str,
                  predecessor_locks: list[dict],
                  *, expected_terminal: str | None = None) -> HandoverResult:
        ok, message = verify_chain(
            exported_chain, trusted_terminal_keys,
            expected_terminal=expected_terminal or predecessor_terminal_id,
        )
        if not ok:
            return HandoverResult(False, message, 0, [])

        chain = load_chain(exported_chain, self.console.console_id,
                           self.console.chain.key)
        self.console.chain = chain
        self.console.restore_locks(predecessor_locks)
        return HandoverResult(True, message, len(exported_chain),
                              sorted(data["row"] for data in predecessor_locks))

    # -- the two orthogonal fault injections ----------------------------- #
    def refresh_evidence(self, new_proof, new_permit) -> None:
        """Workstation rights and locks stay; only the held evidence changes."""
        self._fresh_proof = new_proof
        self._fresh_permit = new_permit

    def withdraw_control(self) -> None:
        """Evidence stays; the device can no longer actuate anything."""
        self.console.powered = False
        self.console.independent_operator = False

    def restore_control(self) -> None:
        self.console.powered = True
        self.console.independent_operator = True
