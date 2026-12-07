"""The maintenance console, the seat-lock state machine, and the simulated entry.

A folding chair row moves through three states::

    UNLOCKED --lock--> LOCKED --start self-test--> SELF_TEST --finish--> LOCKED
    LOCKED --reopen--> UNLOCKED

A load self-test can only run against a *simulated empty row*, so the
``SELF_TEST`` transition exists on the simulated control entry alone; the
physical console refuses to start one.

Every action -- whether it reaches a physical actuator or the simulated entry
-- goes through one decision function that re-checks, at action time:

1. the empty-range proof: signature, gate identity, validity window, taint;
2. the maintenance permit: signature, console binding, session, row coverage,
   validity window, taint (the permit is the *authorisation*);
3. station mutual exclusion: no other workstation holds the row;
4. the device's real power state;
5. the console's independent-operation permission.

Observation reports may sit in the context, but they are not evidence: the
same field reading arriving through the observation channel cannot turn a
refused request into an accepted one.  Every decision, accepted or refused, is
written into the handover chain.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .clock import Clock
from .gate import EmptyRangeProof, GateDesk, MaintenancePermit
from .handover import HandoverChain
from .observation import ObservationChannel


class LockState(str, Enum):
    UNLOCKED = "unlocked"
    LOCKED = "locked"
    SELF_TEST = "self-test"


class ControlAction(str, Enum):
    LOCK = "lock"
    START_SELF_TEST = "start-self-test"
    FINISH_SELF_TEST = "finish-self-test"
    REOPEN = "reopen"


@dataclass
class SeatLock:
    row: int
    state: LockState
    station_id: str
    console_id: str
    permit_id: str
    proof_id: str
    locked_at: float


@dataclass
class ControlDecision:
    accepted: bool
    action: str
    row: int
    reason: str
    checks: dict[str, bool]
    simulated: bool
    observation_reports_seen: int
    evidence: dict[str, str | None]
    record_seq: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "action": self.action,
            "row": self.row,
            "reason": self.reason,
            "checks": dict(self.checks),
            "simulated": self.simulated,
            "observation_reports_seen": self.observation_reports_seen,
            "evidence": dict(self.evidence),
            "record_seq": self.record_seq,
        }


class UnauthorisedControl(PermissionError):
    """Raised on API misuse (e.g. self-test requested on the physical side)."""


class LockRegistry:
    """Shared seat-lock state across all consoles of one venue.

    Station mutual exclusion is a *venue* property: console M3 must see that
    bay-7 already holds row 8, even though M3 is a different object.  The
    registry is the single place the row's current state and owning
    workstation live; consoles only read it through the state helpers.
    """

    def __init__(self):
        self._locks: dict[int, SeatLock] = {}

    def get(self, row: int) -> SeatLock | None:
        return self._locks.get(row)

    def state_of(self, row: int) -> LockState:
        lock = self._locks.get(row)
        return lock.state if lock else LockState.UNLOCKED

    def station_holding(self, row: int) -> str | None:
        lock = self._locks.get(row)
        return lock.station_id if lock else None

    def put(self, lock: SeatLock) -> None:
        self._locks[lock.row] = lock

    def remove(self, row: int) -> None:
        self._locks.pop(row, None)

    def all(self) -> dict[int, SeatLock]:
        return dict(self._locks)

    def export(self) -> list[dict]:
        return [lock.__dict__ | {"state": lock.state.value}
                for lock in self._locks.values()]

    def restore(self, locks: list[dict], console_id: str) -> None:
        for data in locks:
            self._locks[data["row"]] = SeatLock(
                row=data["row"], state=LockState(data["state"]),
                station_id=data["station_id"], console_id=console_id,
                permit_id=data["permit_id"], proof_id=data["proof_id"],
                locked_at=data["locked_at"],
            )


class MaintenanceConsole:
    def __init__(self, console_id: str, station_id: str, gate: GateDesk,
                 clock: Clock, *, powered: bool = True,
                 independent_operator: bool = True,
                 writeback_authorised: bool = False,
                 observation: ObservationChannel | None = None,
                 chain: HandoverChain | None = None,
                 registry: LockRegistry | None = None):
        self.console_id = console_id
        self.station_id = station_id
        self.gate = gate
        self.clock = clock
        # Real device / authority state.  These can be withdrawn independently
        # of the evidence the console happens to hold.
        self.powered = powered
        self.independent_operator = independent_operator
        self.writeback_authorised = writeback_authorised
        self.observation = observation
        self.chain = chain or HandoverChain(console_id)
        self.registry = registry or LockRegistry()

    # -- state derived from the shared registry -------------------------- #
    def state_of(self, row: int) -> LockState:
        return self.registry.state_of(row)

    def held_rows(self) -> dict[int, SeatLock]:
        return self.registry.all()

    def _station_holds(self, row: int) -> str | None:
        return self.registry.station_holding(row)

    # -- the one decision function --------------------------------------- #
    def evaluate(self, action: ControlAction, row: int,
                 proof: EmptyRangeProof | None,
                 permit: MaintenancePermit | None, *,
                 simulated: bool) -> ControlDecision:
        now = self.clock.timestamp()
        checks: dict[str, bool] = {}

        if proof is None:
            checks.update({
                "empty_proof_signature_and_freshness": False,
                "empty_proof_covers_row": False,
                "empty_proof_not_tainted": False,
            })
            proof_reason = "no empty-seat evidence supplied"
        else:
            proof_ok, proof_reason = self.gate.verify_proof(proof, now=now)
            checks["empty_proof_signature_and_freshness"] = proof_ok
            checks["empty_proof_covers_row"] = proof.first <= row <= proof.last
            checks["empty_proof_not_tainted"] = not self.gate.proof_is_tainted(proof)

        if permit is None:
            checks.update({
                "permit_signature_and_freshness": False,
                "permit_binds_this_console": False,
                "permit_covers_row": False,
                "permit_not_tainted": False,
            })
            permit_reason = "no maintenance permit supplied"
        else:
            permit_ok, permit_reason = self.gate.verify_permit(permit, now=now)
            checks["permit_signature_and_freshness"] = permit_ok
            checks["permit_binds_this_console"] = permit.console_id == self.console_id
            checks["permit_covers_row"] = permit.covers(row)
            checks["permit_not_tainted"] = not self.gate.permit_is_tainted(permit)

        holder = self._station_holds(row)
        if action == ControlAction.LOCK:
            # Free rows are open; a row already held at this same station is a
            # duplicate request; a row held by another station is a conflict.
            checks["station_not_held_by_other"] = holder in (None, self.station_id)
        else:
            checks["station_held_by_this_station"] = holder == self.station_id
        checks["device_powered"] = self.powered
        checks["independent_operation_right"] = self.independent_operator

        # Observation feed is visible on purpose, and is never a check that can
        # grant authority -- it only explains what the inspector was seeing.
        reports_seen = len(self.observation.feed()) if self.observation else 0

        reasons: list[str] = []
        if not checks["empty_proof_signature_and_freshness"]:
            reasons.append(f"empty-seat evidence: {proof_reason}")
        if not checks["empty_proof_covers_row"]:
            reasons.append("empty-seat evidence does not cover the requested row")
        if not checks["empty_proof_not_tainted"]:
            reasons.append("empty-seat evidence contradicted by later gate data")
        if not checks["permit_signature_and_freshness"]:
            reasons.append(f"control authorisation: {permit_reason}")
        if not checks["permit_binds_this_console"]:
            reasons.append("permit was issued to a different maintenance console")
        if not checks["permit_covers_row"]:
            reasons.append("permit does not cover the requested row")
        if not checks["permit_not_tainted"]:
            reasons.append("permit contradicted by later gate data")
        if not (checks.get("station_not_held_by_other", True)
                or checks.get("station_held_by_this_station", True)):
            if action == ControlAction.LOCK and holder == self.station_id:
                reasons.append("row is already held by this work station")
            elif holder is not None and holder != self.station_id:
                reasons.append(
                    f"row is held by another work station {holder!r} (mutual exclusion)")
            else:
                reasons.append("row is held by another work station (mutual exclusion)")
        if not checks["device_powered"]:
            reasons.append("device is not powered; control cannot take effect")
        if not checks["independent_operation_right"]:
            reasons.append("console lacks independent operation permission")

        # State-machine legality.
        state = self.state_of(row)
        if action == ControlAction.LOCK and state != LockState.UNLOCKED:
            reasons.append(f"row is already {state.value}")
        if action in (ControlAction.START_SELF_TEST, ControlAction.FINISH_SELF_TEST,
                      ControlAction.REOPEN) and state == LockState.UNLOCKED:
            reasons.append("row is not locked")
        if action == ControlAction.START_SELF_TEST and state == LockState.SELF_TEST:
            reasons.append("self-test already running")
        if action == ControlAction.FINISH_SELF_TEST and state != LockState.SELF_TEST:
            reasons.append("no self-test is running on this row")
        if action == ControlAction.REOPEN and state == LockState.SELF_TEST:
            reasons.append("cannot reopen while a self-test is running")

        accepted = not reasons
        reason = "all checks passed" if accepted else "; ".join(reasons)
        decision = ControlDecision(
            accepted=accepted,
            action=action.value,
            row=row,
            reason=reason,
            checks=checks,
            simulated=simulated,
            observation_reports_seen=reports_seen,
            evidence={
                "proof_id": proof.proof_id if proof else None,
                "permit_id": permit.permit_id if permit else None,
                "proof_expires_at": proof.expires_at if proof else None,
                "permit_expires_at": permit.expires_at if permit else None,
            },
        )
        record = self.chain.append("control-decision", decision.to_dict())
        decision.record_seq = record.seq
        return decision

    # -- physical side: lock and reopen only ----------------------------- #
    def lock_row(self, row: int, proof: EmptyRangeProof | None,
                 permit: MaintenancePermit | None) -> ControlDecision:
        decision = self.evaluate(ControlAction.LOCK, row, proof, permit,
                                 simulated=False)
        if decision.accepted:
            self.registry.put(SeatLock(
                row=row, state=LockState.LOCKED, station_id=self.station_id,
                console_id=self.console_id, permit_id=permit.permit_id,
                proof_id=proof.proof_id, locked_at=self.clock.timestamp(),
            ))
            self.chain.append("seat-state", {"row": row, "state": LockState.LOCKED.value,
                                             "station_id": self.station_id})
        return decision

    def reopen_row(self, row: int, proof: EmptyRangeProof | None,
                   permit: MaintenancePermit | None) -> ControlDecision:
        decision = self.evaluate(ControlAction.REOPEN, row, proof, permit,
                                 simulated=False)
        if decision.accepted:
            self.registry.remove(row)
            self.chain.append("seat-state", {"row": row,
                                             "state": LockState.UNLOCKED.value,
                                             "station_id": self.station_id})
        return decision

    def start_self_test(self, *_args, **_kwargs) -> ControlDecision:
        # The physical console can never drive a load self-test, even with
        # otherwise perfect evidence.
        raise UnauthorisedControl(
            "load self-tests run only through the simulated control entry"
        )

    # -- handover support ------------------------------------------------- #
    def restore_locks(self, locks: list[dict]) -> None:
        """Replay accepted lock state onto the shared registry."""
        self.registry.restore(locks, self.console_id)

    def export_locks(self) -> list[dict]:
        return self.registry.export()


class SimulatedControlEntry:
    """The only entry where a load self-test may run.

    It owns no special privilege: it calls the very same ``evaluate`` the
    physical console uses, so an unauthorised request or expired/tainted
    evidence fails here exactly as it would fail on the actuator -- including
    when identical field readings are available through the observation feed.
    """

    def __init__(self, console: MaintenanceConsole):
        self.console = console

    def _refuse_or_apply(self, action: ControlAction, row: int,
                         proof: EmptyRangeProof | None,
                         permit: MaintenancePermit | None) -> ControlDecision:
        decision = self.console.evaluate(action, row, proof, permit, simulated=True)
        if not decision.accepted:
            return decision
        now = self.console.clock.timestamp()
        registry = self.console.registry
        if action == ControlAction.LOCK:
            registry.put(SeatLock(
                row=row, state=LockState.LOCKED, station_id=self.console.station_id,
                console_id=self.console.console_id, permit_id=permit.permit_id,
                proof_id=proof.proof_id, locked_at=now,
            ))
        elif action == ControlAction.START_SELF_TEST:
            registry.get(row).state = LockState.SELF_TEST
        elif action == ControlAction.FINISH_SELF_TEST:
            registry.get(row).state = LockState.LOCKED
        elif action == ControlAction.REOPEN:
            registry.remove(row)
        self.console.chain.append(
            "seat-state",
            {"row": row, "state": self.console.state_of(row).value,
             "station_id": self.console.station_id, "simulated": True},
        )
        return decision

    def lock(self, row, proof, permit):
        return self._refuse_or_apply(ControlAction.LOCK, row, proof, permit)

    def start_self_test(self, row, proof, permit):
        return self._refuse_or_apply(ControlAction.START_SELF_TEST, row, proof, permit)

    def finish_self_test(self, row, proof, permit):
        return self._refuse_or_apply(ControlAction.FINISH_SELF_TEST, row, proof, permit)

    def reopen(self, row, proof, permit):
        return self._refuse_or_apply(ControlAction.REOPEN, row, proof, permit)

    def run_full_empty_row_test(self, row: int, proof: EmptyRangeProof | None,
                                permit: MaintenancePermit | None) -> list[ControlDecision]:
        """The legal happy path: lock, self-test, finish, reopen -- all simulated."""
        return [
            self.lock(row, proof, permit),
            self.start_self_test(row, proof, permit),
            self.finish_self_test(row, proof, permit),
            self.reopen(row, proof, permit),
        ]
