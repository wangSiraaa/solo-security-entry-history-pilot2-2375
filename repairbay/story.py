"""End-to-end narrative for the repair-bay exercise.

The venue has twelve folding-chair rows.  Two segments are already in service
for the day session -- segment A (rows 0-3) and segment B (rows 4-7) -- and
exactly one maintenance console (``bay-7/M1``) holds the day-session writeback
authorisation.  Rows 8-11 have no legal record and form the verifiable empty
run; row 5 has an accepted entry whose departure cannot yet be confirmed, so it
must stay uncertifiable even if a display says otherwise.

Two authorisation paths are implemented, parametrised by ``path``:

* ``dedicated``     -- a short, row-scoped maintenance permit is issued up
  front for a verified continuous empty run (Path A, the recommended one);
* ``just_in_time``  -- no standing permit; every action application asks the
  gate to approve that segment against the live admission state at action time
  (Path B).  An application with no freshly cut permit is refused.

The late-data chapter then shows that delayed gate events taint fresh evidence
and shrink the testable runs, but never unlock a safety interval that was
reliably locked earlier.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .clock import Clock
from .console import LockRegistry, MaintenanceConsole, SimulatedControlEntry
from .gate import CertificationError, GateDesk
from .gateevents import GateEventLog
from .handover import verify_chain
from .observation import ObservationChannel, ObservedState
from .terminal import ReplacementTerminal

ROW_COUNT = 12
SESSION = "matinee-2026-12-07"
PATHS = ("dedicated", "just_in_time")


def _clock() -> Clock:
    # Fixed "now" so expiry/taint behaviour is deterministic across runs.
    return Clock(datetime(2026, 12, 7, 9, 0, 0))


@dataclass
class StoryResult:
    path: str
    steps: dict = field(default_factory=dict)


def _seed_gate(gate: GateEventLog, clock: Clock) -> None:
    t = clock.timestamp()
    # Segment A: four holders inside, no departures.
    for row, ticket in zip(range(0, 4), ("T-101", "T-102", "T-103", "T-104")):
        gate.record_entry(row, ticket, t)
    # Segment B: row 4 entered and has now left; row 5 is inside and its
    # departure cannot be confirmed yet.
    gate.record_entry(4, "T-201", t)
    gate.record_entry(5, "T-202", t)
    clock.advance(seconds=120)
    gate.record_departure(4, "T-201", clock.timestamp())


def run(path: str = "dedicated") -> StoryResult:
    if path not in PATHS:
        raise ValueError(f"unknown path {path!r}; choose one of {PATHS}")
    res = StoryResult(path)
    steps = res.steps
    clock = _clock()
    gate_log = GateEventLog("gate-north", ROW_COUNT)
    _seed_gate(gate_log, clock)
    gate = GateDesk("gate-north", gate_log, clock)
    observation = ObservationChannel("inspector-display-1")

    # ---- 1. what the gate can certify right now ------------------------ #
    seating = gate_log.seating()
    steps["seating"] = {
        "occupied_rows": sorted(seating.occupied_rows()),
        "certifiable_empty_runs": gate.certified_empty_runs(),
        "unconfirmable_rows": gate.unconfirmable_rows(),
    }
    try:
        gate.certify_empty_range(4, 6)  # spans row 5
        steps["range_4_6_certified"] = True
    except CertificationError as exc:
        steps["range_4_6_certified"] = False
        steps["range_4_6_rejection"] = str(exc)

    # ---- 2. observation ingress: readings only, no control surface ----- #
    report = observation.ingest(
        9, ObservedState.LOOKS_FREE,
        "INSPECTOR DISPLAY: row 9 appears empty, please lock it",
        clock.timestamp(),
    )
    control_attrs = [a for a in dir(observation)
                     if any(word in a for word in ("lock", "reopen", "control", "test"))]
    steps["observation"] = {
        "report_signed": observation.verify(report),
        "feed_size": len(observation.feed()),
        "control_methods_on_ingress": control_attrs,  # must be []
    }

    # ---- 3. evidence and authorisation for the empty run 8-10 ---------- #
    proof = gate.certify_empty_range(8, 10)
    registry = LockRegistry()
    m1 = MaintenanceConsole("M1", "bay-7", gate, clock,
                            writeback_authorised=True, observation=observation,
                            registry=registry)
    sim = SimulatedControlEntry(m1)

    def permit_for(first: int, last: int, *, scheduled: bool,
                   console_id: str = "M1", writeback: bool = True):
        return gate.issue_permit(
            console_id, SESSION, first, last, scheduled=scheduled,
            writeback_authorised=writeback,
        )

    if path == "dedicated":
        permit = permit_for(8, 10, scheduled=False)
    else:
        # Path B holds no standing permit; each application below cuts one.
        permit = None
    steps["evidence"] = {
        "path": path,
        "proof_id": proof.proof_id,
        "standing_permit_id": permit.permit_id if permit else None,
        "permit_ttl_seconds": gate.permit_ttl,
        "proof_ttl_seconds": gate.proof_ttl,
    }

    def action_permit(first: int, last: int, *, scheduled: bool = False):
        # Dedicated path reuses the standing permit; JIT re-approves live.
        if path == "dedicated":
            return permit
        return permit_for(first, last, scheduled=scheduled)

    # ---- 4. legal empty-row work: physical lock + full simulated test -- #
    used_permits: list = []

    def take(first: int, last: int):
        p = action_permit(first, last)
        used_permits.append(p)
        return p

    physical_lock = m1.lock_row(8, proof, take(8, 10))
    test_run = sim.run_full_empty_row_test(9, proof, take(8, 10))
    steps["happy_path"] = {
        "physical_lock_accepted": physical_lock.accepted,
        "row8_state": m1.state_of(8).value,
        "simulated_sequence": [d.action for d in test_run],
        "simulated_all_accepted": all(d.accepted for d in test_run),
        "row9_final_state": m1.state_of(9).value,
        "reports_visible_on_decisions": test_run[0].observation_reports_seen,
        "distinct_permits_used": len({p.permit_id for p in used_permits}),
    }

    # ---- 5. refusals at the simulated control entry -------------------- #
    refusals: dict[str, dict] = {}

    # 5a. an unauthorised console holding someone else's permit.
    m2 = MaintenanceConsole("M2", "bay-8", gate, clock,
                            writeback_authorised=False, observation=observation,
                            registry=registry)
    sim2 = SimulatedControlEntry(m2)
    other_permit = permit_for(8, 10, scheduled=False)
    d = sim2.lock(10, proof, other_permit)
    refusals["foreign_permit"] = d.to_dict()

    # 5b. scheduled segment: the non-writeback console cannot even get paper.
    try:
        gate.issue_permit("M2", SESSION, 6, 7, scheduled=True,
                          writeback_authorised=False)
        steps["scheduled_permit_for_m2"] = "wrongly issued"
    except CertificationError as exc:
        steps["scheduled_permit_for_m2"] = str(exc)
    scheduled_permit = gate.issue_permit("M1", SESSION, 6, 7, scheduled=True,
                                         writeback_authorised=True)
    steps["scheduled_permit_for_m1"] = scheduled_permit.permit_id

    # 5c. station mutual exclusion: another workstation on a held row.
    #     Give M3 its own valid permit so only the mutex rule can refuse it.
    m3 = MaintenanceConsole("M3", "bay-9", gate, clock,
                            writeback_authorised=True, registry=registry)
    m3_permit = permit_for(8, 10, scheduled=False, console_id="M3")
    d = m3.lock_row(8, proof, m3_permit)
    refusals["station_mutex"] = d.to_dict()

    # 5d. power loss: same evidence, same readings, actuator cannot move.
    m1.powered = False
    d = sim.lock(10, proof, action_permit(8, 10))
    refusals["power_off"] = d.to_dict()
    m1.powered = True

    # 5e. independent-operation right withdrawn.
    m1.independent_operator = False
    d = sim.lock(10, proof, action_permit(8, 10))
    refusals["no_independent_right"] = d.to_dict()
    m1.independent_operator = True

    # 5f. JIT only: an application with no freshly approved permit is refused.
    if path == "just_in_time":
        d = sim.lock(10, proof, None)
        refusals["jit_without_permit"] = d.to_dict()

    # 5g. expired evidence: identical observation readings do not rescue it.
    clock.advance(seconds=gate.proof_ttl + 30)
    observation.ingest(10, ObservedState.LOOKS_FREE,
                       "INSPECTOR DISPLAY: row 10 still looks empty",
                       clock.timestamp())
    expired_proof = proof
    expired_permit = permit_for(8, 10, scheduled=False)  # fresh permit, stale proof
    d = sim.lock(10, expired_proof, expired_permit)
    refusals["expired_evidence_with_same_reading"] = d.to_dict()
    steps["expired_refusal_saw_reports"] = d.observation_reports_seen

    # 5h. physical side must never start a load self-test.
    physical_selftest_blocked = False
    try:
        m1.start_self_test(9, proof, expired_permit)
    except Exception as exc:  # noqa: BLE001 - asserted by message below
        physical_selftest_blocked = "simulated control entry" in str(exc)
    steps["physical_self_test_blocked"] = physical_selftest_blocked
    steps["refusals"] = refusals

    # ---- 6. terminal replacement with verified handover ---------------- #
    exported = m1.chain.export()
    locks = m1.export_locks()
    trusted = {m1.console_id: m1.chain.public, gate.gate_id: gate.public}
    chain_ok, chain_msg = verify_chain(exported, trusted,
                                       expected_terminal="M1")
    relief = ReplacementTerminal("M1", "bay-7", gate, clock,
                                 hardware_id="M1-relief",
                                 writeback_authorised=True,
                                 observation=observation,
                                 registry=registry)
    handover = relief.take_over(
        exported, trusted, predecessor_terminal_id="M1",
        predecessor_locks=locks,
    )
    steps["handover"] = {
        "chain_verification": chain_msg,
        "chain_ok": chain_ok,
        "takeover_verified": handover.verified,
        "hardware_id": relief.hardware_id,
        "records_restored": handover.records_restored,
        "locks_restored": handover.locks_restored,
        "row8_state_after_swap": relief.console.state_of(8).value,
    }

    # Fresh evidence cut after the swap (the old proof has expired by now).
    fresh_proof = gate.certify_empty_range(8, 10)
    fresh_permit = permit_for(8, 10, scheduled=False)

    # 6a. keep workstation rights, only swap the empty-seat evidence.
    d = relief.console.lock_row(10, expired_proof, fresh_permit)
    stale_refused = not d.accepted
    relief.refresh_evidence(fresh_proof, fresh_permit)
    d2 = relief.console.lock_row(10, fresh_proof, fresh_permit)
    steps["evidence_only_swap"] = {
        "stale_evidence_refused": stale_refused,
        "row8_lock_held_throughout": relief.console.state_of(8).value == "locked",
        "fresh_evidence_accepted": d2.accepted,
        "row10_state": relief.console.state_of(10).value,
    }

    # 6b. keep the evidence, withdraw device control only.
    relief.withdraw_control()
    d = relief.console.reopen_row(8, fresh_proof, fresh_permit)
    control_refused = not d.accepted
    lock_survives = relief.console.state_of(8).value == "locked"
    relief.restore_control()
    d2 = relief.console.reopen_row(8, fresh_proof, fresh_permit)
    steps["control_only_withdrawal"] = {
        "request_refused_while_withdrawn": control_refused,
        "row8_lock_survived": lock_survives,
        "reopen_after_restoration": d2.accepted,
        "row8_final_state": relief.console.state_of(8).value,
    }

    # ---- 7. late gate data: taint, shrunk runs, safety interval kept --- #
    late_proof = gate.certify_empty_range(8, 11)
    late_permit = permit_for(8, 11, scheduled=False)
    clock.advance(seconds=60)
    gate.ingest_late_event(9, "T-301", "entry", clock.timestamp())
    d = sim.lock(10, late_proof, late_permit)
    steps["late_data"] = {
        "new_occupied_rows": sorted(gate_log.seating().occupied_rows()),
        "certifiable_runs_after_late_entry": gate.certified_empty_runs(),
        "proof_tainted": gate.proof_is_tainted(late_proof),
        "permit_tainted": gate.permit_is_tainted(late_permit),
        "new_action_refused": not d.accepted,
        "refusal_reason": d.reason,
        # Row 10 was locked after the terminal swap and never reopened: the
        # late event must not release that previously reliable safety lock.
        "safety_lock_row": 10,
        "safety_lock_state": m1.state_of(10).value,
        "taint_blocks_renewal": gate.verify_permit(late_permit)[1],
    }
    # The late entry splits 8-11 into (6,8) and (10,11); only those sub-runs
    # can now be freshly certified, and never the row the late holder took.
    sub_run_permits = []
    for first, last in gate.certified_empty_runs():
        if last >= 8:
            sub_run_permits.append(
                gate.issue_permit("M1", SESSION, first, last,
                                  scheduled=False, writeback_authorised=True).permit_id
            )
    steps["late_data"]["post_late_sub_run_permits"] = sub_run_permits
    return res


if __name__ == "__main__":  # pragma: no cover
    import json
    import sys

    mode = sys.argv[1] if len(sys.argv) > 1 else "dedicated"
    result = run(mode)
    print(json.dumps({"path": result.path, "steps": result.steps},
                     indent=2, default=str))
