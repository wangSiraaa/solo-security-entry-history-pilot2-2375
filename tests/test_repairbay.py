"""Tests for the repair-bay empty-row / seat-lock / handover design.

Run with:  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from repairbay.console import (
    LockRegistry,
    LockState,
    MaintenanceConsole,
    SimulatedControlEntry,
    UnauthorisedControl,
)
from repairbay.clock import Clock
from repairbay.gate import CertificationError, EmptyRangeProof, GateDesk
from repairbay.gateevents import GateEventLog
from repairbay.handover import HandoverChain, load_chain, verify_chain
from repairbay.observation import ObservationChannel, ObservedState
from repairbay.story import PATHS, run
from repairbay.terminal import ReplacementTerminal

SESSION = "matinee-2026-12-07"


def make_world(ttl_proof=900.0, ttl_permit=1800.0):
    clock = Clock(datetime(2026, 12, 7, 9, 0, 0))
    log = GateEventLog("gate-1", 12)
    t = clock.timestamp()
    log.record_entry(0, "T-1", t)
    log.record_entry(1, "T-2", t)
    log.record_entry(5, "T-5", t)  # entry without confirmed departure
    clock.advance(seconds=60)
    log.record_departure(1, "T-2", clock.timestamp())
    gate = GateDesk("gate-1", log, clock,
                    proof_ttl_seconds=ttl_proof, permit_ttl_seconds=ttl_permit)
    obs = ObservationChannel("display-1")
    return clock, log, gate, obs


class SeatingAndProofTest(unittest.TestCase):
    def setUp(self):
        self.clock, self.log, self.gate, self.obs = make_world()

    def test_empty_runs_and_occupied_rows(self):
        seating = self.log.seating()
        self.assertEqual(sorted(seating.occupied_rows()), [0, 5])
        self.assertEqual(seating.empty_runs(12), [(1, 4), (6, 11)])

    def test_unconfirmable_row_is_distinguished_from_unknown_row(self):
        # Row 5 has a legal entry and no confirmed departure; row 9 has no record.
        self.assertTrue(self.log.has_legal_record(5))
        self.assertFalse(self.log.seating().is_empty(5))
        self.assertFalse(self.log.has_legal_record(9))
        with self.assertRaises(CertificationError):
            self.gate.certify_empty_range(4, 6)
        # A clean empty run certifies fine.
        proof = self.gate.certify_empty_range(7, 9)
        ok, _ = self.gate.verify_proof(proof)
        self.assertTrue(ok)

    def test_rejected_events_do_not_move_seating(self):
        before = self.log.seating().occupied_rows()
        self.log.record_entry(0, "T-duplicate", self.clock.timestamp())  # occupied
        self.log.record_departure(7, "T-ghost", self.clock.timestamp())   # no entry
        self.assertEqual(self.log.seating().occupied_rows(), before)

    def test_tampered_proof_fails_signature_check(self):
        proof = self.gate.certify_empty_range(7, 9)
        tampered = EmptyRangeProof(**{**proof.to_dict(), "last": 10})
        ok, reason = self.gate.verify_proof(tampered)
        self.assertFalse(ok)
        self.assertIn("signature", reason)

    def test_proof_expiry(self):
        proof = self.gate.certify_empty_range(7, 9)
        self.clock.advance(seconds=self.gate.proof_ttl + 1)
        ok, reason = self.gate.verify_proof(proof)
        self.assertFalse(ok)
        self.assertIn("expired", reason)


class PermitTest(unittest.TestCase):
    def setUp(self):
        self.clock, self.log, self.gate, self.obs = make_world()

    def test_only_writeback_console_may_permit_scheduled_segment(self):
        with self.assertRaises(CertificationError):
            self.gate.issue_permit("M2", SESSION, 6, 7, scheduled=True,
                                   writeback_authorised=False)
        permit = self.gate.issue_permit("M1", SESSION, 6, 7, scheduled=True,
                                        writeback_authorised=True)
        ok, _ = self.gate.verify_permit(permit)
        self.assertTrue(ok)

    def test_permit_refused_over_occupied_rows(self):
        with self.assertRaises(CertificationError):
            self.gate.issue_permit("M1", SESSION, 4, 6, scheduled=False,
                                   writeback_authorised=True)

    def test_permit_binds_one_console(self):
        p = self.gate.issue_permit("M1", SESSION, 8, 9, scheduled=False,
                                   writeback_authorised=True)
        self.assertEqual(p.console_id, "M1")
        other = MaintenanceConsole("M2", "bay-8", self.gate, self.clock,
                                   registry=LockRegistry())
        proof = self.gate.certify_empty_range(8, 9)
        d = SimulatedControlEntry(other).lock(8, proof, p)
        self.assertFalse(d.accepted)
        self.assertIn("different maintenance console", d.reason)


class ObservationChannelTest(unittest.TestCase):
    def test_observation_has_no_control_surface(self):
        channel = ObservationChannel("display-1")
        report = channel.ingest(9, ObservedState.LOOKS_FREE, "row 9 free", 1.0)
        self.assertTrue(channel.verify(report))
        self.assertEqual(channel.feed()[0].display_text, "row 9 free")
        control_words = ("lock", "reopen", "control", "test", "actuate")
        self.assertEqual(
            [a for a in dir(channel) if any(w in a for w in control_words)], []
        )

    def test_same_reading_through_observation_cannot_authorise(self):
        clock, log, gate, obs = make_world()
        console = MaintenanceConsole("M1", "bay-7", gate, clock,
                                     writeback_authorised=True, observation=obs)
        sim = SimulatedControlEntry(console)
        proof = gate.certify_empty_range(8, 10)
        permit = gate.issue_permit("M1", SESSION, 8, 10, scheduled=False,
                                   writeback_authorised=True)
        # Expire the proof; the display keeps reporting the identical reading.
        clock.advance(seconds=gate.proof_ttl + 5)
        obs.ingest(10, ObservedState.LOOKS_FREE,
                   "row 10 looks empty (same reading as before)", clock.timestamp())
        d = sim.lock(10, proof, permit)
        self.assertFalse(d.accepted)
        self.assertGreaterEqual(d.observation_reports_seen, 1)
        self.assertIn("expired", d.reason)


class SeatLockControlTest(unittest.TestCase):
    def setUp(self):
        self.clock, self.log, self.gate, self.obs = make_world()
        self.registry = LockRegistry()
        self.console = MaintenanceConsole("M1", "bay-7", self.gate, self.clock,
                                          writeback_authorised=True,
                                          observation=self.obs,
                                          registry=self.registry)
        self.sim = SimulatedControlEntry(self.console)
        self.proof = self.gate.certify_empty_range(8, 10)
        self.permit = self.gate.issue_permit("M1", SESSION, 8, 10,
                                             scheduled=False,
                                             writeback_authorised=True)

    def test_full_simulated_empty_row_test(self):
        decisions = self.sim.run_full_empty_row_test(9, self.proof, self.permit)
        self.assertTrue(all(d.accepted for d in decisions))
        self.assertEqual(
            [d.action for d in decisions],
            ["lock", "start-self-test", "finish-self-test", "reopen"],
        )
        self.assertEqual(self.console.state_of(9), LockState.UNLOCKED)

    def test_physical_console_never_runs_self_test(self):
        self.console.lock_row(8, self.proof, self.permit)
        with self.assertRaises(UnauthorisedControl):
            self.console.start_self_test(8, self.proof, self.permit)

    def test_station_mutual_exclusion(self):
        d = self.console.lock_row(8, self.proof, self.permit)
        self.assertTrue(d.accepted)
        other = MaintenanceConsole("M3", "bay-9", self.gate, self.clock,
                                   writeback_authorised=True,
                                   registry=self.registry)
        other_permit = self.gate.issue_permit("M3", SESSION, 8, 10,
                                              scheduled=False,
                                              writeback_authorised=True)
        d2 = other.lock_row(8, self.proof, other_permit)
        self.assertFalse(d2.accepted)
        self.assertTrue(
            "another work station" in d2.reason
            or "already locked" in d2.reason
        )
        self.assertFalse(d2.checks["station_not_held_by_other"])

    def test_power_loss_blocks_but_keeps_lock(self):
        self.console.lock_row(8, self.proof, self.permit)
        self.console.powered = False
        d = self.sim.reopen(8, self.proof, self.permit)
        self.assertFalse(d.accepted)
        self.assertEqual(self.console.state_of(8), LockState.LOCKED)
        self.console.powered = True
        d = self.sim.reopen(8, self.proof, self.permit)
        self.assertTrue(d.accepted)

    def test_independent_right_withdrawal_blocks_but_keeps_lock(self):
        self.console.lock_row(8, self.proof, self.permit)
        self.console.independent_operator = False
        d = self.sim.lock(10, self.proof, self.permit)
        self.assertFalse(d.accepted)
        self.assertIn("independent operation", d.reason)
        self.assertEqual(self.console.state_of(8), LockState.LOCKED)

    def test_no_evidence_requests_fail(self):
        d = self.sim.lock(10, None, None)
        self.assertFalse(d.accepted)
        self.assertIn("no empty-seat evidence", d.reason)
        self.assertIn("no maintenance permit", d.reason)

    def test_state_machine_illegal_transitions_refused(self):
        # reopen without a lock
        d = self.sim.reopen(10, self.proof, self.permit)
        self.assertFalse(d.accepted)
        self.assertIn("not locked", d.reason)
        self.sim.lock(10, self.proof, self.permit)
        self.sim.start_self_test(10, self.proof, self.permit)
        # cannot reopen mid self-test
        d = self.sim.reopen(10, self.proof, self.permit)
        self.assertFalse(d.accepted)
        self.assertIn("self-test is running", d.reason)

    def test_every_decision_is_chained(self):
        self.sim.lock(10, self.proof, self.permit)
        self.assertGreaterEqual(len(self.console.chain), 2)
        ok, msg = verify_chain(
            self.console.chain.export(),
            {self.console.console_id: self.console.chain.public},
        )
        self.assertTrue(ok, msg)


class TaintAndLateDataTest(unittest.TestCase):
    def setUp(self):
        self.clock, self.log, self.gate, self.obs = make_world()
        self.console = MaintenanceConsole("M1", "bay-7", self.gate, self.clock,
                                          writeback_authorised=True)
        self.sim = SimulatedControlEntry(self.console)

    def test_late_entry_taints_evidence_and_splits_runs(self):
        proof = self.gate.certify_empty_range(8, 11)
        permit = self.gate.issue_permit("M1", SESSION, 8, 11, scheduled=False,
                                        writeback_authorised=True)
        d = self.sim.lock(10, proof, permit)
        self.assertTrue(d.accepted)
        self.clock.advance(seconds=30)
        self.gate.ingest_late_event(9, "T-late", "entry", self.clock.timestamp())
        self.assertTrue(self.gate.proof_is_tainted(proof))
        self.assertTrue(self.gate.permit_is_tainted(permit))
        # New actions on the tainted credentials fail even though row 10 itself
        # is still physically empty.
        d2 = self.sim.lock(11, proof, permit)
        self.assertFalse(d2.accepted)
        self.assertIn("tainted", d2.reason)
        # The previously reliable lock stays in place.
        self.assertEqual(self.console.state_of(10), LockState.LOCKED)
        # Runs are split; the late-occupied row is gone from the empty runs.
        self.assertIn((10, 11), self.gate.certified_empty_runs())
        self.assertNotIn(9, [r for run in self.gate.certified_empty_runs()
                             for r in range(run[0], run[1] + 1)])

    def test_tainted_credential_cannot_be_renewed(self):
        proof = self.gate.certify_empty_range(8, 9)
        self.gate.ingest_late_event(8, "T-late", "entry", self.clock.timestamp())
        ok, reason = self.gate.verify_proof(proof)
        self.assertFalse(ok)
        self.assertIn("tainted", reason)


class HandoverChainTest(unittest.TestCase):
    def test_tamper_drop_and_unknown_key_detected(self):
        chain = HandoverChain("M1")
        chain.append("control-decision", {"accepted": True, "row": 8})
        chain.append("seat-state", {"row": 8, "state": "locked"})
        exported = chain.export()
        trusted = {"M1": chain.public}
        ok, _ = verify_chain(exported, trusted, expected_terminal="M1")
        self.assertTrue(ok)

        tampered = [dict(exported[0]), dict(exported[1])]
        tampered[0]["body"] = {"accepted": True, "row": 9}
        ok, _ = verify_chain(tampered, trusted)
        self.assertFalse(ok)

        ok, _ = verify_chain(exported[1:], trusted)  # dropped first record
        self.assertFalse(ok)

        ok, _ = verify_chain(exported, {"stranger": chain.public})  # no key
        self.assertFalse(ok)

        wrong_id = [dict(r, terminal_id="other") for r in exported]
        ok, _ = verify_chain(wrong_id, trusted)
        self.assertFalse(ok)

    def test_chain_rehydrates_and_continues(self):
        chain = HandoverChain("M1")
        chain.append("control-decision", {"row": 8})
        restored = load_chain(chain.export(), "M1-relief")
        self.assertEqual(restored.tip(), chain.tip())
        record = restored.append("seat-state", {"row": 8, "state": "locked"})
        self.assertEqual(record.seq, 2)
        self.assertEqual(record.prev_hash, chain.tip())


class TerminalReplacementTest(unittest.TestCase):
    def _predecessor(self):
        clock, log, gate, obs = make_world()
        registry = LockRegistry()
        m1 = MaintenanceConsole("M1", "bay-7", gate, clock,
                                writeback_authorised=True, observation=obs,
                                registry=registry)
        proof = gate.certify_empty_range(8, 10)
        permit = gate.issue_permit("M1", SESSION, 8, 10, scheduled=False,
                                   writeback_authorised=True)
        m1.lock_row(8, proof, permit)
        return clock, log, gate, obs, m1, proof, permit, registry

    def test_successor_keeps_verified_local_records_and_locks(self):
        clock, log, gate, obs, m1, proof, permit, registry = self._predecessor()
        exported = m1.chain.export()
        locks = m1.export_locks()
        trusted = {"M1": m1.chain.public}
        relief = ReplacementTerminal("M1", "bay-7", gate, clock,
                                     hardware_id="M1-relief",
                                     writeback_authorised=True, observation=obs,
                                     registry=registry)
        result = relief.take_over(exported, trusted, "M1", locks)
        self.assertTrue(result.verified)
        self.assertEqual(result.records_restored, len(exported))
        self.assertEqual(relief.console.state_of(8), LockState.LOCKED)
        # New appends continue the same chain.
        seq = relief.console.chain.append(
            "control-decision", {"accepted": False, "row": 9}).seq
        self.assertEqual(seq, len(exported) + 1)

    def test_handover_rejects_forged_chain(self):
        clock, log, gate, obs, m1, proof, permit, registry = self._predecessor()
        self.assertEqual(registry.state_of(8), LockState.LOCKED)
        forged = [dict(r) for r in m1.chain.export()]
        forged[0]["body"] = {"row": 999}
        # A brand-new registry stands in for the successor's fresh hardware.
        fresh_registry = LockRegistry()
        relief = ReplacementTerminal("M1", "bay-7", gate, clock,
                                     registry=fresh_registry)
        result = relief.take_over(forged, {"M1": m1.chain.public}, "M1",
                                  m1.export_locks())
        self.assertFalse(result.verified)
        self.assertEqual(result.locks_restored, [])
        self.assertEqual(relief.console.state_of(8), LockState.UNLOCKED)

    def test_evidence_swap_keeps_workstation_rights_and_lock(self):
        clock, log, gate, obs, m1, proof, permit, registry = self._predecessor()
        clock.advance(seconds=gate.proof_ttl + 10)
        relief = ReplacementTerminal("M1", "bay-7", gate, clock,
                                     writeback_authorised=True,
                                     registry=registry)
        relief.take_over(m1.chain.export(), {"M1": m1.chain.public}, "M1",
                         m1.export_locks())
        fresh_proof = gate.certify_empty_range(8, 10)
        fresh_permit = gate.issue_permit("M1", SESSION, 8, 10, scheduled=False,
                                         writeback_authorised=True)
        # Stale evidence cannot drive a new action...
        d = relief.console.lock_row(10, proof, fresh_permit)
        self.assertFalse(d.accepted)
        # ...the safety lock never moves...
        self.assertEqual(relief.console.state_of(8), LockState.LOCKED)
        # ...and fresh evidence works under the same workstation identity.
        d = relief.console.lock_row(10, fresh_proof, fresh_permit)
        self.assertTrue(d.accepted)

    def test_control_withdrawal_keeps_evidence_and_lock(self):
        clock, log, gate, obs, m1, proof, permit, registry = self._predecessor()
        relief = ReplacementTerminal("M1", "bay-7", gate, clock,
                                     writeback_authorised=True,
                                     registry=registry)
        relief.take_over(m1.chain.export(), {"M1": m1.chain.public}, "M1",
                         m1.export_locks())
        fresh_proof = gate.certify_empty_range(8, 10)
        fresh_permit = gate.issue_permit("M1", SESSION, 8, 10, scheduled=False,
                                         writeback_authorised=True)
        relief.withdraw_control()
        d = relief.console.reopen_row(8, fresh_proof, fresh_permit)
        self.assertFalse(d.accepted)
        self.assertEqual(relief.console.state_of(8), LockState.LOCKED)
        relief.restore_control()
        d = relief.console.reopen_row(8, fresh_proof, fresh_permit)
        self.assertTrue(d.accepted)
        self.assertEqual(relief.console.state_of(8), LockState.UNLOCKED)


class StoryTest(unittest.TestCase):
    def test_both_paths_satisfy_the_brief(self):
        for path in PATHS:
            with self.subTest(path=path):
                s = run(path).steps
                # certification conservatism
                self.assertFalse(s["range_4_6_certified"])
                self.assertIn(5, s["seating"]["unconfirmable_rows"])
                # observation cannot control
                self.assertEqual(s["observation"]["control_methods_on_ingress"], [])
                self.assertTrue(s["observation"]["report_signed"])
                # happy path
                self.assertTrue(s["happy_path"]["physical_lock_accepted"])
                self.assertTrue(s["happy_path"]["simulated_all_accepted"])
                self.assertEqual(s["happy_path"]["row9_final_state"], "unlocked")
                self.assertTrue(s["physical_self_test_blocked"])
                # every refusal is a real refusal
                for name, d in s["refusals"].items():
                    self.assertFalse(d["accepted"], name)
                # single writeback seat
                self.assertIn("writeback-authorised", s["scheduled_permit_for_m2"])
                # handover
                self.assertTrue(s["handover"]["chain_ok"])
                self.assertTrue(s["handover"]["takeover_verified"])
                self.assertEqual(s["handover"]["row8_state_after_swap"], "locked")
                # orthogonal fault injections
                self.assertTrue(s["evidence_only_swap"]["stale_evidence_refused"])
                self.assertTrue(
                    s["evidence_only_swap"]["row8_lock_held_throughout"])
                self.assertTrue(
                    s["control_only_withdrawal"]["request_refused_while_withdrawn"])
                self.assertTrue(s["control_only_withdrawal"]["row8_lock_survived"])
                # late data: the previously reliable safety interval stays locked
                self.assertTrue(s["late_data"]["proof_tainted"])
                self.assertTrue(s["late_data"]["new_action_refused"])
                self.assertEqual(s["late_data"]["safety_lock_state"], "locked")
                self.assertEqual(s["late_data"]["safety_lock_row"], 10)
                self.assertGreaterEqual(
                    len(s["late_data"]["post_late_sub_run_permits"]), 2)

    def test_jit_path_requires_a_fresh_permit_per_application(self):
        s = run("just_in_time").steps
        self.assertIsNone(s["evidence"]["standing_permit_id"])
        self.assertIn("jit_without_permit", s["refusals"])
        self.assertFalse(s["refusals"]["jit_without_permit"]["accepted"])
        # Two applications (physical lock + simulated sequence) mean two
        # distinct, freshly cut segment approvals.
        self.assertGreaterEqual(s["happy_path"]["distinct_permits_used"], 2)

    def test_dedicated_path_holds_a_standing_permit(self):
        s = run("dedicated").steps
        self.assertIsNotNone(s["evidence"]["standing_permit_id"])
        self.assertNotIn("jit_without_permit", s["refusals"])
        # The standing permit is reused, never re-approved per action.
        self.assertEqual(s["happy_path"]["distinct_permits_used"], 1)


if __name__ == "__main__":
    unittest.main()
