"""Tests for the night-shift equipment-recall pipeline.

Covers:
* the repaired door handover (the shipped ``known_issues/history.py`` example
  now passes and the replacement terminal's history is really reconstructed);
* the two-post separation: door scope from real checks + service windows,
  materials post applying area/consent/channel facts;
* the full strategy-A night run (early lawful delivery, responder immutability,
  merged-record narrowing + one supplement round, original-number audits);
* the window-only sensitivity and the channel-revocation retry rule;
* box chain/signature integrity and a minimal one-viewer legal delivery.

Run:  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import sys
import unittest
from datetime import date, datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from festival import crypto
from festival.door import DoorTerminal, TicketView
from festival.night_recall import (
    CAST_KEYS,
    T_FIRST,
    T_SUPPLEMENT,
    at,
    build_night_world,
    run_all,
    run_channel_revocation,
    run_strategy_a,
    run_window_sensitivity,
)
from festival.recall import (
    Authorization,
    Channel,
    ConsentLedger,
    DoorGuard,
    Interval,
    MaterialsNoticePost,
    NoticeDecision,
    NoticePlan,
    Presence,
    ServiceWindow,
    SimulatedNoticeBox,
    TicketRef,
    merge_device_records,
    DeviceRecord,
    ServiceSpan,
    Correction,
)

T = lambda h, m=0: datetime(2027, 3, 13, h, m)  # noqa: E731


# --------------------------------------------------------------------------- #
# 1. The handover bug fix
# --------------------------------------------------------------------------- #
class HandoverHistoryFixTest(unittest.TestCase):
    def test_shipped_handover_example_passes(self):
        # The repository-shipped 交班例 used to fail with OLD_HISTORY_MISSING.
        import known_issues.history as handover
        handover.check()  # raises AssertionError on regression

    def test_seed_reconstructs_log_and_replays_exit(self):
        view = TicketView("p", "fp", 0, date(2027, 3, 13), 12)
        door = DoorTerminal("gate-relief", view,
                            crypto.PrivateKey.generate().public)
        records = [
            {"seq": 1, "kind": "entry", "ticket_id": "T1", "index": 0,
             "accepted": True, "reason": "admitted", "seat": 1,
             "at": T(18, 48).isoformat(), "terminal_id": "gate-main"},
            {"seq": 2, "kind": "exit", "ticket_id": "T1", "index": 0,
             "accepted": True, "reason": "departed", "seat": 1,
             "at": T(19, 0).isoformat(), "terminal_id": "gate-main"},
            {"seq": 3, "kind": "entry", "ticket_id": "T2", "index": 0,
             "accepted": True, "reason": "admitted", "seat": 2,
             "at": T(19, 5).isoformat(), "terminal_id": "gate-main"},
        ]
        door.seed_history(records)
        hist = door.history()
        self.assertEqual([r["seq"] for r in hist], [1, 2, 3])
        self.assertEqual(len([r for r in hist if r["kind"] == "entry" and r["accepted"]]), 2)
        # T1 exited on the old gate -> not inside; T2 is still inside.
        self.assertEqual(door.admitted_count(), 2)
        self.assertEqual(door.inside_count(), 1)
        self.assertEqual(door._seq, 3)  # new scans continue after handed-over seq
        # The original entry's origin terminal survives the copy.
        self.assertEqual(hist[0]["terminal_id"], "gate-main")

    def test_night_world_handover_keeps_all_original_entries_and_cross_gate_exit(self):
        world = build_night_world()
        h = world.handover
        self.assertTrue(h["original_entries_queryable_at_relief"])
        self.assertEqual(h["main_admitted"], 4)
        self.assertEqual(h["relief_admitted"], 4)
        self.assertEqual(h["relief_inside"], 3)
        # Lin entered at the original gate but her accepted exit was scanned at
        # the relief gate after the seed replay restored her inside-state.
        lin = next(p for p in world.presences if p.ref == world.refs["lin"])
        self.assertEqual(lin.terminal_id, "gate-night-main")
        self.assertEqual(lin.exit_terminal_id, "gate-night-relief")
        # Zhou's whole short visit (entry + exit) happened on the original gate.
        zhou = next(p for p in world.presences if p.ref == world.refs["zhou"])
        self.assertEqual(zhou.terminal_id, "gate-night-main")
        self.assertEqual(zhou.exit_terminal_id, "gate-night-main")
        # The sold-but-never-checked Zheng produces no presence at all.
        self.assertNotIn(world.refs["zheng"].label, {p.ref.label for p in world.presences})


# --------------------------------------------------------------------------- #
# 2. Time math and record merging
# --------------------------------------------------------------------------- #
class IntervalMergeTest(unittest.TestCase):
    def test_overlap_and_intersection(self):
        a = Interval(T(19), T(21))
        self.assertTrue(a.overlaps(Interval(T(20), T(22))))
        self.assertEqual(a.intersection(Interval(T(20), T(22))), Interval(T(20), T(21)))
        self.assertFalse(a.overlaps(Interval(T(21), T(22))))  # strict endpoints

    def test_merge_applies_correction_and_unions_records(self):
        d1 = DeviceRecord("R1", "B", [
            ServiceSpan("s1", "A", T(18, 48), T(19, 2), "R1", event_id="EV-BAD"),
            ServiceSpan("s2", "A", T(19, 5), T(21), "R1", event_id="EV-OK1"),
        ])
        d2 = DeviceRecord("R2", "B", [
            ServiceSpan("s3", "A", T(21), T(22), "R2", event_id="EV-OK2"),
        ], corrections=[Correction("EV-BAD", "exclude", "staff demo")])
        fact = merge_device_records("B", [d1, d2])
        self.assertEqual([s.span_id for s in fact.spans], ["s2", "s3"])
        self.assertEqual(fact.excluded_event_ids, ("EV-BAD",))
        self.assertEqual(fact.merged_record_ids, ("R1", "R2"))


# --------------------------------------------------------------------------- #
# 3. Pure planning rules (minimal lawful set)
# --------------------------------------------------------------------------- #
class PlanningRulesTest(unittest.TestCase):
    def _world_pieces(self):
        refs = {k: TicketRef(f"T-{k}", 0) for k in ("a", "b", "c", "d")}
        presences = [
            Presence(refs["a"], "door", T(19), T(21)),
            Presence(refs["b"], "door", T(18, 50), T(19, 0)),
            Presence(refs["c"], "door", T(20), T(22)),
            Presence(refs["d"], "door", T(20), T(22)),
        ]
        windows = [ServiceWindow("W1", T(19, 5), T(22))]
        ledger = ConsentLedger()
        ledger.add(Authorization(refs["a"], True, [Channel("sms", "sim:sms:a-1")]))
        ledger.add(Authorization(refs["b"], True, [Channel("sms", "sim:sms:b-2")]))
        ledger.add(Authorization(refs["c"], False, [Channel("sms", "sim:sms:c-3")]))
        ledger.add(Authorization(refs["d"], True, [Channel("app", "sim:app:d-4", active=False)]))
        # e is a sold ticket with consent+channel but no attendance -> absent.
        ledger.add(Authorization(TicketRef("T-e", 0), True, [Channel("sms", "sim:sms:e-5")]))
        return refs, presences, windows, ledger

    def test_minimal_set_intersects_scope_consent_and_channel(self):
        refs, presences, windows, ledger = self._world_pieces()
        guard = DoorGuard()
        scope = guard.build_scope(presences, windows, generated_at=T_FIRST, batch_id="B")
        # b leaves at 19:00 before the window starts 19:05 -> no match.
        self.assertEqual(set(scope.labels), {refs["a"].label, refs["c"].label, refs["d"].label})
        post = MaterialsNoticePost()
        plan = post.plan(scope, ledger)
        sendable = {d.label for d in plan.sendable}
        self.assertEqual(sendable, {refs["a"].label})  # c no consent, d channel revoked
        reasons = {d.label: d.reason for d in plan.decisions}
        self.assertIn("did not consent", reasons[refs["c"].label])
        self.assertIn("no active contact channel", reasons[refs["d"].label])
        # The sold-only e is not even a decision: the door scope is the boundary.
        self.assertNotIn(TicketRef("T-e", 0).label, reasons)

    def test_window_change_alone_changes_the_set(self):
        refs, presences, _windows, ledger = self._world_pieces()
        guard = DoorGuard()
        post = MaterialsNoticePost()
        early = guard.build_scope(presences, [ServiceWindow("WE", T(18, 40), T(19, 55))],
                                  generated_at=T_FIRST)
        early_labels = set(post.lawful_labels(early, ledger))
        self.assertEqual(early_labels, {refs["a"].label, refs["b"].label})
        empty = guard.build_scope(presences, [], generated_at=T_FIRST)
        self.assertEqual(post.lawful_labels(empty, ledger), [])


# --------------------------------------------------------------------------- #
# 4. One viewer fully delivered and verified by original number
# --------------------------------------------------------------------------- #
class LegalDeliveryWalkthroughTest(unittest.TestCase):
    def test_single_lawful_viewer_send_deliver_confirm_audit(self):
        ref = TicketRef("night-desk-T000001", 0)
        presence = Presence(ref, "gate-night-relief", T(19, 12), T(21, 25))
        window = ServiceWindow("S1", T(19, 5), T(22))
        scope = DoorGuard("guard").build_scope([presence], [window],
                                               generated_at=T_FIRST, batch_id="B")
        ledger = ConsentLedger()
        ledger.add(Authorization(ref, True, [Channel("sms", "sim:sms:chenmo-5C08")]))
        post = MaterialsNoticePost("post")
        box = SimulatedNoticeBox("box")
        plan = post.plan(scope, ledger)
        outcomes = post.dispatch(plan, box, T_FIRST)
        self.assertEqual(len(outcomes), 1)
        o = outcomes[0]
        self.assertEqual(o.decision.label, ref.label)
        self.assertEqual(o.receipt.status, "delivered")
        # Delivery receipt verifies under the box key and is pinned to the
        # original ticket number.
        self.assertTrue(crypto.verify(
            box.public, crypto.DOMAIN["notice_receipt"],
            {**{k: getattr(o.receipt, k) for k in (
                "receipt_id", "message_id", "ref_label", "channel", "status",
                "detail", "at", "attempt")}, "record_hash": o.receipt.record_hash},
            o.receipt.sig))
        conf = box.record_confirmation(ref.label, o.message.message_id, "已取回设备", T_FIRST)
        audit = box.audit_ref(ref.label, post.public)
        self.assertTrue(audit["ok"], [c for c in audit["checks"] if not c["ok"]])
        self.assertEqual(audit["report"]["confirmations"][0]["response"], "已取回设备")
        self.assertTrue(box.verify_chain())

    def test_box_rejects_chain_break_and_unknown_confirmation_ref(self):
        box = SimulatedNoticeBox()
        post = MaterialsNoticePost()
        ref = TicketRef("T1", 0)
        decision = NoticeDecision(ref, True, "send", "ok", (), (),
                                  Channel("sms", "sim:sms:x"), "sim:sms:x")
        msg = post.issue_message(decision, box, T_FIRST, batch_id="B")
        # Wrong prev hash at posting is rejected.
        bad = type(msg)(**{**msg.__dict__, "prev_hash": "0" * 64,
                           "record_hash": msg.record_hash, "sig": msg.sig})
        with self.assertRaises(ValueError):
            box.post_message(bad)
        box.post_message(msg)
        with self.assertRaises(ValueError):
            box.record_confirmation("T2#0", msg.message_id, "x", T_FIRST)


# --------------------------------------------------------------------------- #
# 5. The full night strategy-A run + sensitivity scenarios
# --------------------------------------------------------------------------- #
class NightScenarioTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run_all()
        cls.night_run = cls.result["run"]
        cls.sens = cls.result["sensitivity"]
        cls.rev = cls.result["retry"]
        cls.world = cls.result["world"]

    def test_strategy_a_chosen_and_deltas_exact(self):
        r = self.night_run
        w = self.world
        self.assertEqual(r.sets["removed_by_merge"], {w.refs["zhou"].label})
        self.assertEqual(r.sets["added_by_merge"], {w.refs["he"].label})
        self.assertEqual(r.sets["kept"], {w.refs[k].label for k in ("lin", "chen", "wu", "sun")})
        self.assertEqual(r.final_obligations, [])

    def test_minimal_contact_counts_and_no_sold_or_unconsented(self):
        box = self.night_run.box
        w = self.world
        expected_counts = {"lin": 1, "zhou": 2, "chen": 1, "wu": 1, "sun": 1,
                          "zheng": 0, "he": 1, "qian": 0}
        for key, n in expected_counts.items():
            n_messages = len([m for mid in box.order for m in [box.messages[mid]]
                             if m.ref_label == w.refs[key].label])
            self.assertEqual(n_messages, n, key)
        # Zheng (sold only) and Qian (no consent) have empty box reports.
        self.assertEqual(box.report(w.refs["zheng"].label)["messages"], [])
        self.assertEqual(box.report(w.refs["qian"].label)["messages"], [])

    def test_all_contacted_refs_audit_ok_by_original_number(self):
        self.assertTrue(self.night_run.box.verify_chain())
        for key, audit in self.night_run.audits.items():
            self.assertTrue(audit["ok"], (key, [c for c in audit["checks"] if not c["ok"]]))

    def test_responder_state_remains_verifiable_and_unchanged(self):
        r = self.night_run
        w = self.world
        confs = r.box.confirmations_for_ref(w.refs["lin"].label)
        self.assertEqual(len(confs), 1)
        self.assertEqual(confs[0].response, "已取回设备")
        self.assertEqual(confs[0].conf_id, r.lin_snapshot["conf_id"])
        self.assertEqual(confs[0].record_hash, r.lin_snapshot["record_hash"])
        self.assertEqual(r.box.messages[r.lin_snapshot["message_id"]].record_hash,
                         r.lin_snapshot["message_record_hash"])
        # Her confirmation is linked to her original recall, not to any retry.
        self.assertEqual(confs[0].message_id, r.lin_snapshot["message_id"])

    def test_zhou_retraction_and_he_supplement_are_real(self):
        r = self.night_run
        w = self.world
        rt = r.retraction
        self.assertEqual(rt["message"].kind, "retraction")
        self.assertEqual(rt["message"].retracts, r.outcomes0["zhou"].message.message_id)
        self.assertEqual(rt["receipt"].status, "delivered")
        self.assertEqual(rt["withdrawal"].ref_label, w.refs["zhou"].label)
        self.assertEqual(r.he_outcome.decision.label, w.refs["he"].label)
        self.assertEqual(r.he_outcome.receipt.status, "delivered")
        # Zhou's box report shows both the original recall and its retraction.
        rep = r.box.report(w.refs["zhou"].label)
        self.assertEqual([m["kind"] for m in rep["messages"]], ["recall", "retraction"])
        self.assertEqual(len(rep["withdrawals"]), 1)
        self.assertEqual(rep["withdrawals"][0]["retraction_message_id"],
                         r.retraction["message"].message_id)

    def test_window_sensitivity_sets(self):
        v = self.sens["variants"]
        self.assertEqual(v["W_D1_first_record"], {"lin", "zhou", "chen", "wu", "sun"})
        self.assertEqual(v["W_MERGED_two_records"], {"lin", "chen", "wu", "sun", "he"})
        self.assertEqual(v["W_MID_2030_2050"], {"lin", "chen", "wu", "sun"})
        self.assertEqual(v["W_EARLY_1840_1855"], {"lin", "zhou"})
        self.assertEqual(v["W_EMPTY"], set())
        self.assertEqual(self.sens["headline_delta"]["removed_when_window_corrected"], {"zhou"})
        self.assertEqual(self.sens["headline_delta"]["added_when_late_segment_merged"], {"he"})

    def test_channel_revocation_retries_only_deliverable(self):
        rev = self.rev
        arm = rev["revoke_arm"]
        self.assertTrue(arm.revoked)
        self.assertEqual(arm.retried_keys, {"chen"})
        self.assertEqual(arm.blocked_keys, {"wu"})
        self.assertEqual(arm.still_should_notify, ["wu"])
        wu_receipts = arm.box.receipts_for_ref(self.world.refs["wu"].label)
        self.assertEqual(len(wu_receipts), 1)
        self.assertEqual(wu_receipts[0].status, "temporary_failure")
        chen_receipts = arm.box.receipts_for_ref(self.world.refs["chen"].label)
        self.assertEqual([r.status for r in chen_receipts],
                         ["temporary_failure", "delivered"])
        self.assertTrue(all(arm.audits_ok.values()))
        # Control: same fixed window, channels intact -> both retried.
        ok = rev["intact_arm"]
        self.assertFalse(ok.revoked)
        self.assertEqual(ok.retried_keys, {"chen", "wu"})
        self.assertEqual(ok.blocked_keys, set())
        self.assertEqual(ok.still_should_notify, [])

    def test_scenario_is_deterministic_and_runs_standalone(self):
        # Running the strategy alone on a fresh world must reproduce the same
        # headline membership (deterministic fixed clock + ids by sale order).
        run2 = run_strategy_a(build_night_world())
        self.assertEqual(run2.sets["removed_by_merge"], self.night_run.sets["removed_by_merge"])
        self.assertEqual(run2.sets["added_by_merge"], self.night_run.sets["added_by_merge"])
        self.assertEqual(run2.final_obligations, [])
        # The standalone revocation scenario builds its own world and asserts too.
        rev2 = run_channel_revocation()
        self.assertEqual(rev2["revoke_arm"].still_should_notify, ["wu"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
