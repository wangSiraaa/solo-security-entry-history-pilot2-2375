"""End-to-end and unit tests for the offline festival wallet.

Run with:  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from festival import audit, crypto
from festival.assertion import LocalProofService, verify_assertion
from festival.audit_review import (
    AuditCommission,
    AuditService,
    measure_late_records,
    verify_case,
    verify_completion,
    verify_sample,
)
from festival.calendar import Program, Screening, age_on, days, default_program
from festival.credential import ExerciseCredential, LocalCredentialIssuer
from festival.door import DoorTerminal, TicketView
from festival.paths import PATH_A, PATH_B, for_mode, plan_program
from festival.preissue import PreIssueAuthority, verify_token
from festival.story import run
from festival.tickets import (
    DeskRejection,
    IssuedTicket,
    MixedHolderError,
    TicketDesk,
)
from festival.wallet import EligibilityUnavailable, NotEligible, Wallet

MODES = ("assertion", "preissue")


# --------------------------------------------------------------------------- #
# Crypto
# --------------------------------------------------------------------------- #
class CryptoTest(unittest.TestCase):
    def test_sign_verify_roundtrip(self):
        sk = crypto.PrivateKey.generate()
        payload = {"a": 1, "b": [1, 2, 3]}
        sig = sk.sign("dom", payload)
        self.assertTrue(crypto.verify(sk.public, "dom", payload, sig))

    def test_tamper_and_wrong_key_rejected(self):
        sk = crypto.PrivateKey.generate()
        sig = sk.sign("dom", {"a": 1})
        self.assertFalse(crypto.verify(sk.public, "dom", {"a": 2}, sig))
        self.assertFalse(crypto.verify(crypto.PrivateKey.generate().public, "dom", {"a": 1}, sig))
        self.assertFalse(crypto.verify(sk.public, "other-dom", {"a": 1}, sig))

    def test_group_sanity(self):
        self.assertEqual(crypto.P.bit_length(), 2048)
        self.assertEqual(pow(crypto.G, crypto.Q, crypto.P), 1)
        self.assertNotEqual(crypto.H_COMMIT, crypto.G)


# --------------------------------------------------------------------------- #
# Calendar / age math
# --------------------------------------------------------------------------- #
class CalendarTest(unittest.TestCase):
    def test_age_on_boundary(self):
        self.assertEqual(age_on(date(2008, 11, 29), date(2026, 11, 29)), 18)
        self.assertEqual(age_on(date(2008, 11, 29), date(2026, 11, 28)), 17)

    def test_default_program_has_gap_day(self):
        p = default_program()
        self.assertEqual((p.screening(1).date - p.screening(0).date).days, 2)


# --------------------------------------------------------------------------- #
# Story: both paths
# --------------------------------------------------------------------------- #
class StoryTestBase:
    mode: str = "assertion"

    @classmethod
    def setUpClass(cls):
        cls.result = run(cls.mode)
        cls.s = cls.result.steps

    # -- 1. programme registered ---------------------------------------- #
    def test_programme_registered_with_two_tiers(self):
        tiers = [x["tier"] for x in self.s["program"]["screenings"]]
        self.assertEqual(len(tiers), 2)
        self.assertEqual(sorted(tiers), [12, 18])
        self.assertGreaterEqual(self.s["program"]["gap_days_between"], 2)

    def test_path_choice_recorded(self):
        self.assertEqual(self.s["path_choice"]["name"], for_mode(self.mode).name)

    # -- 2/3. bundle for one holder ------------------------------------- #
    def test_full_bundle_bought_for_one_holder(self):
        b = self.s["alice_bundle"]
        self.assertEqual(b["stub_indices"], [0, 1])
        self.assertTrue(b["single_holder"])

    # -- 3. privacy of the presented material --------------------------- #
    def test_presentation_carries_no_dob_or_global_id(self):
        self.assertTrue(self.s["presentation_has_no_dob"])
        self.assertTrue(self.s["presentation_has_no_global_id"])

    # -- 4. door admission, replay, exit -------------------------------- #
    def test_entry_admitted(self):
        self.assertTrue(self.s["entry"]["accepted"])
        self.assertEqual(self.s["entry"]["seat"], 1)

    def test_same_stub_again_takes_no_extra_seat(self):
        r = self.s["replay"]
        self.assertFalse(r["accepted"])
        self.assertEqual(r["seats_used"], 1)
        self.assertIn("already admitted", r["reason"])

    def test_reentry_after_exit_takes_no_new_seat(self):
        r = self.s["reentry_same_stub"]
        self.assertFalse(r["accepted"])
        self.assertEqual(r["seats_used"], 1)
        self.assertEqual(r["inside"], 0)

    def test_exit_receipt_and_entry_receipt_valid(self):
        self.assertTrue(self.s["exit"]["accepted"])
        self.assertTrue(self.s["exit"]["receipt_valid"])
        self.assertTrue(self.s["entry_receipt_valid"])

    def test_door_sees_only_its_own_screening(self):
        self.assertTrue(self.s["door_sees_only_early"])

    # -- 5. birthday between the shows ---------------------------------- #
    def test_carol_birthday_falls_between_shows(self):
        c = self.s["carol"]
        self.assertTrue(c["birthday_is_gap_day"])
        self.assertFalse(c["early_eligible"])   # 17 at the 18+ opening
        self.assertTrue(c["late_eligible"])     # 18 at the 12+ closing

    def test_stitching_two_viewers_is_refused(self):
        self.assertTrue(self.s["stitch_rejected"])
        self.assertIn("different holders", self.s["stitch_reason"])

    def test_carols_own_bundle_refused_for_early_show(self):
        self.assertFalse(self.s["carol_own_bundle_sold"])
        self.assertIn("below tier", self.s["carol_early_refusal"])

    def test_refused_attempts_created_no_seats(self):
        books = self.s["desk_books_after_carol"]
        self.assertTrue(books["ok"])
        # Alice 2 + Carol late-only 1 = 3 seats; early kept just Alice's.
        self.assertEqual(books["seats"], 3)
        self.assertEqual(books["by_index"], {"0": 1, "1": 2})

    # -- 6. birthday on the late-show day, screening moved --------------- #
    def test_dave_turns_tier_age_on_late_day(self):
        d = self.s["dave"]
        self.assertEqual(d["age_on_late_day"], 12)
        self.assertEqual(d["age_one_day_earlier"], 11)
        self.assertTrue(d["late_eligible_on_day"])

    def test_moved_date_rejects_old_eligibility(self):
        m = self.s["dave_moved_date"]
        self.assertFalse(m["accepted"])
        self.assertEqual(m["seats_used"], 0)
        self.assertIn("does not match", m["reason"])

    def test_prior_receipts_stay_queryable(self):
        q = self.s["prior_admissions_still_queryable"]
        self.assertGreaterEqual(q["count"], 1)
        self.assertTrue(q["entry_receipt_still_valid"])

    # -- 7. second programme, normal entrance, audit -------------------- #
    def test_second_programme_normal_entrance(self):
        self.assertTrue(self.s["shop2_normal_entrance"]["accepted"])

    def test_no_retained_material_contains_dob_or_global_id(self):
        for key in ("desk1_privacy", "desk2_privacy", "door_privacy"):
            p = self.s[key]
            self.assertTrue(p["searches_clean"], key)
            self.assertFalse(p["contains_holder_dob"], key)
            self.assertFalse(p["contains_exercise_id"], key)

    def test_door_retained_only_its_own_date(self):
        dates = self.s["door_privacy"]["dates_present"]
        self.assertEqual(len(dates), 1)

    def test_cross_shop_records_not_correlatable(self):
        self.assertFalse(self.s["cross_shop"]["correlatable"])
        self.assertEqual(self.s["cross_shop"]["shared"], [])

    def test_handles_stable_within_and_differ_across_programmes(self):
        a = self.result.assertions
        self.assertTrue(a["handle_stable_within_program"])
        self.assertTrue(a["handle_differs_across_programs"])
        self.assertNotEqual(a["erin_handle_p1"], a["erin_handle_p2"])


class AssertionPathStoryTest(StoryTestBase, unittest.TestCase):
    mode = "assertion"


class PreissuePathStoryTest(StoryTestBase, unittest.TestCase):
    mode = "preissue"


# --------------------------------------------------------------------------- #
# Path-specific behaviour
# --------------------------------------------------------------------------- #
class PathChoiceTest(unittest.TestCase):
    def test_choices_describe_known_date_property(self):
        self.assertFalse(PATH_A.late_date_ok)
        self.assertTrue(PATH_B.late_date_ok)
        self.assertEqual(for_mode("preissue"), PATH_A)
        self.assertEqual(for_mode("assertion"), PATH_B)

    def _setup(self, mode):
        issuer = LocalCredentialIssuer()
        program = default_program()
        service = LocalProofService()
        authority = PreIssueAuthority("auth", program.program_id,
                                      program.dates, sorted(set(program.tiers)))
        return issuer, program, service, authority

    def test_plan_reports_late_date_feasibility_under_both_paths(self):
        # A programme with a brand-new date that the pre-issue grid never saw.
        issuer, program, service, authority = self._setup("preissue")
        w = Wallet(issuer.mint(date(1990, 1, 1)), "preissue")
        # Pre-issue grid was built from the ORIGINAL dates only.
        extra = Program("late-added", [
            Screening("Added show", days(40), 12),
        ])
        plan = plan_program(extra, w, "preissue", authority=authority)
        self.assertFalse(plan[0]["feasible"])  # path A: no token for the new date
        plan_b = plan_program(extra, w, "assertion", service=service)
        self.assertTrue(plan_b[0]["feasible"])  # path B: service answers live

    def test_preissue_missing_date_raises(self):
        issuer, program, service, authority = self._setup("preissue")
        w = Wallet(issuer.mint(date(1990, 1, 1)), "preissue")
        new_day = days(50)
        with self.assertRaises(EligibilityUnavailable):
            w.obtain_preissued(authority, program.program_id, new_day, 12)

    def test_preissue_cannot_issue_offline_for_new_date(self):
        """Path A's weakness: a new date is unsellable even if the holder qualifies."""
        issuer, program, service, authority = self._setup("preissue")
        dob = date(1990, 1, 1)
        w = Wallet(issuer.mint(dob), "preissue")
        self.assertTrue(w.cred.meets(12, days(60)))
        with self.assertRaises(EligibilityUnavailable):
            w.obtain_preissued(authority, program.program_id, days(60), 12)

    def test_assertion_service_offline_falls_back_to_held_proof(self):
        issuer, program, service, authority = self._setup("assertion")
        w = Wallet(issuer.mint(date(1990, 1, 1)), "assertion")
        s = program.screening(1)
        w.prefetch_assertion(service, program.program_id, s.date, s.age_tier)
        service.go_offline()
        # We already hold the assertion for exactly this screening -> still admittable.
        proof = w.eligibility_for(program, 1, service=service)
        self.assertEqual(proof["kind"], "assertion")

    def test_assertion_service_offline_blocks_new_date(self):
        issuer, program, service, authority = self._setup("assertion")
        w = Wallet(issuer.mint(date(1990, 1, 1)), "assertion")
        service.go_offline()
        with self.assertRaises(EligibilityUnavailable):
            w.obtain_assertion(service, program.program_id, days(60), 12)


# --------------------------------------------------------------------------- #
# Non-transferability and tampering
# --------------------------------------------------------------------------- #
class NonTransferabilityTest(unittest.TestCase):
    def test_another_wallet_cannot_use_bought_stub(self):
        from festival.wallet import Wallet as W

        issuer = LocalCredentialIssuer()
        program = default_program()
        service = LocalProofService()
        desk = TicketDesk("d", program, {"preissue": crypto.PrivateKey.generate().public,
                                         "assertion": service.public})
        alice = W(issuer.mint(date(1990, 1, 1)), "assertion")
        mallory = W(issuer.mint(date(1990, 1, 1)), "assertion")
        for w in (alice, mallory):
            for i in range(2):
                s = program.screening(i)
                w.prefetch_assertion(service, program.program_id, s.date, s.age_tier)
        proofs = {i: alice.eligibility_for(program, i, service=service) for i in range(2)}
        sale = desk.sell(proofs)
        alice_ticket = IssuedTicket(sale, alice.binding_key(program.program_id), proofs)

        door = DoorTerminal("u", TicketView(program.program_id, program.fingerprint(), 0,
                                            program.screening(0).date, program.screening(0).age_tier),
                            desk.public, trusted={"assertion": service.public})
        # Mallory steals the stub and secret but can't sign with Alice's key.
        stolen = alice_ticket.present(0, "n1")
        stolen["binding_sig"] = mallory.binding_key(program.program_id).sign(
            "festival/stub-binding/v1", {"nonce": "n1", "ticket_id": sale.ticket_id, "index": 0})
        res = door.admit(stolen, "n1")
        self.assertFalse(res["accepted"])
        self.assertIn("binding", res["reason"])

    def test_tampered_stub_signature_rejected(self):
        issuer = LocalCredentialIssuer()
        program = default_program()
        service = LocalProofService()
        desk = TicketDesk("d", program, {"assertion": service.public})
        w = Wallet(issuer.mint(date(1990, 1, 1)), "assertion")
        for i in range(2):
            s = program.screening(i)
            w.prefetch_assertion(service, program.program_id, s.date, s.age_tier)
        proofs = {i: w.eligibility_for(program, i, service=service) for i in range(2)}
        sale = desk.sell(proofs)
        ticket = IssuedTicket(sale, w.binding_key(program.program_id), proofs)
        pres = ticket.present(0, "n")
        pres["stub"]["tier"] = 99  # tamper
        door = DoorTerminal("u", TicketView(program.program_id, program.fingerprint(), 0,
                                           program.screening(0).date, program.screening(0).age_tier),
                            desk.public, trusted={"assertion": service.public})
        self.assertFalse(door.admit(pres, "n")["accepted"])

    def test_desk_rejects_token_for_wrong_binding(self):
        """A pre-issued token minted for one wallet must not sell to another."""
        issuer = LocalCredentialIssuer()
        program = default_program()
        authority = PreIssueAuthority("a", program.program_id, program.dates,
                                      sorted(set(program.tiers)))
        desk = TicketDesk("d", program, {"preissue": authority.public})
        alice = Wallet(issuer.mint(date(1990, 1, 1)), "preissue")
        mallory = Wallet(issuer.mint(date(1990, 1, 1)), "preissue")
        s0 = program.screening(0)
        alice.obtain_preissued(authority, program.program_id, s0.date, s0.age_tier)
        good = alice.eligibility_for(program, 0)
        # Mallory swaps in her own binding key but keeps Alice's token.
        forged = dict(good)
        forged["binding_pub"] = mallory.binding_key(program.program_id).public
        forged["nullifier"] = mallory.nullifier(program.program_id)
        with self.assertRaises(DeskRejection):
            desk.sell({0: forged})


# --------------------------------------------------------------------------- #
# Desk reconciliation and signatures
# --------------------------------------------------------------------------- #
class DeskTest(unittest.TestCase):
    def _desk(self):
        program = default_program()
        service = LocalProofService()
        desk = TicketDesk("d", program, {"assertion": service.public})
        return program, service, desk

    def test_reconcile_signed_and_balanced(self):
        program, service, desk = self._desk()
        issuer = LocalCredentialIssuer()
        w = Wallet(issuer.mint(date(1990, 1, 1)), "assertion")
        for i in range(2):
            s = program.screening(i)
            w.prefetch_assertion(service, program.program_id, s.date, s.age_tier)
        desk.sell({i: w.eligibility_for(program, i, service=service) for i in range(2)})
        rec = desk.reconcile()
        self.assertTrue(rec["ok"])
        self.assertEqual(rec["seats"], 2)
        body = {k: v for k, v in rec.items() if k != "sig"}
        self.assertTrue(crypto.verify(desk.public, crypto.DOMAIN["desk_reconcile"], body, rec["sig"]))

    def test_empty_sale_rejected(self):
        _, _, desk = self._desk()
        with self.assertRaises(DeskRejection):
            desk.sell({})


# --------------------------------------------------------------------------- #
# Audit helpers
# --------------------------------------------------------------------------- #
class AuditTest(unittest.TestCase):
    def test_correlation_detects_shared_handle(self):
        a = audit.RetainedMaterial("a").add(
            {"holder": {"nullifier": "X", "binding_pub": "K"}})
        b = audit.RetainedMaterial("b").add(
            {"holder": {"nullifier": "X", "binding_pub": "K"}})
        self.assertTrue(audit.try_cross_desk_correlation(a, b)["correlatable"])

    def test_audit_flags_dob_leak(self):
        m = audit.RetainedMaterial("m").add({"dob": "1990-05-01"})
        result = audit.audit_privacy(m, "1990-05-01")
        self.assertTrue(result["contains_holder_dob"])
        self.assertFalse(result["searches_clean"])


# --------------------------------------------------------------------------- #
# Shift handover + external spot-audit
# --------------------------------------------------------------------------- #
class HandoverAuditTest(unittest.TestCase):
    """The relief terminal produces verifiable handover evidence; an outside
    auditor checks it against an approved commission without any holder secret."""

    def setUp(self):
        self.day = date(2027, 3, 13)
        self.program = Program("night-shift", [Screening("Evening", self.day, 12)])
        self.service = LocalProofService()
        self.issuer = LocalCredentialIssuer()
        self.desk = TicketDesk("desk-night", self.program, {"assertion": self.service.public})
        self.view = TicketView(self.program.program_id, self.program.fingerprint(), 0,
                               self.day, 12)
        self.trust = {"assertion": self.service.public}
        self.day_t = DoorTerminal("gate-day", self.view, self.desk.public, self.trust)
        self.day_tickets = []
        for i in range(3):
            t, pres = self._ticket(date(1990, 1, i + 1), f"day-{i}")
            self.day_tickets.append(t)
            self.assertTrue(self.day_t.admit(pres, f"day-{i}")["accepted"])
        self.assertTrue(self.day_t.depart(
            self.day_tickets[0].present(0, "day-exit"), "day-exit")["accepted"])

        self.night_t = DoorTerminal("gate-night", self.view, self.desk.public, self.trust)
        self.night_t.seed_history(self.day_t.history(), source_id=self.day_t.terminal_id)
        for i in range(3):
            t, pres = self._ticket(date(1991, 2, 2 + i), f"night-{i}")
            self.assertTrue(self.night_t.admit(pres, f"night-{i}")["accepted"])
        self.assertTrue(self.night_t.depart(
            t.present(0, "night-exit"), "night-exit")["accepted"])
        self.auditor = AuditService("spot-audit")

    def _ticket(self, dob, nonce):
        w = Wallet(self.issuer.mint(dob), "assertion")
        s = self.program.screening(0)
        w.prefetch_assertion(self.service, self.program.program_id, s.date, s.age_tier)
        proofs = {0: w.eligibility_for(self.program, 0, service=self.service)}
        sale = self.desk.sell(proofs)
        t = IssuedTicket(sale, w.binding_key(self.program.program_id), proofs)
        return t, t.present(0, nonce)

    def test_relief_keeps_earlier_entries_queryable_and_seats_occupied(self):
        entries = [(r["ticket_id"], r["index"], r["seat"]) for r in self.night_t.history()
                   if r["accepted"] and r["kind"] == "entry" and r["origin"] == "inherited"]
        self.assertEqual(len(entries), 3)
        self.assertEqual(self.night_t.admitted_count(), 6)  # 3 day + 3 night
        # A stub admitted at the day shift cannot take a second seat at night.
        self.assertFalse(self.night_t.admit(
            self.day_tickets[0].present(0, "night-replay"), "night-replay")["accepted"])

    def test_handover_manifest_is_signed_and_holder_free(self):
        m = self.night_t.handover()
        self.assertTrue(self.night_t.verify_handover(m))
        body = {k: v for k, v in m.items() if k != "sig"}
        self.assertEqual(body["inherited_from"], ["gate-day"])
        self.assertEqual(body["accepted_count"], len(self.night_t.local_accepted()))
        self.assertNotIn("holder_handle", json.dumps(m))
        self.assertNotIn("dob", json.dumps(m).lower())

    def test_fragment_audit_draws_revisable_sample(self):
        c = AuditCommission("A", "gate-night", self.program.program_id, 0,
                            ("entry", "exit"), 2, mode="fragment")
        run = self.auditor.audit(self.night_t, c, c.signed(), seed="s")
        self.assertEqual(run.sample["status"], "provisional")
        self.assertEqual(run.sample["drawn"], 2)
        self.assertTrue(verify_sample(self.auditor.public, run.sample))
        self.assertTrue(verify_completion(self.auditor.public, run.completion))
        for case in run.cases:
            self.assertTrue(verify_case(self.auditor.public, case.signed())["ok"])

    def test_continuous_audit_is_final_over_whole_chain(self):
        c = AuditCommission("B", "gate-night", self.program.program_id, 0,
                            ("entry", "exit"), 99, mode="continuous")
        run = self.auditor.audit(self.night_t, c, c.signed(), seed="s")
        self.assertEqual(run.sample["status"], "final")
        self.assertEqual(run.sample["drawn"], len(self.night_t.local_accepted()))
        self.assertTrue(all(verify_case(self.auditor.public, x.signed())["ok"]
                            for x in run.cases))

    def test_resending_same_operation_is_duplicate_not_second_event(self):
        c = AuditCommission("B", "gate-night", self.program.program_id, 0,
                            ("entry", "exit"), 99, mode="continuous")
        first = self.auditor.audit(self.night_t, c, c.signed(), seed="s1")
        again = self.auditor.audit(self.night_t, c, c.signed(), seed="s2")
        for case in again.cases:
            self.assertTrue(case.duplicate)

    def test_tampered_admissible_evidence_fails_verification(self):
        c = AuditCommission("A", "gate-night", self.program.program_id, 0,
                            ("entry", "exit"), 2, mode="fragment")
        run = self.auditor.audit(self.night_t, c, c.signed(), seed="s")
        bad = run.cases[0].signed()
        bad["evidence"]["manifest"]["operations"][0]["seat"] = 999
        checks = verify_case(self.auditor.public, bad)
        self.assertFalse(checks["ok"])
        self.assertFalse(checks["manifest_signed"])

    def test_scope_change_on_same_evidence_is_refused(self):
        # Same evidence genuinely covers screening 0; a commission scoped to
        # screening 1 must be refused rather than silently accepted.
        c = AuditCommission("C", "gate-night", self.program.program_id, 1,
                            ("entry", "exit"), 99, mode="continuous")
        with self.assertRaises(PermissionError):
            self.auditor.audit(self.night_t, c, c.signed(), seed="s")

    def test_commission_tamper_is_refused(self):
        c = AuditCommission("D", "gate-night", self.program.program_id, 0,
                            ("entry", "exit"), 2, mode="fragment")
        signed = c.signed()
        signed["max_sample"] = 99  # widen the allowed range after approval
        with self.assertRaises(PermissionError):
            self.auditor.audit(self.night_t, c, signed, seed="s")

    def test_late_backfill_counts_duplicate_vs_new(self):
        c = AuditCommission("B", "gate-night", self.program.program_id, 0,
                            ("entry", "exit"), 99, mode="continuous")
        run = self.auditor.audit(self.night_t, c, c.signed(), seed="s")
        first_op = self.night_t.local_accepted()[0]
        late = measure_late_records(
            [{"ticket_id": o["ticket_id"], "index": o["index"],
              "kind": o["kind"], "seq": o["seq"]} for o in run.sample["operations"]],
            {"gate-day": [
                {"ticket_id": first_op.ticket_id, "index": first_op.index,
                 "kind": first_op.kind, "seq": first_op.seq},
                {"ticket_id": "desk-night-T000099", "index": 0, "kind": "entry", "seq": 9},
            ]},
            self.auditor._delivered, c.commission_id,
        )
        self.assertEqual(late["duplicate_count"], 1)
        self.assertEqual(late["new_count"], 1)

    def test_monitor_log_hides_holder_and_other_screening(self):
        m = self.night_t.handover()
        c = AuditCommission("E", "gate-night", self.program.program_id, 0,
                            ("entry", "exit"), 1, mode="fragment")
        for case in self.auditor.audit(self.night_t, c, c.signed()).cases:
            self.assertNotIn("holder_handle", json.dumps(case.evidence["receipt"]))
        self.assertNotIn("holder_handle", json.dumps(m))


# --------------------------------------------------------------------------- #
# The known issue: history survives handover
# --------------------------------------------------------------------------- #
class HandoverHistoryControlTest(unittest.TestCase):
    def test_known_issue_history_control_passes(self):
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from known_issues import history as control
        control.check()


if __name__ == "__main__":
    unittest.main(verbosity=2)
