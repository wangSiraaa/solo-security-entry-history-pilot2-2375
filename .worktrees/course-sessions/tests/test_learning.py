"""Tests for course sessions, one-time voucher exchange and continuation grants.

Run with:  python3 -m unittest tests.test_learning -v
"""

from __future__ import annotations

import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from festival import crypto
from festival.assertion import LocalProofService
from festival.calendar import Program, Screening
from festival.credential import LocalCredentialIssuer
from festival.learning import (
    EligibilityRejected,
    GrantExpired,
    GrantRevoked,
    LearningProgram,
    SessionClosed,
    SessionFull,
    StudentEntrance,
    VoucherAlreadyRedeemed,
    WrongHolder,
    WrongSession,
    present_grant,
)
from festival.learning_story import run as run_story
from festival.preissue import PreIssueAuthority
from festival.tickets import serialize_eligibility
from festival.wallet import Wallet


def make_program(day: date, tier: int = 12):
    return Program("classroom-2026", [Screening("Evening screening", day, tier)])


class LearningTestBase(unittest.TestCase):
    def setUp(self):
        self.day = date(2026, 12, 6)
        self.today = date(2026, 12, 7)
        self.program = make_program(self.day)
        self.program_id = self.program.program_id
        self.issuer = LocalCredentialIssuer()
        self.service = LocalProofService()
        self.program_auth = LearningProgram(
            self.program_id, {"assertion": self.service.public}
        )
        self.program_auth.open_session("S1", "Morning session", continuation_seats=1)
        self.program_auth.open_session("S2", "Evening session", continuation_seats=1)
        self.student = Wallet(self.issuer.mint(date(1998, 4, 11)), "assertion")
        self.student.prefetch_assertion(
            self.service, self.program_id, self.day, 12
        )
        self.eligibility = self.student.eligibility_for(
            self.program, 0, service=self.service
        )
        self.binding_key = self.student.binding_key(self.program_id)
        self.window = (self.day, self.day + timedelta(days=4))

    def exchange(self, session_id="S1", scope="module-3/lesson-2", **kw):
        return self.program_auth.exchange_for_grant(
            eligibility=self.eligibility,
            session_id=session_id,
            scope=scope,
            valid_from=self.window[0],
            valid_until=self.window[1],
            day=self.day,
            tier=12,
            **kw,
        )

    def entrance(self):
        return StudentEntrance("gate-1", self.program_auth.snapshot())


class FirstExchangeTest(LearningTestBase):
    def test_verified_voucher_mints_one_bound_grant(self):
        grant = self.exchange()
        self.assertEqual(grant.issue_no, 1)
        self.assertEqual(grant.session_id, "S1")
        self.assertEqual(grant.scope, "module-3/lesson-2")
        self.assertEqual(grant.holder_handle, self.student.nullifier(self.program_id))
        # The program's signature really verifies, and the entrance cannot mint.
        self.assertTrue(crypto.verify(
            self.program_auth.public, crypto.DOMAIN["continuation_grant"],
            grant.payload(), grant.sig,
        ))

    def test_real_redemption_record_is_kept(self):
        grant = self.exchange()
        records = self.program_auth.redemption_records()
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["issue_no"], grant.issue_no)
        self.assertEqual(record["session_id"], "S1")
        self.assertEqual(record["voucher_ref"],
                         self.eligibility["assertion"].assertion_id)
        self.assertTrue(crypto.verify(
            self.program_auth.public, crypto.DOMAIN["exchange_record"],
            {k: v for k, v in record.items() if k != "sig"}, record["sig"],
        ))

    def test_redemption_record_carries_no_dob_or_global_id(self):
        self.exchange()
        blob = repr(self.program_auth.redemption_records())
        self.assertNotIn(self.student.cred.dob.isoformat(), blob)
        self.assertNotIn(self.student.cred.exercise_id, blob)

    def test_fabricated_eligibility_is_refused(self):
        forged = dict(self.eligibility)
        other_service = LocalProofService()
        forged["assertion_sig"] = other_service.key.sign(
            crypto.DOMAIN["eligibility_assertion"],
            forged["assertion"].payload(),
        )
        with self.assertRaises(EligibilityRejected):
            self.program_auth.exchange_for_grant(
                eligibility=forged, session_id="S1", scope="x",
                valid_from=self.day, valid_until=self.window[1],
                day=self.day, tier=12,
            )

    def test_wrong_day_eligibility_does_not_redeem(self):
        with self.assertRaises(EligibilityRejected):
            self.program_auth.exchange_for_grant(
                eligibility=self.eligibility, session_id="S1", scope="x",
                valid_from=self.day, valid_until=self.window[1],
                day=self.day + timedelta(days=1), tier=12,
            )

    def test_closed_session_cannot_receive_a_grant(self):
        self.program_auth.close_session("S1")
        with self.assertRaises(SessionClosed):
            self.exchange()

    def test_single_continuation_seat_is_enforced(self):
        self.exchange()
        other = Wallet(self.issuer.mint(date(1997, 1, 1)), "assertion")
        other.prefetch_assertion(self.service, self.program_id, self.day, 12)
        other_elig = other.eligibility_for(self.program, 0, service=self.service)
        with self.assertRaises(SessionFull):
            self.program_auth.exchange_for_grant(
                eligibility=other_elig, session_id="S1", scope="x",
                valid_from=self.day, valid_until=self.window[1],
                day=self.day, tier=12,
            )


class OneTimeRedemptionTest(LearningTestBase):
    def test_same_voucher_cannot_be_redeemed_twice(self):
        self.exchange()
        with self.assertRaises(VoucherAlreadyRedeemed):
            self.exchange()
        # Even aiming at a *different* session, the voucher stays spent.
        with self.assertRaises(VoucherAlreadyRedeemed):
            self.exchange(session_id="S2")
        self.assertEqual(len(self.program_auth.redemption_records()), 1)
        self.assertEqual(self.program_auth.sessions["S1"].seats_taken, 1)
        self.assertEqual(self.program_auth.sessions["S2"].seats_taken, 0)

    def test_serialized_eligibility_still_redeems_once(self):
        # The presentation crossing a boundary is plain data, not wallet objects.
        wire = serialize_eligibility(self.eligibility)
        wire["nullifier"] = self.eligibility["nullifier"]
        wire["binding_pub"] = self.eligibility["binding_pub"]
        grant = self.program_auth.exchange_for_grant(
            eligibility=wire, session_id="S1", scope="x",
            valid_from=self.day, valid_until=self.window[1],
            day=self.day, tier=12,
        )
        self.assertEqual(grant.issue_no, 1)
        with self.assertRaises(VoucherAlreadyRedeemed):
            self.program_auth.exchange_for_grant(
                eligibility=wire, session_id="S1", scope="x",
                valid_from=self.day, valid_until=self.window[1],
                day=self.day, tier=12,
            )


class ResumeTest(LearningTestBase):
    def test_holder_resumes_same_session_offline_with_progress(self):
        grant = self.exchange()
        self.service.go_offline()  # entrance must not need the service at all
        entrance = self.entrance()
        progress = {"checkpoint": "slide-7-quiz"}
        nonce = crypto.sha256(b"n1").hex()
        result = entrance.admit(
            present_grant(grant, self.binding_key, nonce), nonce,
            session_id="S1", today=self.today, progress_archive=progress,
        )
        self.assertTrue(result["accepted"])
        self.assertEqual(result["progress_archive"], progress)
        self.assertFalse(result["already_admitted"])

    def test_repeat_resume_is_idempotent_and_charges_nothing(self):
        grant = self.exchange()
        entrance = self.entrance()
        for tag in ("a", "b", "c"):
            nonce = crypto.sha256(tag.encode()).hex()
            result = entrance.admit(
                present_grant(grant, self.binding_key, nonce), nonce,
                session_id="S1", today=self.today,
                progress_archive={"checkpoint": "slide-7-quiz"},
            )
            self.assertTrue(result["accepted"])
        self.assertEqual(len(entrance.admitted()), 1)
        self.assertEqual(self.program_auth.sessions["S1"].seats_taken, 1)

    def test_grant_at_other_session_refuses_and_transfers_nothing(self):
        grant = self.exchange()
        entrance = self.entrance()
        nonce = crypto.sha256(b"other").hex()
        result = entrance.admit(
            present_grant(grant, self.binding_key, nonce), nonce,
            session_id="S2", today=self.today,
            progress_archive={"checkpoint": "mine"},
        )
        self.assertFalse(result["accepted"])
        self.assertIn("different test session", result["reason"])
        self.assertEqual(entrance.admitted(), [])
        self.assertEqual(self.program_auth.sessions["S2"].seats_taken, 0)
        # Program-side judge names the same rule.
        with self.assertRaises(WrongSession):
            self.program_auth.resume(
                present_grant(grant, self.binding_key, "x"), "x",
                session_id="S2", today=self.today,
            )

    def test_stranger_cannot_present_stolen_grant(self):
        grant = self.exchange()
        entrance = self.entrance()
        stranger = Wallet(self.issuer.mint(date(1997, 7, 7)), "assertion")
        nonce = crypto.sha256(b"thief").hex()
        result = entrance.admit(
            present_grant(grant, stranger.binding_key(self.program_id), nonce),
            nonce, session_id="S1", today=self.today,
        )
        self.assertFalse(result["accepted"])
        self.assertIn("binding signature invalid", result["reason"])
        with self.assertRaises(WrongHolder):
            self.program_auth.verify_holder(
                grant,
                present_grant(grant, stranger.binding_key(self.program_id), "z"),
                "z",
            )

    def test_validity_window_boundary(self):
        grant = self.exchange()
        entrance = self.entrance()
        last_day = self.window[1]
        n1 = crypto.sha256(b"last").hex()
        self.assertTrue(entrance.admit(
            present_grant(grant, self.binding_key, n1), n1,
            session_id="S1", today=last_day,
        )["accepted"])
        n2 = crypto.sha256(b"late").hex()
        expired = entrance.admit(
            present_grant(grant, self.binding_key, n2), n2,
            session_id="S1", today=last_day + timedelta(days=1),
        )
        self.assertFalse(expired["accepted"])
        self.assertIn("validity window", expired["reason"])
        with self.assertRaises(GrantExpired):
            self.program_auth.resume(
                present_grant(grant, self.binding_key, "q"), "q",
                session_id="S1", today=last_day + timedelta(days=1),
            )


class RevocationAndShutdownTest(LearningTestBase):
    def test_revocation_names_one_issue_and_keeps_other_eligibility(self):
        grant_one = self.exchange()
        other = Wallet(self.issuer.mint(date(1996, 9, 9)), "assertion")
        other.prefetch_assertion(self.service, self.program_id, self.day, 12)
        other_elig = other.eligibility_for(self.program, 0, service=self.service)
        grant_two = self.program_auth.exchange_for_grant(
            eligibility=other_elig, session_id="S2", scope="module-9",
            valid_from=self.day, valid_until=self.window[1],
            day=self.day, tier=12,
        )
        self.program_auth.revoke_grant(grant_one.issue_no)

        entrance = self.entrance()
        entrance.sync(self.program_auth.snapshot())
        n1 = crypto.sha256(b"r1").hex()
        revoked = entrance.admit(
            present_grant(grant_one, self.binding_key, n1), n1,
            session_id="S1", today=self.today,
        )
        self.assertFalse(revoked["accepted"])
        self.assertIn(f"issue {grant_one.issue_no} revoked", revoked["reason"])
        # The other, independent grant still works.
        n2 = crypto.sha256(b"r2").hex()
        fine = entrance.admit(
            present_grant(grant_two, other.binding_key(self.program_id), n2), n2,
            session_id="S2", today=self.today,
        )
        self.assertTrue(fine["accepted"])
        with self.assertRaises(GrantRevoked):
            self.program_auth.resume(
                present_grant(grant_one, self.binding_key, "z"), "z",
                session_id="S1", today=self.today,
            )

    def test_offline_entrance_uses_last_snapshot_until_sync(self):
        grant = self.exchange()
        entrance = self.entrance()
        self.program_auth.revoke_grant(grant.issue_no)  # not yet synced
        n1 = crypto.sha256(b"stale").hex()
        self.assertTrue(entrance.admit(
            present_grant(grant, self.binding_key, n1), n1,
            session_id="S1", today=self.today,
        )["accepted"])
        entrance.sync(self.program_auth.snapshot())
        n2 = crypto.sha256(b"fresh").hex()
        self.assertFalse(entrance.admit(
            present_grant(grant, self.binding_key, n2), n2,
            session_id="S1", today=self.today,
        )["accepted"])

    def test_closed_session_refuses_every_grant(self):
        grant = self.exchange()
        self.program_auth.close_session("S1")
        entrance = self.entrance()
        entrance.sync(self.program_auth.snapshot())
        nonce = crypto.sha256(b"closed").hex()
        result = entrance.admit(
            present_grant(grant, self.binding_key, nonce), nonce,
            session_id="S1", today=self.today,
        )
        self.assertFalse(result["accepted"])
        self.assertIn("shut down", result["reason"])
        with self.assertRaises(SessionClosed):
            self.program_auth.resume(
                present_grant(grant, self.binding_key, "z"), "z",
                session_id="S1", today=self.today,
            )

    def test_tampered_grant_signature_rejected(self):
        grant = self.exchange()
        entrance = self.entrance()
        nonce = crypto.sha256(b"tamper").hex()
        presentation = present_grant(grant, self.binding_key, nonce)
        presentation["grant"]["scope"] = "forged-scope"
        result = entrance.admit(presentation, nonce,
                                session_id="S1", today=self.today)
        self.assertFalse(result["accepted"])


class PreissuePathTest(LearningTestBase):
    def test_preissued_token_is_equally_one_shot(self):
        authority = PreIssueAuthority(
            "auth", self.program_id, self.program.dates,
            sorted(set(self.program.tiers)),
        )
        course = LearningProgram(self.program_id, {"preissue": authority.public})
        course.open_session("S1", "Morning", continuation_seats=1)
        wallet = Wallet(self.issuer.mint(date(1995, 1, 1)), "preissue")
        wallet.obtain_preissued(authority, self.program_id, self.day, 12)
        material = wallet.eligibility_for(self.program, 0)
        grant = course.exchange_for_grant(
            eligibility=material, session_id="S1", scope="x",
            valid_from=self.day, valid_until=self.window[1],
            day=self.day, tier=12,
        )
        self.assertEqual(grant.session_id, "S1")
        with self.assertRaises(VoucherAlreadyRedeemed):
            course.exchange_for_grant(
                eligibility=material, session_id="S1", scope="x",
                valid_from=self.day, valid_until=self.window[1],
                day=self.day, tier=12,
            )


class StoryTest(unittest.TestCase):
    def test_learning_story_holds_every_assertion(self):
        result = run_story()
        self.assertTrue(result.assertions["single_redemption_record"])
        self.assertTrue(result.assertions["only_one_seat_taken"])
        self.assertTrue(result.assertions["resume_did_not_consume_second_seat"])
        self.assertTrue(result.assertions["other_session_has_no_progress"])
        self.assertTrue(result.assertions["other_session_seat_free"])
        self.assertTrue(result.assertions["upstream_eligibility_still_held"])
        self.assertTrue(result.assertions["closed_session_refuses"])
        self.assertTrue(result.steps["offline_resume"]["progress_restored"])
        self.assertTrue(result.steps["repeat_resume_idempotent"]["already_admitted"])
        self.assertFalse(result.steps["different_session_refused"]["accepted"])
        self.assertFalse(result.steps["stranger_refused"]["accepted"])
        self.assertTrue(result.steps["after_revocation_sync"]["issue_named"])
        self.assertTrue(result.steps["validity_window"]["last_day_accepted"])
        self.assertTrue(result.steps["validity_window"]["after_window_refused"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
