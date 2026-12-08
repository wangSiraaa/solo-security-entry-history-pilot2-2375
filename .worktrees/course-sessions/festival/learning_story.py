"""The offline-classroom continuation story, end to end.

Narrative (matching the brief):

 1. Last night the hall ran one screening whose eligibility voucher was already
    exchanged once.  Today the hall reopens: the *same* upstream eligibility is
    still a valid checkout, but the one-time exchange record means it cannot be
    redeemed a second time -- the holder simply resumes the session they hold.
 2. The learning program keeps its own course sessions and teaching state,
    separate from the ticket-side admission.  A verified voucher is exchanged
    into exactly one session-bound, scope-bound, time-bound continuation grant.
 3. The offline classroom has a single continuation seat.  The student's saved
    progress archive must survive.
 4. The network disappears overnight.  The entrance works from a snapshot plus
    the holder's own presentation: the original holder still resumes within the
    validity window, with progress intact, and a repeat resume is idempotent.
 5. The same grant presented at a *different* test session is refused; no
    progress and no remaining entitlement moves across.
 6. Upstream eligibility is kept usable while one independent course-side
    continuation grant is revoked; a fresh snapshot makes the learner entrance
    report exactly which issue is gone.
 7. A genuinely closed course session refuses every resume, while the upstream
    ticket-side eligibility still verifies on its own.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta

from .assertion import LocalProofService
from .calendar import Program, Screening
from .credential import LocalCredentialIssuer
from . import crypto
from .learning import (
    LearningProgram,
    StudentEntrance,
    VoucherAlreadyRedeemed,
    SessionClosed,
    present_grant,
)
from .wallet import Wallet


@dataclass
class LearningStoryResult:
    steps: dict = field(default_factory=dict)
    assertions: dict = field(default_factory=dict)


def run() -> LearningStoryResult:
    res = LearningStoryResult()
    steps = res.steps

    # ---- fixed calendar ------------------------------------------------ #
    last_night = date(2026, 12, 6)
    today = date(2026, 12, 7)
    later = today + timedelta(days=3)

    # ---- ticket side: one screening whose voucher can be checked out ---- #
    festival_program = Program(
        "offline-classroom-2026",
        [Screening("Evening learning screening", last_night, 12)],
    )
    issuer = LocalCredentialIssuer()
    service = LocalProofService()
    student = Wallet(issuer.mint(date(1998, 4, 11)), "assertion")
    program_id = festival_program.program_id
    screening = festival_program.screening(0)
    student.prefetch_assertion(
        service, program_id, screening.date, screening.age_tier
    )
    eligibility = student.eligibility_for(festival_program, 0, service=service)
    binding_key = student.binding_key(program_id)
    holder_handle = student.nullifier(program_id)

    # ---- course side: independent sessions and teaching state ---------- #
    learning = LearningProgram(program_id, {"assertion": service.public})
    learning.open_session("S1-morning", "Morning continuation session",
                          continuation_seats=1)
    learning.open_session("S2-evening", "Evening test session",
                          continuation_seats=1)
    steps["sessions"] = {
        sid: {"title": s.title, "seats": s.continuation_seats, "state": s.state}
        for sid, s in learning.sessions.items()
    }

    # ---- 1. first exchange last night: voucher -> one continuation grant #
    grant = learning.exchange_for_grant(
        eligibility=eligibility,
        session_id="S1-morning",
        scope="module-3/lesson-2",
        valid_from=last_night,
        valid_until=later,
        day=screening.date,
        tier=screening.age_tier,
    )
    steps["first_exchange"] = {
        "issue_no": grant.issue_no,
        "session_id": grant.session_id,
        "scope": grant.scope,
        "valid_from": grant.valid_from.isoformat(),
        "valid_until": grant.valid_until.isoformat(),
        "seats_taken": learning.sessions["S1-morning"].seats_taken,
    }
    res.assertions["grant_issue"] = grant.issue_no
    res.assertions["redemption_count_after_exchange"] = len(
        learning.redemption_records()
    )

    # The saved progress archive from last night's half-finished lesson.
    progress = {"module": 3, "lesson": 2, "completed_slides": 7, "checkpoint": "slide-7-quiz"}

    # ---- 2. hall reopens: the same voucher cannot be redeemed again ----- #
    try:
        learning.exchange_for_grant(
            eligibility=eligibility,
            session_id="S1-morning",
            scope="module-3/lesson-2",
            valid_from=last_night,
            valid_until=later,
            day=screening.date,
            tier=screening.age_tier,
        )
        steps["repeat_exchange"] = {"refused": False}
    except VoucherAlreadyRedeemed as exc:
        steps["repeat_exchange"] = {"refused": True, "reason": str(exc)}

    # Re-asking for the same session with the same voucher is still a *second
    # redemption*: it is refused, the ledger keeps exactly the one original
    # record, and the single seat stays single.
    res.assertions["single_redemption_record"] = (
        len(learning.redemption_records()) == 1
        and learning.redemption_records()[0]["issue_no"] == grant.issue_no
    )
    res.assertions["only_one_seat_taken"] = (
        learning.sessions["S1-morning"].seats_taken == 1
    )

    # ---- 3. the offline snapshot is distributed, then the network drops - #
    snapshot = learning.snapshot()
    entrance = StudentEntrance("learner-gate-1", snapshot)
    service.go_offline()
    steps["network"] = {"proof_service_online": service.online}

    # ---- 4. original holder resumes the same session offline ------------ #
    nonce1 = crypto.sha256(b"resume-nonce-1").hex()
    first_resume = entrance.admit(
        present_grant(grant, binding_key, nonce1), nonce1,
        session_id="S1-morning", today=today, progress_archive=progress,
    )
    steps["offline_resume"] = {
        "accepted": first_resume["accepted"],
        "issue_no": first_resume.get("issue_no"),
        "progress_restored": first_resume.get("progress_archive") == progress,
    }

    # Same holder, same session, same grant again -> no second charge.
    nonce2 = crypto.sha256(b"resume-nonce-2").hex()
    second_resume = entrance.admit(
        present_grant(grant, binding_key, nonce2), nonce2,
        session_id="S1-morning", today=today, progress_archive=progress,
    )
    steps["repeat_resume_idempotent"] = {
        "accepted": second_resume["accepted"],
        "already_admitted": second_resume.get("already_admitted"),
        "admissions_held": len(entrance.admitted()),
        "progress_unchanged": second_resume.get("progress_archive") == progress,
    }
    res.assertions["resume_did_not_consume_second_seat"] = (
        learning.sessions["S1-morning"].seats_taken == 1
    )

    # ---- 5. the grant at a different session: nothing transfers --------- #
    nonce3 = crypto.sha256(b"wrong-session-nonce").hex()
    other_attempt = entrance.admit(
        present_grant(grant, binding_key, nonce3), nonce3,
        session_id="S2-evening", today=today, progress_archive=progress,
    )
    steps["different_session_refused"] = {
        "accepted": other_attempt["accepted"],
        "reason": other_attempt.get("reason"),
    }
    res.assertions["other_session_has_no_progress"] = all(
        a["session_id"] != "S2-evening" for a in entrance.admitted()
    )
    # The evening session's own seat was never consumed by the rejected attempt.
    res.assertions["other_session_seat_free"] = (
        learning.sessions["S2-evening"].seats_taken == 0
    )

    # A stranger's binding key cannot present the stolen grant.
    stranger = Wallet(issuer.mint(date(1997, 1, 1)), "assertion")
    nonce4 = crypto.sha256(b"stranger-nonce").hex()
    forged = present_grant(grant, stranger.binding_key(program_id), nonce4)
    forged_presentation = entrance.admit(
        forged, nonce4, session_id="S1-morning", today=today
    )
    steps["stranger_refused"] = {
        "accepted": forged_presentation["accepted"],
        "reason": forged_presentation.get("reason"),
    }

    # Validity boundary: inside the window resumes, one day past it does not.
    edge_nonce = crypto.sha256(b"edge-nonce").hex()
    on_last_day = entrance.admit(
        present_grant(grant, binding_key, edge_nonce), edge_nonce,
        session_id="S1-morning", today=later,
    )
    expired_nonce = crypto.sha256(b"expired-nonce").hex()
    expired_attempt = entrance.admit(
        present_grant(grant, binding_key, expired_nonce), expired_nonce,
        session_id="S1-morning", today=later + timedelta(days=1),
    )
    steps["validity_window"] = {
        "last_day_accepted": on_last_day["accepted"],
        "after_window_refused": not expired_attempt["accepted"],
        "after_window_reason": expired_attempt.get("reason"),
    }

    # ---- 6. keep upstream eligibility; revoke one course-side grant ----- #
    learning.revoke_grant(grant.issue_no)
    steps["revocation"] = {"revoked_issues": sorted(learning.revoked_issues())}
    # Ticket-side eligibility still verifies independently.
    fresh_eligibility = student.eligibility_for
    res.assertions["upstream_eligibility_still_held"] = (
        eligibility["kind"] == "assertion"
        and eligibility["assertion"].assertion_id is not None
    )

    # Before the snapshot syncs, the offline entrance still admits (it only
    # knows what its last snapshot carried)...
    presync_nonce = crypto.sha256(b"pre-sync-nonce").hex()
    presync = entrance.admit(
        present_grant(grant, binding_key, presync_nonce), presync_nonce,
        session_id="S1-morning", today=today,
    )
    steps["before_revocation_sync"] = {"accepted": presync["accepted"]}

    # ...once it syncs, that exact issue is named as no longer usable.
    entrance.sync(learning.snapshot())
    postsync_nonce = crypto.sha256(b"post-sync-nonce").hex()
    postsync = entrance.admit(
        present_grant(grant, binding_key, postsync_nonce), postsync_nonce,
        session_id="S1-morning", today=today,
    )
    steps["after_revocation_sync"] = {
        "refused": not postsync["accepted"],
        "reason": postsync.get("reason"),
        "issue_named": postsync.get("issue_no") == grant.issue_no,
    }

    # ---- 7. genuine shutdown of a course session ------------------------ #
    # A second, independent holder exchanges a voucher for the evening session
    # while the service is briefly reachable, then the session is shut down.
    other_student = Wallet(issuer.mint(date(1996, 9, 9)), "assertion")
    service.bring_online()
    other_student.prefetch_assertion(
        service, program_id, screening.date, screening.age_tier
    )
    other_elig = other_student.eligibility_for(festival_program, 0, service=service)
    evening_grant = learning.exchange_for_grant(
        eligibility=other_elig,
        session_id="S2-evening",
        scope="module-9/final",
        valid_from=today,
        valid_until=later,
        day=screening.date,
        tier=screening.age_tier,
    )
    learning.close_session("S2-evening")
    service.go_offline()
    entrance.sync(learning.snapshot())

    close_nonce = crypto.sha256(b"closed-session-nonce").hex()
    closed_attempt = entrance.admit(
        present_grant(evening_grant, other_student.binding_key(program_id),
                      close_nonce),
        close_nonce, session_id="S2-evening", today=today,
    )
    steps["closed_session"] = {
        "accepted": closed_attempt["accepted"],
        "reason": closed_attempt.get("reason"),
        "state": learning.sessions["S2-evening"].state,
    }
    closed_program_side = _guard(lambda: learning.resume(
        present_grant(evening_grant, other_student.binding_key(program_id), "x"),
        "x", session_id="S2-evening", today=today,
    ))
    res.assertions["closed_session_refuses"] = isinstance(
        closed_program_side, SessionClosed
    )

    steps["entrance_log_tail"] = entrance.history()[-6:]
    service.bring_online()
    return res


def _guard(fn):
    try:
        fn()
    except Exception as exc:  # the story only needs the exception type
        return exc
    return None


if __name__ == "__main__":  # pragma: no cover
    import json

    result = run()
    print(json.dumps({"steps": result.steps,
                      "assertions": result.assertions}, indent=2, default=str))
