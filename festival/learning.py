"""Course sessions, one-time voucher exchange and offline continuation grants.

This module sits *on top of* the festival credential machinery.  The ticket-side
eligibility (a pre-issued token or a proof-service assertion) and the course-side
session state are deliberately separate things:

* the **admission/eligibility** says "this holder, of this programme, cleared
  tier T on day D" -- it never says anything about a course session;
* the :class:`LearningProgram` independently keeps its own course sessions,
  their teaching state, and the one-time record of each voucher exchange.

The recommended design (the brief offers two and asks to pick one) is the
**pre-minted, session-bound continuation grant** -- a finite, signed grant
created at the first exchange and pinned to one session, one scope and one
validity window.  The alternative -- rebuilding a fresh permit on every resume
from a live admission + course check -- needs the verifier online for every
resume, which is exactly what the "one offline continuation seat, network gone
overnight" story cannot tolerate.  The grant design keeps working offline and
makes revocation explicit instead of implicit.

Guarantees encoded here (and checked in the tests):

* a voucher reference is exchanged **at most once** -- a second exchange of the
  same eligibility is refused as an already-redeemed voucher, never charged
  again;
* a grant is bound to *one* session, scope, holder handle and binding key, so
  presenting it at a different session cannot transfer the original progress or
  any remaining entitlement;
* resuming the *same* session with the same grant is idempotent: no second seat
  is consumed and the stored progress archive stays the same;
* revocation and shutdown name a specific grant issue / session, so a verifier
  can say precisely *which* issue of which course is no longer usable while
  other upstream eligibility stays valid;
* the offline :class:`StudentEntrance` holds only a snapshot (revoked issues,
  course states, the grants it has personally admitted) and needs no identity
  material beyond the holder's own presentation.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

from . import crypto
from .assertion import EligibilityAssertion, verify_assertion
from .crypto import DOMAIN
from .preissue import PreIssuedToken, verify_token


class LearningError(Exception):
    """Base class for course-side refusals."""


class EligibilityRejected(LearningError):
    """The presented admission/eligibility material did not verify."""


class VoucherAlreadyRedeemed(LearningError):
    """The one-time voucher behind this eligibility was exchanged before."""


class SessionFull(LearningError):
    """This session's single continuation seat is already taken."""


class SessionClosed(LearningError):
    """The course session has been genuinely shut down."""


class GrantRevoked(LearningError):
    """This specific grant issue is on the revocation list."""


class GrantExpired(LearningError):
    """The grant's validity window does not cover the resume time."""


class WrongSession(LearningError):
    """The grant was minted for a different session; nothing carries over."""


class WrongHolder(LearningError):
    """The presentation is not signed by the grant's bound holder key."""


@dataclass(frozen=True)
class ContinuationGrant:
    """A finite continuation right, minted once at the first exchange.

    Everything needed to judge it offline is inside the signed payload: which
    issue (so revocation can name one), which course session it is pinned to,
    the scope it covers, its validity window, and the holder it belongs to.
    """

    issue_no: int
    course_id: str
    session_id: str
    scope: str
    valid_from: date
    valid_until: date
    holder_handle: str
    binding_pub: crypto.PublicKey
    sig: dict

    def payload(self) -> dict:
        return {
            "issue_no": self.issue_no,
            "course_id": self.course_id,
            "session_id": self.session_id,
            "scope": self.scope,
            "valid_from": self.valid_from.isoformat(),
            "valid_until": self.valid_until.isoformat(),
            "holder_handle": self.holder_handle,
            "binding_pub": self.binding_pub.hex,
        }

    def to_signed(self) -> dict:
        out = self.payload()
        out["sig"] = self.sig
        return out

    @classmethod
    def from_signed(cls, data: dict) -> "ContinuationGrant":
        return cls(
            issue_no=data["issue_no"],
            course_id=data["course_id"],
            session_id=data["session_id"],
            scope=data["scope"],
            valid_from=date.fromisoformat(data["valid_from"]),
            valid_until=date.fromisoformat(data["valid_until"]),
            holder_handle=data["holder_handle"],
            binding_pub=crypto.PublicKey.from_hex(data["binding_pub"]),
            sig=data["sig"],
        )


def grant_binding_message(nonce: str, issue_no: int, session_id: str) -> dict:
    """The exact message a holder signs to prove possession of a grant."""
    return {"nonce": nonce, "issue_no": issue_no, "session_id": session_id}


def present_grant(grant: ContinuationGrant, binding_key: crypto.PrivateKey,
                  nonce: str) -> dict:
    """Build the holder-side presentation for an offline entrance."""
    return {
        "grant": grant.to_signed(),
        "nonce": nonce,
        "binding_sig": binding_key.sign(
            DOMAIN["stub_binding"],
            grant_binding_message(nonce, grant.issue_no, grant.session_id),
        ),
    }


@dataclass
class CourseSession:
    """A course session with its own state and one continuation seat."""

    session_id: str
    title: str
    continuation_seats: int = 1
    state: str = "open"                 # "open" | "suspended" | "closed"
    seats_taken: int = 0

    def is_live(self) -> bool:
        return self.state != "closed"


@dataclass
class ExchangeRecord:
    """The one-time redemption record for one voucher reference."""

    voucher_ref: str
    issue_no: int
    course_id: str
    session_id: str
    scope: str
    holder_handle: str
    sig: dict

    def to_dict(self) -> dict:
        return {
            "voucher_ref": self.voucher_ref,
            "issue_no": self.issue_no,
            "course_id": self.course_id,
            "session_id": self.session_id,
            "scope": self.scope,
            "holder_handle": self.holder_handle,
            "sig": self.sig,
        }


def _eligibility_ref(material: dict) -> str:
    if material["kind"] == "preissue":
        return material["token"].token_id
    return material["assertion"].assertion_id


class LearningProgram:
    """The course-side authority.  Owns sessions, exchanges and grants.

    It holds the public keys of whatever minted the admission eligibility, so a
    grant request can be checked against the *real* checkout record rather than
    the holder's say-so.  It never sees the birth date: the assertion/token only
    carries the answer for one day and tier.
    """

    def __init__(self, program_id: str, trusted: dict[str, crypto.PublicKey]):
        self.program_id = program_id
        self.trusted = dict(trusted)
        self.key = crypto.PrivateKey.generate()
        self.public = self.key.public
        self.sessions: dict[str, CourseSession] = {}
        self._grants: dict[int, ContinuationGrant] = {}
        self._exchange: dict[str, ExchangeRecord] = {}   # voucher_ref -> record
        self._holder_grants: dict[tuple[str, str], int] = {}  # (handle, session) -> issue
        self._revoked: set[int] = set()
        self._next_issue = 1

    # -- course catalogue ------------------------------------------------ #
    def open_session(self, session_id: str, title: str,
                     continuation_seats: int = 1) -> CourseSession:
        session = CourseSession(session_id, title, continuation_seats)
        self.sessions[session_id] = session
        return session

    def suspend_session(self, session_id: str) -> None:
        self.sessions[session_id].state = "suspended"

    def close_session(self, session_id: str) -> None:
        """Genuinely shut a course session down (all of its grants stop)."""
        self.sessions[session_id].state = "closed"

    def reopen_session(self, session_id: str) -> None:
        self.sessions[session_id].state = "open"

    def revoke_grant(self, issue_no: int) -> None:
        """Revoke one continuation right; everything else stays valid."""
        if issue_no not in self._grants:
            raise LookupError(f"no grant issue {issue_no}")
        self._revoked.add(issue_no)

    def revoked_issues(self) -> frozenset[int]:
        return frozenset(self._revoked)

    def grant(self, issue_no: int) -> ContinuationGrant:
        return self._grants[issue_no]

    # -- eligibility verification (the "real checkout") ------------------ #
    def _verify_eligibility(self, material: dict, day: date, tier: int,
                            binding_pub: crypto.PublicKey,
                            holder_handle: str) -> str:
        kind = material.get("kind")
        if kind not in self.trusted:
            raise EligibilityRejected(
                f"learning program does not accept eligibility kind {kind!r}"
            )
        pub = self.trusted[kind]
        if kind == "preissue":
            try:
                token = material["token"]
                if isinstance(token, dict):
                    token = PreIssuedToken.from_signed(token)
            except (KeyError, ValueError) as exc:
                raise EligibilityRejected("malformed pre-issued token") from exc
            if not verify_token(pub, token, self.program_id, day, tier, binding_pub):
                raise EligibilityRejected("token invalid for this programme/day/tier")
            return token.token_id
        try:
            raw_assertion = material["assertion"]
            if isinstance(raw_assertion, EligibilityAssertion):
                assertion, sig = raw_assertion, material["assertion_sig"]
            else:
                # Wire format from tickets.serialize_eligibility: the signature
                # is nested inside the assertion dict.
                body = dict(raw_assertion)
                sig = body.pop("sig")
                assertion = EligibilityAssertion(
                    assertion_id=body["assertion_id"],
                    program_id=body["program_id"],
                    day=date.fromisoformat(body["day"]),
                    tier=body["tier"],
                    binding_pub=crypto.PublicKey.from_hex(body["binding_pub"]),
                    nullifier=body["nullifier"],
                    result=body["result"],
                )
        except (KeyError, ValueError, TypeError) as exc:
            raise EligibilityRejected("malformed eligibility assertion") from exc
        if not verify_assertion(pub, assertion, sig, self.program_id, day, tier,
                                binding_pub, holder_handle):
            raise EligibilityRejected("assertion invalid for this programme/day/tier")
        return assertion.assertion_id

    # -- first exchange: voucher -> one session-bound continuation grant - #
    def exchange_for_grant(self, *, eligibility: dict, session_id: str, scope: str,
                           valid_from: date, valid_until: date,
                           day: date, tier: int) -> ContinuationGrant:
        session = self.sessions.get(session_id)
        if session is None:
            raise LearningError(f"unknown course session {session_id!r}")
        if not session.is_live():
            raise SessionClosed(f"session {session_id!r} is closed")

        holder_handle = eligibility["nullifier"]
        binding_pub = eligibility["binding_pub"]
        voucher_ref = self._verify_eligibility(
            eligibility, day, tier, binding_pub, holder_handle
        )

        # One-time redemption: the same voucher reference can never be exchanged
        # again -- not for this session and certainly not for a different one.
        # (Idempotency for a returning holder lives at the *resume* layer: a
        # repeat *resume* of an existing grant never consumes a second seat,
        # whereas a repeat *exchange* is a second redemption attempt and is
        # refused outright.)
        if voucher_ref in self._exchange:
            already = self._exchange[voucher_ref]
            raise VoucherAlreadyRedeemed(
                f"voucher {voucher_ref} was already exchanged for issue "
                f"{already.issue_no} on session {already.session_id!r}"
            )

        if session.seats_taken >= session.continuation_seats:
            raise SessionFull(
                f"session {session_id!r} has {session.continuation_seats} "
                "continuation seat(s), all taken"
            )

        issue_no = self._next_issue
        self._next_issue += 1
        payload = {
            "issue_no": issue_no,
            "course_id": self.program_id,
            "session_id": session_id,
            "scope": scope,
            "valid_from": valid_from.isoformat(),
            "valid_until": valid_until.isoformat(),
            "holder_handle": holder_handle,
            "binding_pub": binding_pub.hex,
        }
        grant = ContinuationGrant(
            issue_no=issue_no,
            course_id=self.program_id,
            session_id=session_id,
            scope=scope,
            valid_from=valid_from,
            valid_until=valid_until,
            holder_handle=holder_handle,
            binding_pub=binding_pub,
            sig=self.key.sign(DOMAIN["continuation_grant"], payload),
        )
        record_payload = {
            "voucher_ref": voucher_ref,
            "issue_no": issue_no,
            "course_id": self.program_id,
            "session_id": session_id,
            "scope": scope,
            "holder_handle": holder_handle,
        }
        record = ExchangeRecord(
            voucher_ref=voucher_ref,
            issue_no=issue_no,
            course_id=self.program_id,
            session_id=session_id,
            scope=scope,
            holder_handle=holder_handle,
            sig=self.key.sign(DOMAIN["exchange_record"], record_payload),
        )
        self._grants[issue_no] = grant
        self._exchange[voucher_ref] = record
        self._holder_grants[(holder_handle, session_id)] = issue_no
        session.seats_taken += 1
        return grant

    def redemption_records(self) -> list[dict]:
        """The real, signed one-time exchange ledger (no identity extras)."""
        return [r.to_dict() for r in self._exchange.values()]

    def is_redeemed(self, voucher_ref: str) -> bool:
        return voucher_ref in self._exchange

    # -- resume: judge an existing grant --------------------------------- #
    def _check_grant(self, grant: ContinuationGrant, session_id: str,
                     today: date) -> None:
        if grant.session_id != session_id:
            raise WrongSession(
                f"grant issue {grant.issue_no} is bound to session "
                f"{grant.session_id!r}, not {session_id!r}; no progress or "
                "remaining entitlement is transferred"
            )
        if grant.issue_no in self._revoked:
            raise GrantRevoked(
                f"continuation grant issue {grant.issue_no} has been revoked"
            )
        if not (grant.valid_from <= today <= grant.valid_until):
            raise GrantExpired(
                f"grant issue {grant.issue_no} is valid "
                f"{grant.valid_from.isoformat()}..{grant.valid_until.isoformat()}, "
                f"not on {today.isoformat()}"
            )
        session = self.sessions.get(grant.session_id)
        if session is None or not session.is_live():
            raise SessionClosed(f"session {grant.session_id!r} is closed")

    def verify_holder(self, grant: ContinuationGrant, presentation: dict,
                      nonce: str) -> None:
        msg = grant_binding_message(nonce, grant.issue_no, grant.session_id)
        if not crypto.verify(grant.binding_pub, DOMAIN["stub_binding"], msg,
                             presentation.get("binding_sig")):
            raise WrongHolder("presentation is not signed by the grant's holder key")

    def resume(self, presentation: dict, nonce: str, *, session_id: str,
               today: date, progress_archive: dict | None = None) -> dict:
        """Re-admit the original holder into a session they already hold."""
        try:
            grant = ContinuationGrant.from_signed(presentation["grant"])
        except (KeyError, ValueError) as exc:
            raise LearningError("malformed continuation grant") from exc
        if not crypto.verify(self.public, DOMAIN["continuation_grant"],
                             grant.payload(), grant.sig):
            raise LearningError("grant signature invalid")
        self.verify_holder(grant, presentation, nonce)
        self._check_grant(grant, session_id, today)
        return {
            "accepted": True,
            "issue_no": grant.issue_no,
            "session_id": grant.session_id,
            "scope": grant.scope,
            "holder_handle": grant.holder_handle,
            "progress_archive": progress_archive,
        }

    # -- offline distribution -------------------------------------------- #
    def snapshot(self) -> "ProgramSnapshot":
        """Everything a student entrance needs to judge grants offline."""
        return ProgramSnapshot(
            program_id=self.program_id,
            program_pub=self.public,
            revoked=set(self._revoked),
            session_states={sid: s.state for sid, s in self.sessions.items()},
        )


@dataclass(frozen=True)
class ProgramSnapshot:
    program_id: str
    program_pub: crypto.PublicKey
    revoked: frozenset[int]
    session_states: dict[str, str]

    def __init__(self, program_id: str, program_pub: crypto.PublicKey,
                 revoked: set[int], session_states: dict[str, str]):
        object.__setattr__(self, "program_id", program_id)
        object.__setattr__(self, "program_pub", program_pub)
        object.__setattr__(self, "revoked", frozenset(revoked))
        object.__setattr__(self, "session_states", dict(session_states))


class StudentEntrance:
    """An offline verifier at the learner's entrance.

    Holds only a programme snapshot plus the grants it has itself admitted and
    their progress archives.  It has no line back to the learning program and no
    identity material beyond what the holder presents.  Re-admitting the same
    grant is idempotent; a grant for another session is turned away untouched.
    """

    def __init__(self, entrance_id: str, snapshot: ProgramSnapshot):
        self.entrance_id = entrance_id
        self.snapshot = snapshot
        self.key = crypto.PrivateKey.generate()
        self.public = self.key.public
        self._admitted: dict[int, dict] = {}   # issue_no -> admission view
        self._archives: dict[int, dict] = {}
        self.log: list[dict] = []
        self._seq = 0

    def sync(self, snapshot: ProgramSnapshot) -> None:
        """Pull a fresh snapshot (revocations, session states) when reachable."""
        object.__setattr__(self, "snapshot", snapshot)

    def _record(self, kind: str, accepted: bool, reason: str,
                issue_no: int | None = None, session_id: str | None = None) -> None:
        self._seq += 1
        self.log.append({
            "seq": self._seq, "kind": kind, "accepted": accepted, "reason": reason,
            "issue_no": issue_no, "session_id": session_id,
        })

    def admit(self, presentation: dict, nonce: str, *, session_id: str,
              today: date, progress_archive: dict | None = None) -> dict:
        try:
            grant = ContinuationGrant.from_signed(presentation["grant"])
        except (KeyError, ValueError):
            self._record("resume", False, "malformed continuation grant",
                         session_id=session_id)
            return {"accepted": False, "reason": "malformed continuation grant"}

        fail = self._judge(grant, presentation, nonce, session_id, today)
        if fail is not None:
            self._record("resume", False, fail, grant.issue_no, session_id)
            return {"accepted": False, "reason": fail, "issue_no": grant.issue_no}

        # Same holder, same session, same grant -> idempotent re-admission.  The
        # original archive is returned again; nothing is re-charged.
        prior = self._admitted.get(grant.issue_no)
        archive = self._archives.get(grant.issue_no, progress_archive)
        self._admitted[grant.issue_no] = {
            "issue_no": grant.issue_no,
            "session_id": grant.session_id,
            "scope": grant.scope,
            "holder_handle": grant.holder_handle,
        }
        if prior is None:
            self._archives[grant.issue_no] = archive
        self._record("resume", True,
                     "re-admitted" if prior is not None else "admitted",
                     grant.issue_no, grant.session_id)
        return {
            "accepted": True,
            "issue_no": grant.issue_no,
            "session_id": grant.session_id,
            "scope": grant.scope,
            "holder_handle": grant.holder_handle,
            "already_admitted": prior is not None,
            "progress_archive": self._archives[grant.issue_no],
        }

    def _judge(self, grant: ContinuationGrant, presentation: dict, nonce: str,
               session_id: str, today: date) -> str | None:
        if not crypto.verify(self.snapshot.program_pub,
                             DOMAIN["continuation_grant"], grant.payload(), grant.sig):
            return "grant signature invalid"
        if grant.course_id != self.snapshot.program_id:
            return "grant belongs to another learning program"
        msg = grant_binding_message(nonce, grant.issue_no, grant.session_id)
        if not crypto.verify(grant.binding_pub, DOMAIN["stub_binding"], msg,
                             presentation.get("binding_sig")):
            return "holder binding signature invalid (not this holder's grant)"
        if grant.session_id != session_id:
            return ("grant is bound to a different test session; the original "
                    "progress and remaining entitlement are not transferred")
        if grant.issue_no in self.snapshot.revoked:
            return f"grant issue {grant.issue_no} revoked: this issue is no longer usable"
        if not (grant.valid_from <= today <= grant.valid_until):
            return "grant outside its validity window"
        state = self.snapshot.session_states.get(grant.session_id)
        if state is None:
            return "session unknown to this entrance"
        if state == "closed":
            return "course session has been shut down"
        return None

    def admitted(self) -> list[dict]:
        return list(self._admitted.values())

    def history(self) -> list[dict]:
        return list(self.log)
