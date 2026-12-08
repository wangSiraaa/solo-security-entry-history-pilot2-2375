"""The door.

An usher opens a *fresh* inspection terminal after the ticket desk is shut.  The
terminal holds only:

* the one screening that is valid right now (index, day, tier),
* its own local admission log from earlier in the day,
* the public keys of the desk and of whatever path minted eligibility,

and it is handed the buyer's presentation (stub + revealed secret + a fresh
nonce signed by the holder's program-scoped key).  It can therefore do a complete
offline verification without any link back to the desk:

1. desk signature over the stub,
2. stub matches *this* screening (program, day, tier),
3. revealed secret matches the stub's commitment,
4. holder's signature over the door's nonce proves possession (non-transferability),
5. the stub has not already been admitted (permanent replay guard).

A stub can take *at most one seat, ever*.  Showing it again -- including after the
holder has left -- is refused and allocates no extra seat.  Departures produce
exit receipts but never free the seat for reissue.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

from . import crypto
from .assertion import EligibilityAssertion
from .crypto import DOMAIN
from .preissue import PreIssuedToken
from .tickets import Stub, binding_message


@dataclass
class TicketView:
    """The single screening this terminal is authorised to inspect."""

    program_id: str
    program_fingerprint: str
    index: int
    day: date
    tier: int


@dataclass
class ScanRecord:
    seq: int
    kind: str                 # "entry" | "exit"
    ticket_id: str | None
    index: int | None
    accepted: bool
    reason: str
    seat: int | None = None
    sig: dict | None = None
    # The exact signed body of the operation receipt (without the holder handle:
    # the monitor log keeps the legal operation but never the person).  Kept so a
    # handover sample can attach the precise evidence that was signed.
    receipt_body: dict | None = None
    # "local" operations happened at this terminal; "inherited" operations were
    # carried over (and re-verified) from a predecessor at handover time.  Only
    # local operations are signed by -- and verifiable from -- this terminal's
    # own key; inherited ones stay attributable to their original terminal.
    origin: str = "local"


class DoorTerminal:
    def __init__(self, terminal_id: str, view: TicketView,
                 desk_pub: crypto.PublicKey,
                 trusted: dict[str, crypto.PublicKey] | None = None):
        self.terminal_id = terminal_id
        self.view = view
        self.desk_pub = desk_pub
        # Public keys for whichever eligibility paths this door accepts.  It only
        # ever *verifies*; it cannot mint tokens or assertions.
        self.trusted = dict(trusted or {})
        self.key = crypto.PrivateKey.generate()
        self.public = self.key.public
        self.log: list[ScanRecord] = []
        self._seq = 0
        self._next_seat = 1
        # Permanent replay guard: a stub admitted once can never take a new seat.
        self._admitted: dict[tuple[str, int], int] = {}  # (ticket_id, index) -> seat
        # Currently inside (entered, not yet exited), keyed the same way.
        self._inside: set[tuple[str, int]] = set()
        self._seat_owner: dict[int, tuple[str, int]] = {}
        # Set by :meth:`seed_history`: the IDs of the terminals whose operations
        # this terminal carries over, so a handover manifest can say what history
        # the relief terminal has already confirmed it owns.
        self.inherited_from: list[str] = []

    def seed_history(self, entries: list[dict], *, source_id: str | None = None) -> None:
        """Load earlier operations for this screening onto a replacement terminal.

        A relief terminal has to carry over *two* things from its predecessor:

        1. the **state** a returning stub must stay refused against -- every seat
           ever allocated and every stub ever admitted; and
        2. the earlier **records** themselves, so an accepted entry stays
           queryable here instead of silently vanishing with the old terminal.

        Earlier work is loaded from a plain, unsigned record (an offline copy or
        signed manifest entry); an *already signed* receipt travels separately
        and is re-verified at audit time against the terminal that issued it.
        Earlier *local* operations are restored as ``origin="inherited"`` so the
        manifest never claims this terminal signed them.
        """
        for e in entries:
            seat = e.get("seat")
            if e.get("accepted") and e.get("kind") == "entry" and e.get("ticket_id") is not None:
                key = (e["ticket_id"], e["index"])
                self._admitted[key] = seat
                self._seat_owner[seat] = key
                self._next_seat = max(self._next_seat, seat + 1)
            if e.get("kind") not in ("entry", "exit"):
                continue
            if e.get("accepted") and e.get("ticket_id") is not None:
                # It was accepted earlier, so it never took a fresh seat now.
                # Restored work is *always* inherited -- never claim this
                # terminal signed something a predecessor already did.
                self._seq += 1
                self.log.append(ScanRecord(
                    self._seq, e["kind"], e["ticket_id"], e["index"], True,
                    e.get("reason", "admitted"), seat, e.get("sig", None),
                    origin="inherited",
                ))
        if source_id:
            self.inherited_from.append(source_id)

    # -- handover classification ---------------------------------------- #
    def local_accepted(self) -> list[ScanRecord]:
        """Accepted operations *this* terminal signed itself (its own evidence)."""
        return [r for r in self.log if r.accepted and r.origin == "local"]

    def inherited_accepted(self) -> list[ScanRecord]:
        """Accepted operations carried over from a predecessor at handover."""
        return [r for r in self.log if r.accepted and r.origin == "inherited"]

    # -- core verification ---------------------------------------------- #
    def _verify_stub(self, presentation: dict, nonce: str) -> tuple[bool, str, Stub | None]:
        raw = presentation.get("stub")
        if not raw:
            return False, "no stub supplied", None
        try:
            stub = Stub.from_signed(raw)
        except (KeyError, ValueError):
            return False, "malformed stub", None

        if not crypto.verify(self.desk_pub, DOMAIN["stub"], stub.payload(), stub.sig):
            return False, "stub signature invalid", None
        if stub.program_id != self.view.program_id:
            return False, "stub is for another programme", None
        if stub.day != self.view.day or stub.tier != self.view.tier:
            return False, "stub does not match the screening on this date", None

        secret = presentation.get("secret", "")
        try:
            revealed = bytes.fromhex(secret)
        except ValueError:
            return False, "malformed secret", None
        if crypto.sha256(revealed).hex() != stub.secret_commitment:
            return False, "revealed secret mismatch", None

        bmsg = binding_message(nonce, stub.ticket_id, stub.index)
        if not crypto.verify(stub.binding_pub, DOMAIN["stub_binding"], bmsg, presentation.get("binding_sig")):
            return False, "holder binding signature invalid (not this holder's stub)", None

        # Root eligibility, verified offline from the buyer's own material.
        ok, reason = self._verify_eligibility(presentation.get("eligibility"), stub)
        if not ok:
            return False, reason, None

        return True, "verified", stub

    def _verify_eligibility(self, material: dict | None, stub: Stub) -> tuple[bool, str]:
        """Verify the root credential (pre-issued token or service assertion)."""
        if not self.trusted:
            # A door configured without eligibility keys trusts the desk stub
            # alone (kept for backwards-compatible deployments).
            return True, "desk stub only"
        if not material:
            return False, "no eligibility material presented"
        from .assertion import verify_assertion
        from .preissue import verify_token

        kind = material.get("kind")
        if kind not in self.trusted:
            return False, f"door does not accept eligibility kind {kind!r}"
        pub = self.trusted[kind]
        if kind == "preissue":
            try:
                tok = PreIssuedToken.from_signed(material["token"])
            except (KeyError, ValueError):
                return False, "malformed pre-issued token"
            if not verify_token(pub, tok, self.view.program_id, self.view.day,
                                self.view.tier, stub.binding_pub):
                return False, "pre-issued token invalid for this screening"
            return True, "token ok"
        try:
            assertion, sig = EligibilityAssertion.from_signed(material["assertion"])
        except (KeyError, ValueError):
            return False, "malformed eligibility assertion"
        if not verify_assertion(pub, assertion, sig, self.view.program_id, self.view.day,
                                self.view.tier, stub.binding_pub, stub.holder_handle):
            return False, "eligibility assertion invalid for this screening"
        return True, "assertion ok"

    # -- entry / exit --------------------------------------------------- #
    def admit(self, presentation: dict, nonce: str, seat: int | None = None) -> dict:
        self._seq += 1
        ok, reason, stub = self._verify_stub(presentation, nonce)
        if not ok:
            self.log.append(ScanRecord(self._seq, "entry", None, None, False, reason))
            return {"accepted": False, "reason": reason}

        key = (stub.ticket_id, stub.index)
        if key in self._admitted:
            self.log.append(ScanRecord(self._seq, "entry", stub.ticket_id, stub.index, False,
                                       "stub already admitted; no extra seat"))
            return {
                "accepted": False,
                "reason": "stub already admitted; no extra seat",
                "already_seat": self._admitted[key],
                "ticket_id": stub.ticket_id,
                "index": stub.index,
            }

        if seat is None:
            seat = self._next_seat
        if seat in self._seat_owner:
            self.log.append(ScanRecord(self._seq, "entry", stub.ticket_id, stub.index, False,
                                       "requested seat already occupied"))
            return {"accepted": False, "reason": "requested seat already occupied", "seat": seat}

        self._admitted[key] = seat
        self._inside.add(key)
        self._seat_owner[seat] = key
        self._next_seat = max(self._next_seat, seat + 1)
        receipt = {
            "terminal_id": self.terminal_id,
            "program_id": self.view.program_id,
            "program_fingerprint": self.view.program_fingerprint,
            "index": stub.index,
            "day": stub.day.isoformat(),
            "tier": stub.tier,
            "ticket_id": stub.ticket_id,
            "seat": seat,
            "seq": self._seq,
        }
        receipt["sig"] = self.key.sign(DOMAIN["entry_receipt"], receipt)
        body = {k: v for k, v in receipt.items() if k != "sig"}
        self.log.append(ScanRecord(self._seq, "entry", stub.ticket_id, stub.index, True,
                                   "admitted", seat, receipt["sig"], origin="local",
                                   receipt_body=body))
        return {"accepted": True, "seat": seat, "receipt": receipt}

    def depart(self, presentation: dict, nonce: str) -> dict:
        self._seq += 1
        ok, reason, stub = self._verify_stub(presentation, nonce)
        if not ok:
            self.log.append(ScanRecord(self._seq, "exit", None, None, False, reason))
            return {"accepted": False, "reason": reason}
        key = (stub.ticket_id, stub.index)
        if key not in self._inside:
            self.log.append(ScanRecord(self._seq, "exit", stub.ticket_id, stub.index, False,
                                       "exit without a matching entry"))
            return {"accepted": False, "reason": "exit without a matching entry"}
        self._inside.discard(key)
        seat = self._admitted[key]  # seat remains permanently allocated
        receipt = {
            "terminal_id": self.terminal_id,
            "program_id": self.view.program_id,
            "index": stub.index,
            "ticket_id": stub.ticket_id,
            "seat": seat,
            "seq": self._seq,
        }
        receipt["sig"] = self.key.sign(DOMAIN["exit_receipt"], receipt)
        body = {k: v for k, v in receipt.items() if k != "sig"}
        self.log.append(ScanRecord(self._seq, "exit", stub.ticket_id, stub.index, True,
                                   "departed", seat, receipt["sig"], origin="local",
                                   receipt_body=body))
        return {"accepted": True, "seat": seat, "receipt": receipt}

    # -- reconciliation of the screening --------------------------------- #
    def admitted_count(self) -> int:
        """Number of distinct seats issued (permanent)."""
        return len(self._admitted)

    def inside_count(self) -> int:
        return len(self._inside)

    def history(self) -> list[dict]:
        return [
            {"seq": r.seq, "kind": r.kind, "ticket_id": r.ticket_id, "index": r.index,
             "accepted": r.accepted, "reason": r.reason, "seat": r.seat,
             "origin": r.origin}
            for r in self.log
        ]

    def receipts(self) -> list[dict]:
        """Accepted operation receipts *this* terminal issued (its own evidence).

        These are the minimum, verifiable artefacts a relief terminal produces:
        one signed receipt per operation it performed, with no holder identity
        and no other screening's data.
        """
        out = []
        for r in self.log:
            if not (r.accepted and r.origin == "local"):
                continue
            body = dict(r.receipt_body) if r.receipt_body else {
                "terminal_id": self.terminal_id,
                "program_id": self.view.program_id,
                "program_fingerprint": self.view.program_fingerprint,
                "index": r.index,
                "day": self.view.day.isoformat(),
                "tier": self.view.tier,
                "ticket_id": r.ticket_id,
                "seat": r.seat,
                "seq": r.seq,
            }
            body["sig"] = r.sig
            out.append(body)
        return out

    def handover(self) -> dict:
        """A signed manifest of the legal operations this terminal is handing on.

        It lists one minimal record per accepted operation (an operation is
        identified by ``(ticket_id, index, kind, seq)`` so an entry and its later
        exit are distinct events, while a re-showing of the same stub is not a
        second event).  Only local operations are included: an inherited record
        stays attributed to the terminal that created it.  The manifest carries
        no holder handle and no other screening's data, so the audit service can
        pick samples from it without learning either.
        """
        body = {
            "terminal_id": self.terminal_id,
            "program_id": self.view.program_id,
            "program_fingerprint": self.view.program_fingerprint,
            "index": self.view.index,
            "day": self.view.day.isoformat(),
            "tier": self.view.tier,
            "inherited_from": list(self.inherited_from),
            "accepted_count": len(self.local_accepted()),
            "operations": [
                {"seq": r.seq, "kind": r.kind, "ticket_id": r.ticket_id,
                 "index": r.index, "seat": r.seat}
                for r in self.local_accepted()
            ],
        }
        body["sig"] = self.key.sign(DOMAIN["door_handover"], body)
        return body

    def verify_handover(self, manifest: dict) -> bool:
        return crypto.verify(self.public, DOMAIN["door_handover"],
                             {k: v for k, v in manifest.items() if k != "sig"},
                             manifest.get("sig"))

    def verify_operation(self, receipt: dict, domain: str = "entry_receipt") -> bool:
        """Verify one operation receipt against *this terminal's* public key."""
        return self.receipt_valid(receipt, domain)

    def receipt_valid(self, receipt: dict, domain: str) -> bool:
        body = {k: v for k, v in receipt.items() if k != "sig"}
        return crypto.verify(self.public, DOMAIN[domain], body, receipt.get("sig"))
