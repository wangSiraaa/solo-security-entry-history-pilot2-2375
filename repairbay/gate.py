"""The gate desk: signed empty-range proofs and short maintenance permits.

The desk answers to the *real* entry/departure ledger only -- never to
inspector display text.  It issues two kinds of signed material:

1. ``EmptyRangeProof`` -- "rows [first..last] were a continuous empty run at
   ``issued_at``; this attestation is stale after ``expires_at``".  Rows with a
   legal entry but an unconfirmed departure are excluded, and explicitly
   reported as unconfirmable.
2. ``MaintenancePermit`` -- a short, row-scoped, console-scoped authorisation
   for one day session.  Only a console flagged as the single
   writeback-authorised seat may hold one for a scheduled segment.

Late gate data does not rewrite history cryptographically: an already-issued
proof/permit keeps its signature and its validity window.  Instead the desk
marks every intersecting credential *tainted* as of the new event, so a
verifier can distinguish "still inside its signed validity window" from
"fresh evidence contradicts it".  Tainted credentials can never be renewed or
re-used for a new action.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from festival import crypto
from festival.crypto import DOMAIN
from .clock import Clock
from .gateevents import GateEventLog, Seating


@dataclass(frozen=True)
class EmptyRangeProof:
    proof_id: str
    gate_id: str
    first: int
    last: int
    row_count: int
    issued_at: float
    expires_at: float
    basis: str  # "no-legal-record" for every row in the range
    sig: dict | None = None

    def rows(self) -> range:
        return range(self.first, self.last + 1)

    def overlaps(self, rows: set[int]) -> bool:
        return bool(rows & set(self.rows()))

    def payload(self) -> dict:
        return {
            "proof_id": self.proof_id,
            "gate_id": self.gate_id,
            "first": self.first,
            "last": self.last,
            "row_count": self.row_count,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "basis": self.basis,
        }

    def to_dict(self) -> dict:
        return {**self.payload(), "sig": self.sig}

    @classmethod
    def from_dict(cls, data: dict) -> "EmptyRangeProof":
        return cls(**data)


@dataclass(frozen=True)
class MaintenancePermit:
    permit_id: str
    gate_id: str
    console_id: str
    session: str
    first: int
    last: int
    issued_at: float
    expires_at: float
    scheduled: bool
    sig: dict | None = None

    def rows(self) -> set[int]:
        return set(range(self.first, self.last + 1))

    def covers(self, row: int) -> bool:
        return self.first <= row <= self.last

    def payload(self) -> dict:
        return {
            "permit_id": self.permit_id,
            "gate_id": self.gate_id,
            "console_id": self.console_id,
            "session": self.session,
            "first": self.first,
            "last": self.last,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "scheduled": self.scheduled,
        }

    def to_dict(self) -> dict:
        return {**self.payload(), "sig": self.sig}

    @classmethod
    def from_dict(cls, data: dict) -> "MaintenancePermit":
        return cls(**data)


class CertificationError(PermissionError):
    """Raised when a requested range cannot be certified or permitted."""


class GateDesk:
    def __init__(self, gate_id: str, event_log: GateEventLog, clock: Clock,
                 proof_ttl_seconds: float = 900.0,
                 permit_ttl_seconds: float = 1800.0):
        self.gate_id = gate_id
        self.events = event_log
        self.clock = clock
        self.proof_ttl = proof_ttl_seconds
        self.permit_ttl = permit_ttl_seconds
        self.key = event_log.key  # one gate identity signs events and evidence
        self.public = event_log.public
        self._proofs: dict[str, EmptyRangeProof] = {}
        self._permits: dict[str, MaintenancePermit] = {}
        self._tainted_proofs: set[str] = set()
        self._tainted_permits: set[str] = set()
        self._counter = 0

    # -- internal bookkeeping ------------------------------------------- #
    def _next_id(self, prefix: str) -> str:
        self._counter += 1
        return f"{self.gate_id}-{prefix}-{self._counter:06d}-{secrets.token_hex(3)}"

    def _note_evidence(self, rows: set[int]) -> None:
        """Mark issued credentials stale when new gate data hits their rows."""
        for proof in self._proofs.values():
            if proof.overlaps(rows):
                self._tainted_proofs.add(proof.proof_id)
        for permit in self._permits.values():
            if permit.rows() & rows:
                self._tainted_permits.add(permit.permit_id)

    # -- 1. empty-range certification ------------------------------------ #
    def certify_empty_range(self, first: int, last: int) -> EmptyRangeProof:
        seating = self.events.seating()
        if not (0 <= first <= last < self.events.row_count):
            raise CertificationError("requested range is outside the seating plan")
        unconfirmable = [
            r for r in range(first, last + 1)
            if not seating.is_empty(r)
            or (self.events.has_legal_record(r) and seating.occupant(r) is not None)
        ]
        if unconfirmable:
            raise CertificationError(
                "rows have a legal record without a confirmed departure: "
                + ",".join(map(str, unconfirmable))
            )
        # Every certified row must currently be empty with no open occupancy.
        if any(not seating.is_empty(r) for r in range(first, last + 1)):
            raise CertificationError("range is not currently empty")
        now = self.clock.timestamp()
        proof = EmptyRangeProof(
            proof_id=self._next_id("proof"),
            gate_id=self.gate_id,
            first=first,
            last=last,
            row_count=self.events.row_count,
            issued_at=now,
            expires_at=now + self.proof_ttl,
            basis="no-legal-record",
        )
        signed = EmptyRangeProof(**{**proof.payload(),
                                    "sig": self.key.sign(DOMAIN["empty_range_proof"],
                                                         proof.payload())})
        self._proofs[signed.proof_id] = signed
        return signed

    def certified_empty_runs(self) -> list[tuple[int, int]]:
        """The maximal empty runs the desk could certify right now."""
        return self.events.seating().empty_runs(self.events.row_count)

    def unconfirmable_rows(self) -> list[int]:
        """Legal entry exists, departure not yet confirmed."""
        seating = self.events.seating()
        return sorted(
            r for r in range(self.events.row_count)
            if not seating.is_empty(r) and self.events.has_legal_record(r)
        )

    # -- 2. short maintenance permits ------------------------------------ #
    def issue_permit(self, console_id: str, session: str, first: int, last: int,
                     *, scheduled: bool, writeback_authorised: bool) -> MaintenancePermit:
        if scheduled and not writeback_authorised:
            raise CertificationError(
                "only the single writeback-authorised console may permit a scheduled segment"
            )
        if first > last or not (0 <= first and last < self.events.row_count):
            raise CertificationError("permit range is outside the seating plan")
        seating = self.events.seating()
        blocked = [r for r in range(first, last + 1) if not seating.is_empty(r)]
        if blocked:
            raise CertificationError(
                "permit range contains occupied rows: " + ",".join(map(str, blocked))
            )
        now = self.clock.timestamp()
        permit = MaintenancePermit(
            permit_id=self._next_id("permit"),
            gate_id=self.gate_id,
            console_id=console_id,
            session=session,
            first=first,
            last=last,
            issued_at=now,
            expires_at=now + self.permit_ttl,
            scheduled=scheduled,
        )
        signed = MaintenancePermit(**{
            **permit.payload(),
            "sig": self.key.sign(DOMAIN["maintenance_permit"], permit.payload()),
        })
        self._permits[signed.permit_id] = signed
        return signed

    # -- 3. late data ----------------------------------------------------- #
    def ingest_late_event(self, row: int, ticket_id: str, kind: str,
                          at: float) -> None:
        """Feed a delayed gate event; taints every intersecting credential."""
        if kind == "entry":
            self.events.record_entry(row, ticket_id, at)
        elif kind == "departure":
            self.events.record_departure(row, ticket_id, at)
        else:
            raise ValueError(f"unknown event kind {kind!r}")
        self._note_evidence({row})

    def proof_is_tainted(self, proof: EmptyRangeProof) -> bool:
        return proof.proof_id in self._tainted_proofs

    def permit_is_tainted(self, permit: MaintenancePermit) -> bool:
        return permit.permit_id in self._tainted_permits

    # -- 4. verification used by every maintenance side ------------------ #
    def verify_proof(self, proof: EmptyRangeProof, *, now: float | None = None,
                     allow_tainted: bool = False) -> tuple[bool, str]:
        now = self.clock.timestamp() if now is None else now
        if not crypto.verify(self.public, DOMAIN["empty_range_proof"],
                             proof.payload(), proof.sig):
            return False, "proof signature invalid"
        if proof.gate_id != self.gate_id:
            return False, "proof comes from a different gate"
        if now >= proof.expires_at:
            return False, "empty-range proof has expired"
        if not allow_tainted and self.proof_is_tainted(proof):
            return False, "proof contradicted by later gate data (tainted)"
        return True, "proof valid"

    def verify_permit(self, permit: MaintenancePermit, *, now: float | None = None,
                      allow_tainted: bool = False) -> tuple[bool, str]:
        now = self.clock.timestamp() if now is None else now
        if not crypto.verify(self.public, DOMAIN["maintenance_permit"],
                             permit.payload(), permit.sig):
            return False, "permit signature invalid"
        if permit.gate_id != self.gate_id:
            return False, "permit comes from a different gate"
        if now >= permit.expires_at:
            return False, "maintenance permit has expired"
        if not allow_tainted and self.permit_is_tainted(permit):
            return False, "permit contradicted by later gate data (tainted)"
        return True, "permit valid"
