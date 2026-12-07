"""The gate desk's authoritative entry/departure ledger.

A seating only ever changes through a signed gate event.  Two event kinds exist:

* ``entry``      -- a ticket holder has physically entered and occupies a row;
* ``departure``  -- the same holder has physically left (must match an entry).

The gate deliberately treats two situations differently:

* a row with *no* legal record at all is empty and may be certified;
* a row with an accepted entry whose departure has not yet been confirmed is
  *occupied* -- even an inspection display saying "looks free" cannot certify
  it, because a legal record exists but the departure is unconfirmed.

Entries for rows already occupied, and departures without a matching entry,
are refused and appended as rejected records rather than mutating the seating.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from festival import crypto
from festival.crypto import DOMAIN


class EventKind(str, Enum):
    ENTRY = "entry"
    DEPARTURE = "departure"


@dataclass(frozen=True)
class OccupancyEvent:
    kind: str
    row: int
    ticket_id: str
    at: float
    accepted: bool
    reason: str
    sig: dict | None = None

    def payload(self) -> dict:
        return {
            "kind": self.kind,
            "row": self.row,
            "ticket_id": self.ticket_id,
            "at": self.at,
            "accepted": self.accepted,
            "reason": self.reason,
        }

    def to_dict(self) -> dict:
        return {**self.payload(), "sig": self.sig}


@dataclass(frozen=True)
class Departure:
    row: int
    ticket_id: str
    at: float


class Seating:
    """Immutable-ish view of who currently sits where (row -> ticket)."""

    def __init__(self, occupied: dict[int, str] | None = None):
        self._occupied: dict[int, str] = dict(occupied or {})

    def is_empty(self, row: int) -> bool:
        return row not in self._occupied

    def occupant(self, row: int) -> str | None:
        return self._occupied.get(row)

    def occupied_rows(self) -> set[int]:
        return set(self._occupied)

    def empty_runs(self, row_count: int) -> list[tuple[int, int]]:
        """Maximal continuous empty ranges ``(first, last_inclusive)``."""
        runs: list[tuple[int, int]] = []
        start: int | None = None
        for row in range(row_count):
            if self.is_empty(row):
                if start is None:
                    start = row
            elif start is not None:
                runs.append((start, row - 1))
                start = None
        if start is not None:
            runs.append((start, row_count - 1))
        return runs

    def sub_runs_inside(self, first: int, last: int) -> list[tuple[int, int]]:
        """Continuous empty sub-ranges inside an arbitrary candidate range."""
        runs: list[tuple[int, int]] = []
        start: int | None = None
        for row in range(first, last + 1):
            if self.is_empty(row):
                if start is None:
                    start = row
            elif start is not None:
                runs.append((start, row - 1))
                start = None
        if start is not None:
            runs.append((start, last))
        return runs


class GateEventLog:
    """Append-only signed ledger; the only component that may move seating."""

    def __init__(self, gate_id: str, row_count: int):
        self.gate_id = gate_id
        self.row_count = row_count
        self.key = crypto.PrivateKey.generate()
        self.public = self.key.public
        self._events: list[OccupancyEvent] = []
        self._inside: dict[int, str] = {}  # row -> ticket currently inside

    # -- mutations ------------------------------------------------------- #
    def record_entry(self, row: int, ticket_id: str, at: float) -> OccupancyEvent:
        accepted, reason = True, "entered"
        if not (0 <= row < self.row_count):
            accepted, reason = False, "row out of range"
        elif row in self._inside:
            accepted, reason = False, "row already occupied"
        event = self._append(EventKind.ENTRY, row, ticket_id, at, accepted, reason)
        if accepted:
            self._inside[row] = ticket_id
        return event

    def record_departure(self, row: int, ticket_id: str, at: float) -> OccupancyEvent:
        accepted, reason = True, "departed"
        if self._inside.get(row) != ticket_id:
            accepted, reason = False, "no matching entry for this row and ticket"
        event = self._append(EventKind.DEPARTURE, row, ticket_id, at, accepted, reason)
        if accepted:
            self._inside.pop(row, None)
        return event

    def _append(self, kind: EventKind, row: int, ticket_id: str, at: float,
                accepted: bool, reason: str) -> OccupancyEvent:
        event = OccupancyEvent(kind.value, row, ticket_id, at, accepted, reason)
        sig = self.key.sign(DOMAIN["gate_event"], event.payload())
        signed = OccupancyEvent(event.kind, row, ticket_id, at, accepted, reason, sig)
        self._events.append(signed)
        return signed

    # -- reads ----------------------------------------------------------- #
    def seating(self) -> Seating:
        return Seating(self._inside)

    def events(self) -> list[OccupancyEvent]:
        return list(self._events)

    def has_legal_record(self, row: int) -> bool:
        """An accepted entry exists for the row, whether or not it is still inside.

        This is the conservative distinction the brief demands: a row whose
        holder entered but whose departure cannot yet be confirmed must not be
        lumped together with a row that has no legal record at all.
        """
        return any(
            e.kind == EventKind.ENTRY.value and e.accepted and e.row == row
            for e in self._events
        )

    def verify_event(self, event: OccupancyEvent) -> bool:
        if event.sig is None:
            return False
        return crypto.verify(self.public, DOMAIN["gate_event"], event.payload(), event.sig)
