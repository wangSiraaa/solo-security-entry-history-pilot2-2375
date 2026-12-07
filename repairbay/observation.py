"""The observation channel: readings in, signed reports out -- never control.

An inspector's display can show any text ("row 7 looks free", or even the very
same seat reading the gate holds).  This channel ingests those readings, signs
an *observation report*, and appends it to a read-only feed.  It deliberately
exposes no method that locks a seat, starts a self-test, or reopens anything:
the maintenance console does not accept reports as authorisation, so an
observation literally cannot be turned into a control action.

The report records the reading verbatim plus the reporter's claimed seat state,
which makes it useful for forensics ("what did the inspector see?") without
giving it any authority over the seating.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from festival import crypto
from festival.crypto import DOMAIN


class ObservedState(str, Enum):
    LOOKS_FREE = "looks-free"
    LOOKS_OCCUPIED = "looks-occupied"
    DISPLAY_TEXT = "display-text"  # unparsed inspector text, carried as-is


@dataclass(frozen=True)
class ObservationReport:
    report_id: str
    observer_id: str
    row: int
    observed: str
    display_text: str
    at: float
    sig: dict | None = None

    def payload(self) -> dict:
        return {
            "report_id": self.report_id,
            "observer_id": self.observer_id,
            "row": self.row,
            "observed": self.observed,
            "display_text": self.display_text,
            "at": self.at,
        }

    def to_dict(self) -> dict:
        return {**self.payload(), "sig": self.sig}


class ObservationChannel:
    """Receive-only ingress.  No control method exists on this class on purpose."""

    def __init__(self, observer_id: str):
        self.observer_id = observer_id
        self.key = crypto.PrivateKey.generate()
        self.public = self.key.public
        self._feed: list[ObservationReport] = []
        self._counter = 0

    def ingest(self, row: int, observed: ObservedState | str, display_text: str,
               at: float) -> ObservationReport:
        observed = observed.value if isinstance(observed, ObservedState) else observed
        self._counter += 1
        report = ObservationReport(
            report_id=f"{self.observer_id}-obs-{self._counter:06d}",
            observer_id=self.observer_id,
            row=row,
            observed=observed,
            display_text=display_text,
            at=at,
        )
        sig = self.key.sign(DOMAIN["observation_report"], report.payload())
        signed = ObservationReport(**{**report.payload(), "sig": sig})
        self._feed.append(signed)
        return signed

    def feed(self) -> list[ObservationReport]:
        """Read-only: for audit/display only, never a control input."""
        return list(self._feed)

    def verify(self, report: ObservationReport) -> bool:
        if report.sig is None:
            return False
        return crypto.verify(self.public, DOMAIN["observation_report"],
                             report.payload(), report.sig)
