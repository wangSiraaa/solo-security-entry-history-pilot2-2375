"""A controllable monotone clock.

Real deployments read the wall clock; the tests need time to stand still and
then jump forward (proof expiry, short permits) without sleeping.  Every
component in the package takes its time from one injected ``Clock``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass
class Clock:
    now: datetime

    def advance(self, seconds: float = 0, **kwargs) -> datetime:
        self.now += timedelta(seconds=seconds, **kwargs)
        return self.now

    def timestamp(self) -> float:
        return self.now.timestamp()

    def iso(self) -> str:
        return self.now.isoformat(timespec="seconds")
