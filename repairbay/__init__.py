"""Repair-bay exercise: empty-row evidence, seat locks and terminal handover.

The metaphor in the brief maps onto a small offline control system:

* the *gate desk* (门台) sees real entries and departures and signs
  time-bounded empty-range proofs and maintenance permits;
* the *observation channel* (占座观测入口) only ingests readings and signed
  observation reports -- it can never emit a control action;
* the *maintenance console* (维修席) holds the seat-lock state machine and
  decides, per request, whether a lock / self-test / reopen takes effect;
* the *simulated control entry* (模拟控制入口) is the only place a load
  self-test may run, and re-checks every piece of evidence at action time;
* the *handover chain* (接班记载) is a hash-chained, signed log so a
  replacement terminal keeps exactly what the original terminal verified.

Everything is pure standard library and reuses ``festival.crypto`` for the
Schnorr signatures, so a verifier can never mint the evidence it checks.
"""

from .clock import Clock
from .gateevents import Departure, GateEventLog, OccupancyEvent, Seating

__all__ = ["Clock", "Departure", "GateEventLog", "OccupancyEvent", "Seating"]
