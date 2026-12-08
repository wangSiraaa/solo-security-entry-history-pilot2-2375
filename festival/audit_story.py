"""Shift-handover + external spot-audit, end to end.

Narrative (matching the brief's metaphors):

* 影院检票岗 -- an *entry desk* terminal takes in real showings during the day.
* 夜间交班   -- at shift end a fresh *relief* terminal is opened.  It is handed the
  day's earlier records.  The accepted entries must stay queryable and their
  seats stay occupied, so an outsider can tell the next shift took over correctly.
* 设备岗位产出 -- the relief terminal emits a signed ``handover()`` manifest of the
  *legal operations it performed* -- the minimum basis for a spot-check.
* 抽查委托   -- an approved commission names the terminal, screening, sample size
  and the kinds that may be inspected.  The external audit service accepts the
  door's output, independently checks the commission scope, draws an actual
  sample, and builds a re-checkable review per sampled operation.
* 甲/乙       -- 甲 accepts the shift fragment (revisable local sample); 乙 needs
  the whole continuous chain before fixing a joint sample.
* 晚补记录   -- records that arrive after a sample is delivered are counted: the
  same operation is a *duplicate* (not a second event); only a genuinely new
  operation would need its own draw.

Run:  python3 -m festival.audit_story
"""

from __future__ import annotations

from datetime import date

from . import crypto
from .assertion import LocalProofService
from .audit_review import (
    AuditCommission,
    AuditService,
    measure_late_records,
    op_id,
    verify_case,
    verify_completion,
    verify_sample,
)
from .calendar import Program, Screening
from .credential import LocalCredentialIssuer
from .door import DoorTerminal, TicketView
from .tickets import IssuedTicket, TicketDesk
from .wallet import Wallet


def _make_ticket(program, desk, issuer, service, dob, index, n, *, taint=None):
    wallet = Wallet(issuer.mint(dob), "assertion")
    s = program.screening(index)
    wallet.prefetch_assertion(service, program.program_id, s.date, s.age_tier)
    proofs = {index: wallet.eligibility_for(program, index, service=service)}
    sale = desk.sell(proofs)
    ticket = IssuedTicket(sale, wallet.binding_key(program.program_id), proofs)
    if taint:
        # deliberately corrupt an evidence field for the tamper demonstration
        pres = ticket.present(index, n)
        pres["stub"]["seat_hint"] = taint
        return ticket, pres
    return ticket, ticket.present(index, n)


def run() -> dict:
    day = date(2027, 3, 13)
    program = Program("night-shift", [Screening("Evening", day, 12)])
    service = LocalProofService()
    issuer = LocalCredentialIssuer()
    desk = TicketDesk("desk-night", program, {"assertion": service.public})
    view = TicketView(program.program_id, program.fingerprint(), 0, day, 12)
    trust = {"assertion": service.public}

    # ---- day shift: three accepted entries, one later exit -----------------
    day_t = DoorTerminal("gate-day", view, desk.public, trust)
    tickets = []
    for i in range(3):
        ticket, pres = _make_ticket(program, desk, issuer, service, date(1990, 1, i + 1), 0,
                                    f"day-{i}")
        tickets.append(ticket)
        r = day_t.admit(pres, f"day-{i}")
        assert r["accepted"], r
    # first viewer leaves again -> an accepted exit is a distinct operation
    leave = day_t.depart(tickets[0].present(0, "day-exit"), "day-exit")
    assert leave["accepted"], leave

    day_records = day_t.history()
    # ---- night relief takes over ------------------------------------------
    night_t = DoorTerminal("gate-night", view, desk.public, trust)
    night_t.seed_history(day_records, source_id=day_t.terminal_id)

    # the earlier accepted entry must remain queryable here ...
    restored = [(r["ticket_id"], r["index"], r["seat"]) for r in night_t.history()
                if r["accepted"] and r["kind"] == "entry"]
    assert len(restored) == 3, restored
    # ... and the seats stay occupied (no double admission).
    assert night_t.admitted_count() == 3, night_t.admitted_count()
    stale = night_t.admit(tickets[0].present(0, "night-replay"), "night-replay")
    assert not stale["accepted"], stale          # already admitted at day shift

    # night shift performs genuine new entries (the relief does its own work)
    night_tickets = []
    for i in range(3):
        t, pres = _make_ticket(program, desk, issuer, service,
                               date(1991, 2, 2 + i), 0, f"night-{i}")
        night_tickets.append(t)
        r = night_t.admit(pres, f"night-{i}")
        assert r["accepted"], r
    # one night viewer leaves: an accepted exit is its own operation
    leave2 = night_t.depart(night_tickets[1].present(0, "night-exit"), "night-exit")
    assert leave2["accepted"], leave2

    # ---- the door's output: signed manifest of its own legal operations ---
    manifest = night_t.handover()
    assert night_t.verify_handover(manifest)
    assert manifest["inherited_from"] == [day_t.terminal_id]
    assert manifest["accepted_count"] == len(night_t.local_accepted())

    # ---- approved commission + external audit ----------------------------
    auditor = AuditService("spot-audit")
    # 甲: fragment mode -- 2 operations, entries and exits, revisable sample.
    frag = AuditCommission("comm-A", "gate-night", program.program_id, 0,
                           ("entry", "exit"), 2, mode="fragment")
    run_frag = auditor.audit(night_t, frag, frag.signed(), seed="fix-a")
    assert verify_sample(auditor.public, run_frag.sample)
    assert run_frag.sample["status"] == "provisional"
    assert all(verify_case(auditor.public, c.signed())["ok"] for c in run_frag.cases)
    assert verify_completion(auditor.public, run_frag.completion)

    # 乙: continuous mode -- every operation, so the sample is final.
    cont = AuditCommission("comm-B", "gate-night", program.program_id, 0,
                           ("entry", "exit"), 99, mode="continuous")
    run_cont = auditor.audit(night_t, cont, cont.signed(), seed="fix-b")
    assert run_cont.sample["status"] == "final"
    assert run_cont.sample["drawn"] == len(manifest["operations"])
    # Re-sending the same operations marks them duplicates, never new events.
    dup_keys = [op_id(c.sampled) for c in run_cont.cases]
    rerun = auditor.audit(night_t, cont, cont.signed(), seed="fix-c")
    for key in dup_keys:
        case = rerun.case_by_key(key)
        assert case is not None and case.duplicate, key

    # ---- (1) change once the ADMISSIBLE part of the handover evidence -----
    # Tamper with a delivered case's own manifest: without the terminal key the
    # edit cannot be re-signed, so an independent verifier rejects it.
    tampered_case = run_frag.cases[0].signed()
    tampered_case["evidence"]["manifest"]["operations"][0]["seat"] = 999
    tamper_checks = verify_case(auditor.public, tampered_case)
    assert not tamper_checks["ok"], tamper_checks

    # ---- (2) same evidence, different commissioned inspection range --------
    # The manifest genuinely covers screening 0; a commission that claims the
    # inspection was for screening 1 must be refused, not silently accepted.
    out_of_scope = AuditCommission("comm-C", "gate-night", program.program_id, 1,
                                   ("entry", "exit"), 99, mode="continuous")
    scope_refused = False
    try:
        auditor.audit(night_t, out_of_scope, out_of_scope.signed(), seed="fix-d")
    except PermissionError as exc:
        scope_refused = str(exc)

    # ---- (3) late / back-filled records against already-sent samples ------
    # Back-filling the *same* operations the sample already delivered is a
    # duplicate (not a second accepted event); one genuinely new op is "new".
    erf = night_t.local_accepted()[0]
    same_op = {"ticket_id": erf.ticket_id, "index": erf.index,
               "kind": erf.kind, "seq": erf.seq}
    late = measure_late_records(
        [{"ticket_id": o["ticket_id"], "index": o["index"],
          "kind": o["kind"], "seq": o["seq"]} for o in sample_ops(run_cont)],
        {"gate-day": [
            same_op,
            {"ticket_id": "desk-night-T000099", "index": 0, "kind": "entry", "seq": 9},
        ]},
        auditor._delivered, cont.commission_id,
    )
    assert late["duplicate_count"] == 1 and late["new_count"] == 1, late

    # ---- privacy of the terminal output -----------------------------------
    import json as _json
    rendered = _json.dumps(manifest)
    receipt_rendered = _json.dumps([c.evidence["receipt"] for c in run_cont.cases])
    # no holder handle, no DOB, no other screening's index/records
    assert "holder_handle" not in rendered and "holder_handle" not in receipt_rendered
    assert "dob" not in rendered.lower()

    result = {
        "restored_entries_on_relief": len(restored),
        "relief_handover_signed": True,
        "relief_own_operations": manifest["accepted_count"],
        "inherited_from": manifest["inherited_from"],
        "fragment": {
            "mode": "fragment", "status": run_frag.sample["status"],
            "drawn": run_frag.sample["drawn"], "cases_ok": all(
                verify_case(auditor.public, c.signed())["ok"] for c in run_frag.cases),
        },
        "continuous": {
            "mode": "continuous", "status": run_cont.sample["status"],
            "drawn": run_cont.sample["drawn"],
            "cases_ok": all(verify_case(auditor.public, c.signed())["ok"]
                            for c in run_cont.cases),
            "duplicates_on_reaudit": sum(1 for c in rerun.cases if c.duplicate),
        },
        "tampered_evidence_rejected": not tamper_checks["ok"],
        "scope_change_refused": scope_refused,
        "late_records": {"duplicate_count": late["duplicate_count"],
                        "new_count": late["new_count"]},
        "no_holder_or_dob_in_output": True,
    }
    return result


def sample_ops(run) -> list[dict]:
    return run.sample["operations"]


if __name__ == "__main__":  # pragma: no cover
    import json
    print(json.dumps(run(), indent=2))
