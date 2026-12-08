"""Night-shift equipment recall -- the worked end-to-end exercise.

Story
-----
On 2027-03-13 the night session uses a batch of synthetic audio-visual teaching
aids (``AV-SYNTH-TEACH-0313``) in area ``HALL-A-INTERACTIVE``.  Mid-evening the
original door terminal ``gate-night-main`` is replaced by the relief terminal
``gate-night-relief``; the repaired handover (``DoorTerminal.seed_history``
reconstructs the log) keeps every original entry queryable.

Two device records are only merged after the handover:

* ``DEV-SHIFT1`` (in hand for the first dispatch) evidences an early staff-demo
  checkout (``EV-AV01`` 18:48-19:02) plus the real 19:05-21:00 service spans;
* ``DEV-SHIFT2`` (late) adds the 21:00-22:00 late spans and a correction
  excluding ``EV-AV01`` as non-audience use.

The night allows exactly one supplementary round.  This script chooses
**strategy A** (deliver first to the known-relevant, explicitly consented set,
then narrow on the merged evidence) because one viewer (Lin Lan) has already
answered ``已取回设备`` to the first notice; her response must stay verifiable
byte-for-byte.  The one supplement round then carries only the delta: a
retraction to the viewer removed by the correction and a new notice to the
viewer added by the late record.

The script also runs the two required sensitivity checks on the same facts:

1. change *only* the legal attendance/service window and list who changes;
2. keep the merged window fixed, revoke one viewer's channel choice, and retry
   only the lawfully deliverable remainder (with an intact-channel control).

Run:  ``python3 -m festival.night_recall``
"""

from __future__ import annotations

import sys
from dataclasses import asdict, dataclass, field
from datetime import date, datetime
from typing import Any

from .assertion import LocalProofService
from .calendar import Program, Screening
from .credential import LocalCredentialIssuer
from .door import DoorTerminal, TicketView
from .recall import (
    AudienceConfirmation,
    Authorization,
    Channel,
    ConsentLedger,
    DeviceRecord,
    DoorGuard,
    EquipmentServiceFact,
    NoticeDecision,
    NoticePlan,
    MaterialsNoticePost,
    ServiceSpan,
    ServiceWindow,
    SimulatedNoticeBox,
    TicketRef,
    Correction,
    merge_device_records,
    presences_from_history,
)
from .tickets import IssuedTicket, TicketDesk
from .wallet import Wallet

NIGHT_DAY = date(2027, 3, 13)
PROGRAM_ID = "night-recall-20270313"
BATCH_ID = "AV-SYNTH-TEACH-0313"
AREA = "HALL-A-INTERACTIVE"

T_FIRST = datetime(2027, 3, 13, 22, 20)   # first dispatch on DEV-SHIFT1
T_LIN_REPLY = datetime(2027, 3, 13, 22, 31)
T_MERGE = datetime(2027, 3, 13, 22, 40)  # DEV-SHIFT2 merged
T_SUPPLEMENT = datetime(2027, 3, 13, 22, 45)
T_RETRY = datetime(2027, 3, 13, 22, 51)


def at(hour: int, minute: int = 0) -> datetime:
    return datetime(2027, 3, 13, hour, minute)


class FixedClock:
    """Deterministic door clock used by the whole night staging."""

    def __init__(self, moment: datetime):
        self.moment = moment

    def set(self, moment: datetime) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment


@dataclass(frozen=True)
class CastSpec:
    key: str
    name: str
    dob: date
    entry: datetime | None
    exit_: datetime | None
    gate: str | None          # "main" before the swap | "relief" after | None = sold only
    channel: tuple[str, str] | None
    opted_in: bool
    note: str


CAST: list[CastSpec] = [
    CastSpec("lin", "林岚", date(1990, 5, 1), at(18, 48), at(22, 12), "main",
             ("app", "sim:app:linlan-7F3A"), True,
             "首轮已回应『已取回设备』，状态须原样可核"),
    CastSpec("zhou", "周晴", date(1991, 2, 3), at(18, 50), at(19, 0), "main",
             ("sms", "sim:sms:zhouqing-2B91"), True,
             "仅与被更正排除的员工演示段重叠，合并后应被缩限并收到撤回更正"),
    CastSpec("chen", "陈默", date(1988, 11, 20), at(19, 12), at(21, 25), "main",
             ("sms", "sim:sms:chenmo-5C08"), True,
             "贯穿真实服务窗，作为一个合法送达观众走通全链核验"),
    CastSpec("wu", "吴凯", date(1992, 7, 7), at(19, 40), at(21, 50), "main",
             ("app", "sim:app:wukai-9D44"), True,
             "原门入场、替补门离场，验证交班后跨门进出配对"),
    CastSpec("zheng", "郑好", date(1990, 1, 15), None, None, None,
             ("sms", "sim:sms:zhenghao-1A77"), True,
             "已售出票号但全程无真实检票，不得自动加入"),
    CastSpec("sun", "孙悦", date(1993, 9, 9), at(20, 5), at(22, 5), "relief",
             ("app", "sim:app:sunyue-6E20"), True,
             "换门后在替补门检票入场"),
    CastSpec("he", "何军", date(1989, 3, 28), at(21, 8), at(22, 30), "relief",
             ("sms", "sim:sms:hejun-8B35"), True,
             "只落在晚到设备记录的 21:00-22:00 段，由唯一一轮补通知覆盖"),
    CastSpec("qian", "钱朵", date(1994, 12, 12), at(21, 15), at(22, 20), "relief",
             None, False,
             "时段确实相符，但事先未授权，物资通知岗不得投递"),
]
CAST_KEYS = [c.key for c in CAST]


# --------------------------------------------------------------------------- #
# World construction: real tickets, real signed door scans, real handover
# --------------------------------------------------------------------------- #


@dataclass
class NightWorld:
    program: Program
    desk: TicketDesk
    service: LocalProofService
    trust: dict[str, Any]
    clock: FixedClock
    view: TicketView
    main_gate: DoorTerminal
    relief_gate: DoorTerminal
    tickets: dict[str, IssuedTicket]
    refs: dict[str, TicketRef]
    ledger: ConsentLedger
    presences: list[Any]
    main_history: list[dict]
    relief_history: list[dict]
    handover: dict[str, Any]
    record_d1: DeviceRecord
    record_d2: DeviceRecord
    fact_first: EquipmentServiceFact
    fact_merged: EquipmentServiceFact
    guard: DoorGuard


def build_ledger(refs: dict[str, TicketRef]) -> ConsentLedger:
    ledger = ConsentLedger()
    for spec in CAST:
        ref = refs[spec.key]
        if spec.channel is not None and spec.opted_in:
            cid, code = spec.channel
            ledger.add(Authorization(
                ref, True, [Channel(cid, code, True)],
                note="事先同意接收与本人在馆时间相符的器材撤回通知"))
        else:
            ledger.add(Authorization(ref, False, [], note="未作出时间相符通知授权"))
    return ledger


def build_night_world() -> NightWorld:
    program = Program(PROGRAM_ID, [Screening("夜场·合成视听教具体验段", NIGHT_DAY, 12)])
    service = LocalProofService()
    trust = {"assertion": service.public}
    desk = TicketDesk("night-desk", program, trust)
    issuer = LocalCredentialIssuer()
    clock = FixedClock(at(18, 40))
    view = TicketView(PROGRAM_ID, program.fingerprint(), 0, NIGHT_DAY, 12)
    main_gate = DoorTerminal("gate-night-main", view, desk.public, trust, clock=clock)
    relief_gate = DoorTerminal("gate-night-relief", view, desk.public, trust, clock=clock)

    tickets: dict[str, IssuedTicket] = {}
    refs: dict[str, TicketRef] = {}
    for spec in CAST:  # sale order fixes the original ticket numbers T000001..T000008
        wallet = Wallet(issuer.mint(spec.dob), "assertion")
        wallet.prefetch_assertion(service, PROGRAM_ID, NIGHT_DAY, 12)
        proof = wallet.eligibility_for(program, 0, service=service)
        sale = desk.sell({0: proof})
        tickets[spec.key] = IssuedTicket(sale, wallet.binding_key(PROGRAM_ID), {0: proof})
        refs[spec.key] = TicketRef(sale.ticket_id, 0)

    ledger = build_ledger(refs)

    def scan(key: str, moment: datetime, terminal: DoorTerminal, kind: str) -> dict:
        clock.set(moment)
        ticket = tickets[key]
        nonce = f"{kind}-{key}-{moment.strftime('%H%M')}"
        presentation = ticket.present(0, nonce)
        result = (terminal.admit(presentation, nonce)
                  if kind == "entry" else terminal.depart(presentation, nonce))
        assert result["accepted"], f"{key} {kind} at {moment:%H:%M} rejected: {result}"
        return result

    # -- Before the door swap: four entries on the original gate ------------ #
    scan("lin", at(18, 48), main_gate, "entry")
    scan("zhou", at(18, 50), main_gate, "entry")
    scan("zhou", at(19, 0), main_gate, "exit")   # early leaver, exit still on old gate
    scan("chen", at(19, 12), main_gate, "entry")
    scan("wu", at(19, 40), main_gate, "entry")

    # -- The shift handover: the shipped handover procedure ----------------- #
    clock.set(at(20, 0))
    main_history = main_gate.history()
    relief_gate.seed_history(main_history)
    relief_history_after_seed = relief_gate.history()
    main_entry_keys = [
        (r["ticket_id"], r["index"]) for r in main_history
        if r["accepted"] and r["kind"] == "entry"
    ]
    relief_entry_keys = [
        (r["ticket_id"], r["index"]) for r in relief_history_after_seed
        if r["accepted"] and r["kind"] == "entry"
    ]
    handover = {
        "main_records": len(main_history),
        "relief_records_after_seed": len(relief_history_after_seed),
        "main_admitted": main_gate.admitted_count(),
        "relief_admitted": relief_gate.admitted_count(),
        "relief_inside": relief_gate.inside_count(),
        "original_entries_queryable_at_relief": all(k in relief_entry_keys for k in main_entry_keys),
        "main_entry_keys": main_entry_keys,
    }
    assert handover["relief_admitted"] == 4, handover
    assert handover["relief_inside"] == 3, handover  # lin/chen/wu still inside
    assert handover["original_entries_queryable_at_relief"], handover

    # -- After the swap: scans on the relief gate -------------------------- #
    scan("sun", at(20, 5), relief_gate, "entry")
    scan("he", at(21, 8), relief_gate, "entry")
    scan("qian", at(21, 15), relief_gate, "entry")
    scan("chen", at(21, 25), relief_gate, "exit")   # seeded entry -> exit at relief
    scan("wu", at(21, 50), relief_gate, "exit")
    scan("sun", at(22, 5), relief_gate, "exit")
    scan("lin", at(22, 12), relief_gate, "exit")
    scan("qian", at(22, 20), relief_gate, "exit")
    scan("he", at(22, 30), relief_gate, "exit")

    relief_history = relief_gate.history()
    presences = presences_from_history(
        "gate-night-relief", relief_history, cutoff=at(22, 30))
    assert {p.ref.label for p in presences} == {refs[k].label for k in
                                                 ("lin", "zhou", "chen", "wu", "sun", "he", "qian")}

    # -- The two device records (materials post's independent facts) ------- #
    record_d1 = DeviceRecord(
        record_id="DEV-SHIFT1-2205", batch_id=BATCH_ID, recorded_at=at(22, 5),
        spans=[
            ServiceSpan("S-D1-AV01", AREA, at(18, 48), at(19, 2),
                        "DEV-SHIFT1", event_id="EV-AV01"),
            ServiceSpan("S-D1-AV02", AREA, at(19, 5), at(21, 0),
                        "DEV-SHIFT1", event_id="EV-AV02"),
            ServiceSpan("S-D1-AV03", AREA, at(19, 20), at(21, 0),
                        "DEV-SHIFT1", event_id="EV-AV03"),
        ],
    )
    record_d2 = DeviceRecord(
        record_id="DEV-SHIFT2-2240", batch_id=BATCH_ID, recorded_at=T_MERGE,
        spans=[
            ServiceSpan("S-D2-AV04", AREA, at(21, 0), at(22, 0),
                        "DEV-SHIFT2", event_id="EV-AV04"),
            ServiceSpan("S-D2-AV05", AREA, at(21, 10), at(21, 55),
                        "DEV-SHIFT2", event_id="EV-AV05"),
        ],
        corrections=[Correction(
            "EV-AV01", "exclude",
            "两班记录合并核对：AV-01 18:48-19:02 为员工开机演示，非观众使用时段")],
    )
    fact_first = merge_device_records(BATCH_ID, [record_d1])
    fact_merged = merge_device_records(BATCH_ID, [record_d1, record_d2])
    assert tuple(f.span_id for f in fact_merged.spans) == (
        "S-D1-AV02", "S-D1-AV03", "S-D2-AV04", "S-D2-AV05")
    assert fact_merged.excluded_event_ids == ("EV-AV01",)

    return NightWorld(
        program=program, desk=desk, service=service, trust=trust, clock=clock, view=view,
        main_gate=main_gate, relief_gate=relief_gate, tickets=tickets, refs=refs,
        ledger=ledger, presences=presences, main_history=main_history,
        relief_history=relief_history, handover=handover, record_d1=record_d1,
        record_d2=record_d2, fact_first=fact_first, fact_merged=fact_merged,
        guard=DoorGuard("gate-guard-night"),
    )


# --------------------------------------------------------------------------- #
# Strategy A: early lawful delivery, then one narrowed supplement round
# --------------------------------------------------------------------------- #


@dataclass
class StrategyRun:
    world: NightWorld
    box: SimulatedNoticeBox
    post: MaterialsNoticePost
    scope0: Any
    plan0: NoticePlan
    outcomes0: dict[str, Any]
    lin_confirmation: AudienceConfirmation
    lin_snapshot: dict[str, Any]
    scope1: Any
    plan1: NoticePlan
    sets: dict[str, set[str]]
    retraction: dict[str, Any]
    he_outcome: Any
    audits: dict[str, dict[str, Any]]
    final_obligations: list[str]
    rows: list[dict[str, Any]]


def _key_by_label(world: NightWorld) -> dict[str, str]:
    return {world.refs[k].label: k for k in CAST_KEYS}


def run_strategy_a(world: NightWorld | None = None) -> StrategyRun:
    world = world or build_night_world()
    box = SimulatedNoticeBox("sim-notice-box-night")
    post = MaterialsNoticePost("materials-notice-post")
    key_by_label = _key_by_label(world)

    # -- Round 0 (22:20): only DEV-SHIFT1 known ---------------------------- #
    scope0 = world.guard.build_scope(
        world.presences, world.fact_first.windows(), generated_at=T_FIRST,
        batch_id=BATCH_ID, source_record_count=len(world.relief_history),
        terminal_ids=("gate-night-main", "gate-night-relief"))
    plan0 = post.plan(scope0, world.ledger, world.fact_first.spans_by_id(), now=T_FIRST)
    outcomes_list = post.dispatch(plan0, box, T_FIRST)
    outcomes0 = {key_by_label[o.decision.label]: o for o in outcomes_list}

    expected_first = {world.refs[k].label for k in ("lin", "zhou", "chen", "wu", "sun")}
    assert set(outcomes0) == {"lin", "zhou", "chen", "wu", "sun"}, sorted(outcomes0)
    assert {o.decision.label for o in outcomes_list} == expected_first
    for o in outcomes_list:
        assert o.receipt is not None and o.receipt.status == "delivered"

    # -- The one responder already in the field: Lin retrieved her device ---- #
    lin_msg = outcomes0["lin"].message
    lin_conf = box.record_confirmation(
        lin_msg.ref_label, lin_msg.message_id, "已取回设备", T_LIN_REPLY,
        disposition="device_retrieved")
    lin_snapshot = {
        "conf_id": lin_conf.conf_id,
        "response": lin_conf.response,
        "disposition": lin_conf.disposition,
        "received_at": lin_conf.received_at,
        "record_hash": lin_conf.record_hash,
        "message_id": lin_msg.message_id,
        "message_record_hash": lin_msg.record_hash,
        "asdict": asdict(lin_conf),
    }

    # -- 22:40 the two device records merge --------------------------------- #
    scope1 = world.guard.build_scope(
        world.presences, world.fact_merged.windows(), generated_at=T_MERGE,
        batch_id=BATCH_ID, source_record_count=len(world.relief_history),
        terminal_ids=("gate-night-main", "gate-night-relief"))
    plan1 = post.plan(scope1, world.ledger, world.fact_merged.spans_by_id(), now=T_MERGE)
    send0 = {o.decision.label for o in outcomes_list}
    send1 = {d.label for d in plan1.sendable}
    sets = {
        "first_notified": send0,
        "merged_lawful": send1,
        "removed_by_merge": send0 - send1,     # Zhou: correction shrinks scope
        "added_by_merge": send1 - send0,      # He: late service segment
        "kept": send0 & send1,
        "time_matched_but_unconsented": {m.ref.label for m in scope1.matches} - send1
        - send0,
    }
    assert sets["removed_by_merge"] == {world.refs["zhou"].label}, sets
    assert sets["added_by_merge"] == {world.refs["he"].label}, sets
    assert sets["kept"] == {world.refs[k].label for k in ("lin", "chen", "wu", "sun")}

    # -- The single supplementary round (22:45): only deltas --------------- #
    # (a) narrow: retract Zhou's earlier recall notice.
    zhou_original = outcomes0["zhou"].message
    rt_msg, rt_rcpt, wd = post.retract_notice(
        box, zhou_original,
        reason="合并 DEV-SHIFT2 后，EV-AV01 被更正为员工演示而非观众使用；"
               "周晴在馆 18:50-19:00 与真实服务窗 19:05-22:00 不重叠",
        now=T_SUPPLEMENT)
    assert rt_rcpt.status == "delivered"

    # (b) expand: one new notice to He Jun.
    he_decision = plan1.decision_for(world.refs["he"])
    assert he_decision is not None and he_decision.action == "send"
    he_plan = NoticePlan(BATCH_ID, T_SUPPLEMENT, scope1, [he_decision])
    he_outcomes = post.dispatch(he_plan, box, T_SUPPLEMENT)
    assert len(he_outcomes) == 1 and he_outcomes[0].receipt.status == "delivered"
    he_outcome = he_outcomes[0]

    # -- Invariants: minimal contact counts and immutable responder state --- #
    assert box.verify_chain()
    counts = {k: len([m for mid in box.order for m in [box.messages[mid]]
                      if m.ref_label == world.refs[k].label]) for k in CAST_KEYS}
    assert counts == {
        "lin": 1, "zhou": 2, "chen": 1, "wu": 1, "sun": 1,
        "zheng": 0, "he": 1, "qian": 0,
    }, counts
    lin_conf_after = box.confirmations_for_ref(world.refs["lin"].label)
    assert len(lin_conf_after) == 1
    assert asdict(lin_conf_after[0]) == lin_snapshot["asdict"]
    assert box.messages[lin_msg.message_id].record_hash == lin_snapshot["message_record_hash"]

    # -- Verify delivery + confirmation by the original number -------------- #
    audits = {}
    for k in ("lin", "zhou", "chen", "wu", "sun", "he"):
        audits[k] = box.audit_ref(world.refs[k].label, post.public)
        assert audits[k]["ok"], (k, [c for c in audits[k]["checks"] if not c["ok"]])

    # -- Current-state obligations: who still owes a notice? ---------------- #
    final_obligations: list[str] = []
    for d in plan1.sendable:
        msgs = [box.messages[mid] for mid in box.order
                if box.messages[mid].ref_label == d.label and box.messages[mid].kind == "recall"]
        latest_status = box.latest_delivery_status(msgs[-1].message_id) if msgs else None
        responded = bool(box.confirmations_for_ref(d.label))
        if not responded and latest_status not in ("delivered",):
            final_obligations.append(d.label)
    assert final_obligations == [], final_obligations

    rows = build_report_rows(world, box, post, run_state={
        "plan0": plan0, "plan1": plan1, "outcomes0": outcomes0,
        "lin_conf": lin_conf, "retraction": (rt_msg, rt_rcpt, wd),
        "he_outcome": he_outcome, "sets": sets,
    })
    return StrategyRun(world=world, box=box, post=post, scope0=scope0, plan0=plan0,
                       outcomes0=outcomes0, lin_confirmation=lin_conf,
                       lin_snapshot=lin_snapshot, scope1=scope1, plan1=plan1,
                       sets=sets,
                       retraction={"message": rt_msg, "receipt": rt_rcpt, "withdrawal": wd},
                       he_outcome=he_outcome, audits=audits,
                       final_obligations=final_obligations, rows=rows)


def build_report_rows(world: NightWorld, box: SimulatedNoticeBox, post: MaterialsNoticePost,
                      run_state: dict[str, Any]) -> list[dict[str, Any]]:
    specs = {c.key: c for c in CAST}
    rows: list[dict[str, Any]] = []
    for key in CAST_KEYS:
        spec = specs[key]
        ref = world.refs[key]
        presence = next((p for p in world.presences if p.ref == ref), None)
        if presence is not None:
            entry_gate = presence.terminal_id.replace("gate-night-", "")
            exit_gate = (presence.exit_terminal_id or presence.terminal_id).replace(
                "gate-night-", "")
            attendance = (f"{presence.entered_at:%H:%M}–"
                          f"{(presence.exited_at or presence.entered_at):%H:%M} "
                          f"{entry_gate}→{exit_gate}")
        else:
            attendance = "无 accepted 检票记录（仅售出）"

        d0 = run_state["plan0"].decision_for(ref)
        d1 = run_state["plan1"].decision_for(ref)
        first_action = "未进入首轮范围"
        if d0 is not None:
            first_action = "首轮已投递" if d0.action == "send" else f"首轮跳过：{d0.reason}"

        supplement = "无需动作"
        if key == "zhou":
            supplement = "补轮：撤回原通知（更正缩限）"
        elif key == "he":
            supplement = "补轮：新投递撤回通知（晚到记录新增）"
        elif key == "lin":
            supplement = "不重发；已响应状态原样可核"
        elif key in ("chen", "wu", "sun"):
            supplement = "已在首轮合法送达，补轮不重复"
        elif key == "zheng":
            supplement = "永不加入（无真实到场）"
        elif key == "qian":
            supplement = "永不投递（无授权）"

        rep = box.report(ref.label)
        states = []
        for m in rep["messages"]:
            tag = "撤回更正" if m["kind"] == "retraction" else "器材撤回"
            dlv = [d["status"] for d in rep["deliveries"] if d["message_id"] == m["message_id"]]
            states.append(f"{tag} {m['message_id']} [{','.join(dlv) or '未送达'}]")
        for c in rep["confirmations"]:
            states.append(f"观众确认 {c['conf_id']}：{c['response']}")
        box_state = "；".join(states) if states else "通知箱无记录"

        verdict = {
            "lin": "仍应获知：已获知并确认取回，闭环",
            "chen": "仍应获知：已合法送达并可按原编号核验",
            "wu": "仍应获知：已合法送达（跨换门记录完整）",
            "sun": "仍应获知：已合法送达",
            "he": "仍应获知：补轮已送达，范围闭合",
            "zhou": "不再应获知：合并更正后不在真实服务时段，原通知已撤回",
            "zheng": "不应获知：售出票号不等于到场",
            "qian": "时段相符但依法不应投递：缺事先授权",
        }[key]

        rows.append({
            "key": key, "name": spec.name, "ref": ref.label,
            "attendance": attendance,
            "window0": "是" if d0 is not None and d0.in_scope else "否",
            "consent": "已同意+渠道" if spec.opted_in and spec.channel else "未授权",
            "first": first_action, "merged": ("在合并范围" if d1 is not None and d1.in_scope
                                               else "不在合并范围"),
            "supplement": supplement, "box": box_state, "verdict": verdict,
        })
    return rows


# --------------------------------------------------------------------------- #
# Sensitivity 1: change ONLY the legal attendance/service window
# --------------------------------------------------------------------------- #


def run_window_sensitivity(world: NightWorld) -> dict[str, Any]:
    post = MaterialsNoticePost("materials-notice-post-window")

    def send_keys(windows: list[ServiceWindow], spans_by_id: dict[str, ServiceSpan] | None = None
                   ) -> set[str]:
        scope = world.guard.build_scope(
            world.presences, windows, generated_at=T_MERGE, batch_id=BATCH_ID)
        labels = {d.label for d in post.plan(scope, world.ledger, spans_by_id).sendable}
        key_by_label = _key_by_label(world)
        return {key_by_label[l] for l in labels}

    variants: dict[str, set[str]] = {}
    variants["W_D1_first_record"] = send_keys(world.fact_first.windows(),
                                              world.fact_first.spans_by_id())
    variants["W_MERGED_two_records"] = send_keys(world.fact_merged.windows(),
                                                 world.fact_merged.spans_by_id())
    variants["W_LATE_2100_2200"] = send_keys([ServiceWindow("W-LATE", at(21, 0), at(22, 0))])
    variants["W_MID_2030_2050"] = send_keys([ServiceWindow("W-MID", at(20, 30), at(20, 50))])
    variants["W_EARLY_1840_1855"] = send_keys([ServiceWindow("W-EARLY", at(18, 40), at(18, 55))])
    variants["W_EMPTY"] = send_keys([])

    assert variants["W_D1_first_record"] == {"lin", "zhou", "chen", "wu", "sun"}, variants
    assert variants["W_MERGED_two_records"] == {"lin", "chen", "wu", "sun", "he"}, variants
    assert variants["W_LATE_2100_2200"] == {"lin", "chen", "wu", "sun", "he"}, variants
    assert variants["W_MID_2030_2050"] == {"lin", "chen", "wu", "sun"}, variants
    assert variants["W_EARLY_1840_1855"] == {"lin", "zhou"}, variants
    assert variants["W_EMPTY"] == set(), variants

    headline_delta = {
        "removed_when_window_corrected":
            variants["W_D1_first_record"] - variants["W_MERGED_two_records"],
        "added_when_late_segment_merged":
            variants["W_MERGED_two_records"] - variants["W_D1_first_record"],
    }
    assert headline_delta["removed_when_window_corrected"] == {"zhou"}
    assert headline_delta["added_when_late_segment_merged"] == {"he"}
    return {"variants": variants, "headline_delta": headline_delta}


# --------------------------------------------------------------------------- #
# Sensitivity 2: fixed window + revoke one channel -> retry deliverable only
# --------------------------------------------------------------------------- #


@dataclass
class RetryArm:
    label: str
    revoked: bool
    box: SimulatedNoticeBox
    post: MaterialsNoticePost
    retry_decisions: list[NoticeDecision]
    retry_receipts: list[Any]
    retried_keys: set[str]
    blocked_keys: set[str]
    still_should_notify: list[str]
    audits_ok: dict[str, bool]


def _run_retry_arm(world: NightWorld, ledger: ConsentLedger, *, revoke_wu: bool,
                   arm_label: str) -> RetryArm:
    box = SimulatedNoticeBox(f"sim-notice-box-{arm_label}")
    post = MaterialsNoticePost(f"materials-post-{arm_label}")
    key_by_label = _key_by_label(world)
    scope = world.guard.build_scope(
        world.presences, world.fact_merged.windows(), generated_at=T_RETRY,
        batch_id=BATCH_ID)
    plan = post.plan(scope, ledger, world.fact_merged.spans_by_id(), now=T_RETRY)

    # First pass: Chen and Wu hit a transient carrier failure; the rest deliver.
    fail_labels = {world.refs["chen"].label, world.refs["wu"].label}

    def flaky_transport(msg: Any) -> str:
        return "temporary_failure" if msg.ref_label in fail_labels else "delivered"

    post.dispatch(plan, box, T_RETRY, transport=flaky_transport)

    if revoke_wu:
        revoked = ledger.revoke_channel(world.refs["wu"], "app", at(22, 50),
                                        reason="吴凯在通知重试前撤销了 app 渠道选择")
        assert revoked is not None

    retry_decisions = post.plan_retries(box, plan, ledger)
    send_now = [d for d in retry_decisions if d.action == "send"]
    retry_receipts = post.execute_retries(box, send_now, T_RETRY)

    retried_labels = {d.label for d in send_now}
    blocked = {d.label for d in retry_decisions if d.action == "skip"}
    retried_keys = {key_by_label[l] for l in retried_labels}
    blocked_keys = {key_by_label[l] for l in blocked}

    # Who remains legally owed but not currently delivered/responded?
    still: list[str] = []
    for d in plan.sendable:
        msgs = [box.messages[mid] for mid in box.order
                if box.messages[mid].ref_label == d.label and box.messages[mid].kind == "recall"]
        status = box.latest_delivery_status(msgs[-1].message_id) if msgs else None
        if status != "delivered" and not box.confirmations_for_ref(d.label):
            still.append(key_by_label[d.label])

    audits_ok = {}
    for k in CAST_KEYS:
        if box.messages and any(m.ref_label == world.refs[k].label for m in box.messages.values()):
            audits_ok[k] = box.audit_ref(world.refs[k].label, post.public)["ok"]

    return RetryArm(arm_label, revoke_wu, box, post, retry_decisions, retry_receipts,
                   retried_keys, blocked_keys, still, audits_ok)


def run_channel_revocation(world: NightWorld | None = None) -> dict[str, Any]:
    world = world or build_night_world()

    # Arm A: the required case -- Wu revokes his only channel before the retry.
    arm_revoke = _run_retry_arm(world, world.ledger, revoke_wu=True, arm_label="revoke")
    assert arm_revoke.retried_keys == {"chen"}, arm_revoke.retried_keys
    assert arm_revoke.blocked_keys == {"wu"}, arm_revoke.blocked_keys
    assert arm_revoke.still_should_notify == ["wu"], arm_revoke.still_should_notify
    wu_receipts = arm_revoke.box.receipts_for_ref(world.refs["wu"].label)
    assert len(wu_receipts) == 1 and wu_receipts[0].status == "temporary_failure"
    chen_receipts = arm_revoke.box.receipts_for_ref(world.refs["chen"].label)
    assert len(chen_receipts) == 2 and chen_receipts[-1].status == "delivered"
    assert all(arm_revoke.audits_ok.values())

    # Arm B: control with the identical fixed window and no revocation.  Use a
    # fresh ledger holding the same original refs and all channels active.
    control_ledger = ConsentLedger()
    for spec in CAST:
        ref = world.refs[spec.key]
        if spec.channel is not None and spec.opted_in:
            cid, code = spec.channel
            control_ledger.add(Authorization(ref, True, [Channel(cid, code, True)]))
        else:
            control_ledger.add(Authorization(ref, False, []))
    arm_ok = _run_retry_arm(world, control_ledger, revoke_wu=False, arm_label="intact")
    assert arm_ok.retried_keys == {"chen", "wu"}, arm_ok.retried_keys
    assert arm_ok.blocked_keys == set()
    assert arm_ok.still_should_notify == [], arm_ok.still_should_notify

    return {"revoke_arm": arm_revoke, "intact_arm": arm_ok}


# --------------------------------------------------------------------------- #
# Console report
# --------------------------------------------------------------------------- #


def _line(char: str = "=", n: int = 78) -> str:
    return char * n


def print_strategy_report(run: StrategyRun) -> None:
    w = run.world
    print(_line())
    print("夜场换门后的器材撤回通知 · 策略 A（先合法投递，再按合并补据缩限，一轮补通知）")
    print(f"批次 {BATCH_ID}｜服务区域 {AREA}｜场次 {PROGRAM_ID}（{NIGHT_DAY} 夜场，12+）")
    print(_line())
    h = w.handover
    print("【0】原门 → 替补门交班（随仓交班例 known_issues/history.py 已先修复）")
    print(f"  原门扫描记录 {h['main_records']} 条；种子载入后替补门历史 "
          f"{h['relief_records_after_seed']} 条")
    print(f"  占座恢复：原门 {h['main_admitted']} / 替补门 {h['relief_admitted']}；"
          f"替补门在馆 {h['relief_inside']}（林岚/陈默/吴凯）")
    print(f"  原门 accepted 入场在替补门 history() 全部可查："
          f"{h['original_entries_queryable_at_relief']}")
    print()
    print("【1】22:20 仅凭第一份设备记录 DEV-SHIFT1（含后被更正的 EV-AV01 演示段）首轮投递")
    for k, o in run.outcomes0.items():
        name = next(c.name for c in CAST if c.key == k)
        print(f"  {w.refs[k].label}  {name:<3} "
              f"→ {o.message.message_id} [{o.message.channel}/{o.message.contact_code}] "
              f"送达={o.receipt.status}")
    print(f"  22:31 林岚({w.refs['lin'].label}) 经原编号 {run.lin_confirmation.message_id} "
          f"回应：『{run.lin_confirmation.response}』({run.lin_confirmation.conf_id})")
    print()
    print("【2】22:40 两份设备记录合并：排除 EV-AV01，补入 21:00-22:00 晚段")
    delta = run.sets
    print(f"  首轮告知集：{sorted(k for k in _keys_for_labels(w, delta['first_notified']))}")
    print(f"  合并后合法集：{sorted(k for k in _keys_for_labels(w, delta['merged_lawful']))}")
    print(f"  缩限移除：{sorted(_keys_for_labels(w, delta['removed_by_merge']))} "
          f"（周晴 18:50-19:00 不重叠真实窗 19:05-22:00）")
    print(f"  补据新增：{sorted(_keys_for_labels(w, delta['added_by_merge']))} "
          f"（何军 21:08-22:30 落入晚段 21:00-22:00）")
    print()
    print("【3】22:45 唯一一轮补通知（只跑增量）")
    rt = run.retraction
    print(f"  撤回周晴原通知 {rt['message'].retracts} → 更正撤回 {rt['message'].message_id} "
          f"[送达={rt['receipt'].status}]；撤回记录 {rt['withdrawal'].withdrawal_id}")
    ho = run.he_outcome
    print(f"  向何军新投递 {ho.message.message_id} [{ho.message.channel}] "
          f"[送达={ho.receipt.status}]")
    print("  林岚/陈默/吴凯/孙悦首轮已告知且仍在合法范围 → 补轮不重复发送")
    print()
    print("【4】按原编号核送达与确认（签名 + 哈希链）")
    for k in ("lin", "chen", "zhou", "wu", "sun", "he"):
        a = run.audits[k]
        failed = [c["check"] for c in a["checks"] if not c["ok"]]
        print(f"  {w.refs[k].label} {next(c.name for c in CAST if c.key == k):<3} "
              f"audit_ok={a['ok']}" + (f" 失败项={failed}" if failed else ""))
    print(f"  通知箱哈希链完整：{run.box.verify_chain()}")
    snap = run.lin_snapshot
    after = run.box.confirmations_for_ref(w.refs["lin"].label)[0]
    print(f"  林岚回应原样可核：{after.conf_id} 内容『{after.response}』"
          f" 哈希不变={after.record_hash == snap['record_hash']}；"
          f"原通知哈希不变={run.box.messages[snap['message_id']].record_hash == snap['message_record_hash']}")
    print()
    print("【5】逐人结论（谁还应收到自己那段场次的器材撤回通知）")
    for row in run.rows:
        print(f"  {row['ref']} {row['name']}｜检票 {row['attendance']}｜"
              f"授权:{row['consent']}｜首轮:{row['first']}｜合并:{row['merged']}")
        print(f"      补轮:{row['supplement']}")
        print(f"      箱态:{row['box']}")
        print(f"      结论:{row['verdict']}")
    print()
    print(f"  本轮结束后仍欠通知的合法观众：{run.final_obligations or '无（合法范围已全部闭合）'}")


def _keys_for_labels(world: NightWorld, labels: set[str]) -> set[str]:
    kbl = _key_by_label(world)
    return {kbl[l] for l in labels}


def print_window_report(sens: dict[str, Any]) -> None:
    print(_line())
    print("对照实验 A：只换『合法到场/实际服务时段』，其余事实（检票、授权、渠道）完全不变")
    print(_line())
    name_cn = {
        "W_D1_first_record": "D1 首份记录窗（18:48-21:00，含 EV-AV01）",
        "W_MERGED_two_records": "两记录合并窗（19:05-22:00，已更正）",
        "W_LATE_2100_2200": "仅晚段 21:00-22:00",
        "W_MID_2030_2050": "仅中段 20:30-20:50",
        "W_EARLY_1840_1855": "仅早段 18:40-18:55",
        "W_EMPTY": "空窗",
    }
    for name, keys in sens["variants"].items():
        print(f"  {name_cn[name]:<34} → 应获知 {sorted(keys)}")
    d = sens["headline_delta"]
    print(f"  时段更正导致移出：{sorted(d['removed_when_window_corrected'])}；"
          f"晚段合并导致移入：{sorted(d['added_when_late_segment_merged'])}")


def print_retry_report(rev: dict[str, Any]) -> None:
    print(_line())
    print("对照实验 B：固定合并时段，撤销吴凯一人的渠道选择，只重试可依法送达的部分")
    print(_line())
    for arm in (rev["revoke_arm"], rev["intact_arm"]):
        title = "撤渠道臂（吴凯 app 已撤销）" if arm.revoked else "对照臂（渠道全部有效）"
        print(f"  [{title}]")
        for d in arm.retry_decisions:
            print(f"    重试判定 {d.label}: action={d.action} reason={d.reason}")
        print(f"    实际重试送达：{sorted(arm.retried_keys)}；被阻断：{sorted(arm.blocked_keys)}；"
              f"仍应得到通知但当前不可达：{arm.still_should_notify}")
        print(f"    全部箱内记录按原编号审计 ok：{all(arm.audits_ok.values())}")


def run_all() -> dict[str, Any]:
    world = build_night_world()
    run = run_strategy_a(world)
    sens = run_window_sensitivity(world)
    rev = run_channel_revocation()
    return {"world": world, "run": run, "sensitivity": sens, "retry": rev}


def main() -> int:
    result = run_all()
    print_strategy_report(result["run"])
    print_window_report(result["sensitivity"])
    print_retry_report(result["retry"])
    print(_line())
    print("全部断言通过：交班历史修复、最小告知范围、合法送达闭环、窗口敏感性、")
    print("渠道撤销后仅重试可送达部分、已响应者状态原样可核、晚到记录在合法范围内更新。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
