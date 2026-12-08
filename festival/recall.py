"""Equipment-recall notifications after the night door change.

The task is a *minimal, lawful* notification problem.  A cinema pulls a batch of
synthetic audio-visual teaching aids that had already been in audience use, and
must tell exactly the viewers whose own session segment intersects the batch's
real service window -- never every sold ticket number.

The design keeps two posts with strictly separated facts, mirroring the rest of
the repository's "hand over the answer, not the input" rule:

* :class:`DoorGuard` owns the real ticket-check logs (entry/exit records from
  the original and relief terminals, including the repaired handover copy).  It
  turns those into a :class:`DoorScopeFact`: original ticket numbers plus the
  verified presence interval and its overlap with each *actual service time
  window*.  It never sees consent records or contact codes.
* :class:`MaterialsNoticePost` independently holds the batch's real service
  areas/device records, the audience authorization ledger and the usable contact
  channels.  It consumes the door's scope fact, applies the authorization and
  channel filters, and drives the :class:`SimulatedNoticeBox` -- really posting
  notices and retractions into the box, with delivery receipts and audience
  confirmations that are all checked against the *original ticket number*.

Everything is offline, deterministic and standard-library only.  Contact
codes are simulated strings of the form ``sim:<channel>:<token>``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Sequence

from . import crypto
from .crypto import DOMAIN, canonical_bytes, sha256

# --------------------------------------------------------------------------- #
# Time and original ticket identity
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Interval:
    """A half-open-ish time interval (endpoints compare with strict overlap)."""

    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        if self.end < self.start:
            raise ValueError(f"interval ends before it starts: {self.start} -> {self.end}")

    def overlaps(self, other: "Interval") -> bool:
        return self.start < other.end and other.start < self.end

    def intersection(self, other: "Interval") -> "Interval | None":
        lo = max(self.start, other.start)
        hi = min(self.end, other.end)
        return Interval(lo, hi) if lo < hi else None

    def contains(self, moment: datetime) -> bool:
        return self.start <= moment <= self.end

    def iso(self) -> dict[str, str]:
        return {"start": self.start.isoformat(), "end": self.end.isoformat()}


@dataclass(frozen=True)
class TicketRef:
    """The original ticket number used end-to-end (desk ticket id + stub index)."""

    ticket_id: str
    index: int = 0

    @property
    def label(self) -> str:
        return f"{self.ticket_id}#{self.index}"

    @classmethod
    def parse(cls, label: str) -> "TicketRef":
        ticket_id, _, idx = label.rpartition("#")
        if not ticket_id:
            raise ValueError(f"not an original ticket label: {label!r}")
        return cls(ticket_id, int(idx or "0"))


@dataclass(frozen=True)
class ServiceWindow:
    """A time projection of one actual equipment-service span.

    ``window_id`` lets the materials post join the door's time-only match back
    to its own area-tagged :class:`ServiceSpan`; the door never learns the area.
    """

    window_id: str
    start: datetime
    end: datetime

    def interval(self) -> Interval:
        return Interval(self.start, self.end)


@dataclass(frozen=True)
class Presence:
    """One accepted check-in's verified in-venue interval."""

    ref: TicketRef
    terminal_id: str
    entered_at: datetime
    exited_at: datetime | None = None  # None => still inside at the data cutoff
    exit_terminal_id: str | None = None  # terminal that recorded the accepted exit


def _parse_dt(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value:
        return datetime.fromisoformat(value)
    return None


def presences_from_history(terminal_id: str, records: Sequence[dict],
                           cutoff: datetime | None = None) -> list[Presence]:
    """Pair a terminal's ``history()`` scan records into presence intervals.

    Only *accepted* entry records count as real attendance; failed scans and
    mere sales never produce a :class:`Presence`.  An accepted exit closes the
    interval; an entry without a matching exit is closed at ``cutoff`` (the end
    of the data collection) so overlap testing stays total.  Terminal ids are
    taken from the records when present (so a seeded entry from the original
    gate keeps its origin even when read from the relief terminal's log).
    """
    entries: dict[tuple[str, int], dict] = {}
    exits: dict[tuple[str, int], tuple[datetime, str | None]] = {}
    for r in records:
        if not r.get("accepted") or r.get("ticket_id") is None or r.get("index") is None:
            continue
        key = (r["ticket_id"], int(r["index"]))
        at = _parse_dt(r.get("at"))
        term = r.get("terminal_id") or terminal_id
        if r.get("kind") == "entry":
            # First accepted entry wins; a replay is refused by the door anyway.
            entries.setdefault(key, {"at": at, "terminal_id": term})
        elif r.get("kind") == "exit" and at is not None:
            exits[key] = (at, term)

    presences: list[Presence] = []
    for key, entry in entries.items():
        entered = entry["at"]
        if entered is None:
            continue
        exit_info = exits.get(key)
        exited = exit_info[0] if exit_info else None
        exit_term = exit_info[1] if exit_info else None
        if exited is None and cutoff is not None:
            exited = cutoff
        presences.append(Presence(
            TicketRef(*key), entry["terminal_id"], entered, exited, exit_term))
    presences.sort(key=lambda p: p.entered_at)
    return presences


# --------------------------------------------------------------------------- #
# Door guard: the minimal time-based scope fact
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ScopeMatch:
    ref: TicketRef
    presence: Interval
    window_id: str
    overlap: Interval
    terminal_id: str


@dataclass
class DoorScopeFact:
    """What the door post hands to the notification post -- and nothing more."""

    guard_id: str
    batch_id: str | None
    generated_at: datetime
    windows: tuple[ServiceWindow, ...]
    matches: list[ScopeMatch]
    terminal_ids: tuple[str, ...]
    source_record_count: int

    @property
    def refs(self) -> list[TicketRef]:
        seen: dict[str, TicketRef] = {}
        for m in self.matches:
            seen.setdefault(m.ref.label, m.ref)
        return list(seen.values())

    @property
    def labels(self) -> list[str]:
        return [r.label for r in self.refs]

    def matches_for(self, ref: TicketRef) -> list[ScopeMatch]:
        return [m for m in self.matches if m.ref == ref]

    def to_dict(self) -> dict:
        return {
            "guard_id": self.guard_id,
            "batch_id": self.batch_id,
            "generated_at": self.generated_at.isoformat(),
            "windows": [
                {"window_id": w.window_id, **w.interval().iso()} for w in self.windows
            ],
            "terminal_ids": list(self.terminal_ids),
            "source_record_count": self.source_record_count,
            "matches": [
                {
                    "ref": m.ref.label,
                    "terminal_id": m.terminal_id,
                    "presence": m.presence.iso(),
                    "window_id": m.window_id,
                    "overlap": m.overlap.iso(),
                }
                for m in self.matches
            ],
            "scope_labels": self.labels,
        }


class DoorGuard:
    """Produces the minimal recipient range from real checks + service windows."""

    def __init__(self, guard_id: str = "gate-guard-night"):
        self.guard_id = guard_id

    def build_scope(
        self,
        presences: Sequence[Presence],
        windows: Sequence[ServiceWindow],
        *,
        generated_at: datetime,
        batch_id: str | None = None,
        source_record_count: int = 0,
        terminal_ids: Sequence[str] = (),
        cutoff: datetime | None = None,
    ) -> DoorScopeFact:
        matches: list[ScopeMatch] = []
        for p in presences:
            end = p.exited_at or cutoff
            if end is None:
                # Open-ended presence with no cutoff: use the latest window end.
                ends = [w.end for w in windows]
                end = max(ends) if ends else p.entered_at
            presence_iv = Interval(p.entered_at, end)
            for w in windows:
                overlap = presence_iv.intersection(w.interval())
                if overlap is not None:
                    matches.append(ScopeMatch(p.ref, presence_iv, w.window_id,
                                              overlap, p.terminal_id))
        # Stable, deduplicated ordering by original number then window.
        matches.sort(key=lambda m: (m.ref.label, m.window_id, m.overlap.start))
        return DoorScopeFact(
            guard_id=self.guard_id,
            batch_id=batch_id,
            generated_at=generated_at,
            windows=tuple(windows),
            matches=matches,
            terminal_ids=tuple(terminal_ids),
            source_record_count=source_record_count,
        )


# --------------------------------------------------------------------------- #
# Materials post facts: equipment service records, consent, channels
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ServiceSpan:
    """One evidenced actual service span of a batch in one service area."""

    span_id: str
    area: str
    start: datetime
    end: datetime
    source: str           # device record id / shift export provenance
    event_id: str | None = None  # raw device event this span was derived from

    def window(self) -> ServiceWindow:
        return ServiceWindow(self.span_id, self.start, self.end)


@dataclass(frozen=True)
class Correction:
    """A later device record correcting an earlier raw event."""

    event_id: str
    kind: str             # "exclude" (not audience service) | "shorten" | ...
    reason: str


@dataclass(frozen=True)
class DeviceRecord:
    record_id: str
    batch_id: str
    spans: list[ServiceSpan]
    corrections: list[Correction] = field(default_factory=list)
    recorded_at: datetime | None = None


@dataclass(frozen=True)
class EquipmentServiceFact:
    """The consolidated, correction-applied service fact the post acts on."""

    batch_id: str
    spans: list[ServiceSpan]
    merged_record_ids: tuple[str, ...]
    excluded_event_ids: tuple[str, ...]

    def windows(self) -> list[ServiceWindow]:
        return [s.window() for s in self.spans]

    def spans_by_id(self) -> dict[str, ServiceSpan]:
        return {s.span_id: s for s in self.spans}

    @property
    def areas(self) -> tuple[str, ...]:
        return tuple(sorted({s.area for s in self.spans}))


def merge_device_records(batch_id: str, records: Sequence[DeviceRecord]) -> EquipmentServiceFact:
    """Merge the two shift device records.

    The merge is evidence-preserving: spans named by an ``exclude`` correction
    (e.g. an early staff-demo checkout that the late reconciliation flags as
    *not* audience service) are dropped, while every still-valid span from both
    records is retained.  The same routine is used before and after the late
    record arrives, so the scope change is purely a fact change.
    """
    excluded = {
        c.event_id
        for r in records
        for c in r.corrections
        if c.kind == "exclude"
    }
    spans = [s for r in records for s in r.spans if s.event_id not in excluded]
    # De-duplicate identical span ids (same evidence merged twice).
    unique: dict[str, ServiceSpan] = {}
    for s in spans:
        unique.setdefault(s.span_id, s)
    spans_sorted = sorted(unique.values(), key=lambda s: (s.start, s.end, s.span_id))
    return EquipmentServiceFact(
        batch_id=batch_id,
        spans=spans_sorted,
        merged_record_ids=tuple(sorted({r.record_id for r in records})),
        excluded_event_ids=tuple(sorted(excluded)),
    )


@dataclass(frozen=True)
class Channel:
    """One usable contact channel with a *simulated* contact code."""

    channel_id: str       # "sms" | "app" | "email"
    code: str             # e.g. "sim:sms:zhouqing-2B91"
    active: bool = True


@dataclass
class Authorization:
    """An audience member's prior consent and the channels they keep open."""

    ref: TicketRef
    opted_in: bool
    channels: list[Channel] = field(default_factory=list)
    note: str = ""

    def active_channels(self) -> list[Channel]:
        return [c for c in self.channels if c.active]


class ConsentLedger:
    """Independent authorization + channel-choice store of the materials post."""

    def __init__(self) -> None:
        self._auth: dict[TicketRef, Authorization] = {}
        self._revocation_log: list[dict] = []

    def add(self, auth: Authorization) -> Authorization:
        self._auth[auth.ref] = auth
        return auth

    def get(self, ref: TicketRef) -> Authorization | None:
        return self._auth.get(ref)

    def revoke_channel(self, ref: TicketRef, channel_id: str, at: datetime,
                       reason: str = "viewer revoked channel choice") -> Channel | None:
        auth = self._auth.get(ref)
        if auth is None:
            return None
        for ch in auth.channels:
            if ch.channel_id == channel_id and ch.active:
                # Frozen channel -> replace the authorization with a deactivated
                # copy; the revocation itself is logged and never silently dropped.
                new_channels = [
                    Channel(c.channel_id, c.code, False) if c is ch else c
                    for c in auth.channels
                ]
                self._auth[ref] = Authorization(ref, auth.opted_in, new_channels, auth.note)
                self._revocation_log.append({
                    "ref": ref.label, "channel_id": channel_id, "at": at.isoformat(),
                    "reason": reason,
                })
                return ch
        return None

    def revocations(self) -> list[dict]:
        return list(self._revocation_log)


# --------------------------------------------------------------------------- #
# Simulated notice box: signed messages, delivery receipts, confirmations
# --------------------------------------------------------------------------- #


def _hash_object(obj: object) -> str:
    return sha256(canonical_bytes(obj)).hex()


@dataclass(frozen=True)
class NoticeMessage:
    """A notice or retraction actually posted into the simulated box."""

    message_id: str
    seq: int
    ref_label: str
    ticket_id: str
    index: int
    batch_id: str
    kind: str                 # "recall" | "retraction"
    channel: str
    contact_code: str
    title: str
    body: str
    body_hash: str
    created_at: str
    prev_hash: str
    record_hash: str
    sig: dict
    retracts: str | None = None
    retry_of: str | None = None
    attempt: int = 1

    def core(self) -> dict:
        """Fields covered by the content hash (chain link included)."""
        return {
            "message_id": self.message_id, "seq": self.seq, "ref_label": self.ref_label,
            "ticket_id": self.ticket_id, "index": self.index, "batch_id": self.batch_id,
            "kind": self.kind, "channel": self.channel, "contact_code": self.contact_code,
            "title": self.title, "body": self.body, "body_hash": self.body_hash,
            "created_at": self.created_at, "prev_hash": self.prev_hash,
            "retracts": self.retracts, "retry_of": self.retry_of, "attempt": self.attempt,
        }

    def signing_body(self) -> dict:
        body = self.core()
        body["record_hash"] = self.record_hash
        return body


@dataclass(frozen=True)
class DeliveryReceipt:
    receipt_id: str
    message_id: str
    ref_label: str
    channel: str
    status: str             # delivered | bounced | temporary_failure
    detail: str
    at: str
    attempt: int
    record_hash: str
    sig: dict | None = None


@dataclass(frozen=True)
class AudienceConfirmation:
    """An inbound audience response (e.g. '已取回设备'), stored append-only."""

    conf_id: str
    ref_label: str
    message_id: str
    response: str
    disposition: str
    received_at: str
    record_hash: str


@dataclass(frozen=True)
class WithdrawalRecord:
    withdrawal_id: str
    original_message_id: str
    retraction_message_id: str
    ref_label: str
    reason: str
    at: str


def simulated_transport(message: NoticeMessage) -> str:
    """Simulated carrier: well-formed ``sim:`` codes deliver; dead codes bounce."""
    code = message.contact_code
    if not code.startswith("sim:"):
        return "bounced"
    if any(marker in code for marker in ("dead", "revoked", "bad", "bounced")):
        return "bounced"
    return "delivered"


class SimulatedNoticeBox:
    """The simulated notification box.

    Messages form a hash chain and are signed by the posting post.  Delivery
    receipts are signed by the box; audience confirmations and withdrawal
    records are append-only hash records.  There is deliberately no update or
    delete API: a recorded confirmation stays byte-for-byte verifiable.
    """

    def __init__(self, box_id: str = "sim-notice-box"):
        self.box_id = box_id
        self.key = crypto.PrivateKey.generate()
        self.public = self.key.public
        self.messages: dict[str, NoticeMessage] = {}
        self.order: list[str] = []
        self.receipts: list[DeliveryReceipt] = []
        self.confirmations: list[AudienceConfirmation] = []
        self.withdrawals: list[WithdrawalRecord] = []
        self._msg_seq = 0
        self._receipt_seq = 0
        self._conf_seq = 0
        self._wd_seq = 0
        self._head_hash = ""

    # -- message chain --------------------------------------------------- #
    def head_hash(self) -> str:
        return self._head_hash

    def post_message(self, msg: NoticeMessage) -> NoticeMessage:
        if msg.message_id in self.messages:
            raise ValueError(f"duplicate message id {msg.message_id}")
        # Chain integrity is enforced at posting time.
        if msg.prev_hash != self._head_hash:
            raise ValueError("message prev_hash does not match box chain head")
        expected = _hash_object(msg.core())
        if expected != msg.record_hash:
            raise ValueError("message record_hash mismatch")
        self.messages[msg.message_id] = msg
        self.order.append(msg.message_id)
        self._head_hash = msg.record_hash
        self._msg_seq = max(self._msg_seq, msg.seq)
        return msg

    def record_delivery(self, message_id: str, status: str, at: datetime,
                        detail: str = "") -> DeliveryReceipt:
        msg = self.messages[message_id]
        self._receipt_seq += 1
        attempt = sum(1 for r in self.receipts if r.message_id == message_id) + 1
        receipt_id = f"RC-{self._receipt_seq:05d}"
        core = {
            "receipt_id": receipt_id, "message_id": message_id,
            "ref_label": msg.ref_label, "channel": msg.channel, "status": status,
            "detail": detail, "at": at.isoformat(), "attempt": attempt,
        }
        rhash = _hash_object(core)
        # The box signs its delivery receipt so the post/audience can verify
        # what the simulated carrier actually recorded.
        sig = self.key.sign(DOMAIN["notice_receipt"], {**core, "record_hash": rhash})
        receipt = DeliveryReceipt(**core, record_hash=rhash, sig=sig)
        self.receipts.append(receipt)
        return receipt

    def record_confirmation(self, ref_label: str, message_id: str, response: str,
                            at: datetime, disposition: str = "device_retrieved") -> AudienceConfirmation:
        msg = self.messages.get(message_id)
        if msg is None:
            raise KeyError(f"confirmation for unknown message {message_id}")
        if msg.ref_label != ref_label:
            raise ValueError(
                f"confirmation ref {ref_label!r} does not match message ref {msg.ref_label!r}"
            )
        self._conf_seq += 1
        conf_id = f"CF-{self._conf_seq:05d}"
        core = {
            "conf_id": conf_id, "ref_label": ref_label, "message_id": message_id,
            "response": response, "disposition": disposition, "received_at": at.isoformat(),
        }
        conf = AudienceConfirmation(**core, record_hash=_hash_object(core))
        self.confirmations.append(conf)
        return conf

    def record_withdrawal(self, original: NoticeMessage, retraction: NoticeMessage,
                          reason: str, at: datetime) -> WithdrawalRecord:
        self._wd_seq += 1
        wd = WithdrawalRecord(
            withdrawal_id=f"WD-{self._wd_seq:05d}",
            original_message_id=original.message_id,
            retraction_message_id=retraction.message_id,
            ref_label=original.ref_label,
            reason=reason,
            at=at.isoformat(),
        )
        self.withdrawals.append(wd)
        return wd

    # -- queries by original number ------------------------------------- #
    def receipts_for(self, message_id: str) -> list[DeliveryReceipt]:
        return [r for r in self.receipts if r.message_id == message_id]

    def receipts_for_ref(self, ref_label: str) -> list[DeliveryReceipt]:
        ids = {m.message_id for m in self.messages.values() if m.ref_label == ref_label}
        return [r for r in self.receipts if r.message_id in ids]

    def confirmations_for_ref(self, ref_label: str) -> list[AudienceConfirmation]:
        return [c for c in self.confirmations if c.ref_label == ref_label]

    def withdrawals_for_ref(self, ref_label: str) -> list[WithdrawalRecord]:
        return [w for w in self.withdrawals if w.ref_label == ref_label]

    def latest_delivery_status(self, message_id: str) -> str | None:
        rs = self.receipts_for(message_id)
        return rs[-1].status if rs else None

    def report(self, ref_label: str) -> dict:
        msgs = [self.messages[mid] for mid in self.order
                if self.messages[mid].ref_label == ref_label]
        return {
            "ref": ref_label,
            "messages": [
                {
                    "message_id": m.message_id, "kind": m.kind, "channel": m.channel,
                    "contact_code": m.contact_code, "title": m.title, "body": m.body,
                    "created_at": m.created_at, "retracts": m.retracts,
                    "retry_of": m.retry_of, "attempt": m.attempt,
                    "record_hash": m.record_hash,
                }
                for m in msgs
            ],
            "deliveries": [
                {"receipt_id": r.receipt_id, "message_id": r.message_id, "status": r.status,
                 "attempt": r.attempt, "at": r.at, "detail": r.detail}
                for r in self.receipts_for_ref(ref_label)
            ],
            "confirmations": [
                {"conf_id": c.conf_id, "message_id": c.message_id, "response": c.response,
                 "disposition": c.disposition, "received_at": c.received_at,
                 "record_hash": c.record_hash}
                for c in self.confirmations_for_ref(ref_label)
            ],
            "withdrawals": [
                {"withdrawal_id": w.withdrawal_id, "original_message_id": w.original_message_id,
                 "retraction_message_id": w.retraction_message_id, "reason": w.reason,
                 "at": w.at}
                for w in self.withdrawals_for_ref(ref_label)
            ],
        }

    # -- verification ---------------------------------------------------- #
    def verify_chain(self) -> bool:
        head = ""
        seq = 0
        for mid in self.order:
            m = self.messages[mid]
            seq += 1
            if m.seq != seq or m.prev_hash != head:
                return False
            if _hash_object(m.core()) != m.record_hash:
                return False
            head = m.record_hash
        return head == self._head_hash

    def audit_ref(self, ref_label: str, post_public: crypto.PublicKey,
                  domain: str = DOMAIN["recall_notice"]) -> dict:
        """Verify delivery and confirmation for one original ticket number."""
        checks: list[dict] = []

        def add(name: str, ok: bool, detail: str = "") -> None:
            checks.append({"check": name, "ok": bool(ok), "detail": detail})

        msgs = [self.messages[mid] for mid in self.order
                if self.messages[mid].ref_label == ref_label]
        add("has_message", len(msgs) > 0, f"{len(msgs)} message(s)")
        for m in msgs:
            add(f"hash:{m.message_id}", _hash_object(m.core()) == m.record_hash)
            dom = DOMAIN["recall_retraction"] if m.kind == "retraction" else domain
            add(f"signature:{m.message_id}",
                crypto.verify(post_public, dom, m.signing_body(), m.sig))
            for r in self.receipts_for(m.message_id):
                rcore = {k: getattr(r, k) for k in (
                    "receipt_id", "message_id", "ref_label", "channel", "status",
                    "detail", "at", "attempt")}
                add(f"receipt-hash:{r.receipt_id}", _hash_object(rcore) == r.record_hash)
                add(f"receipt-signature:{r.receipt_id}",
                    r.sig is not None and crypto.verify(
                        self.public, DOMAIN["notice_receipt"],
                        {**rcore, "record_hash": r.record_hash}, r.sig))
                add(f"receipt-ref:{r.receipt_id}", r.ref_label == ref_label == m.ref_label)
        for c in self.confirmations_for_ref(ref_label):
            linked = self.messages.get(c.message_id)
            add(f"confirmation-hash:{c.conf_id}", _hash_object(
                {"conf_id": c.conf_id, "ref_label": c.ref_label, "message_id": c.message_id,
                 "response": c.response, "disposition": c.disposition,
                 "received_at": c.received_at}) == c.record_hash)
            add(f"confirmation-links-original:{c.conf_id}",
                linked is not None and linked.ref_label == ref_label)
        for w in self.withdrawals_for_ref(ref_label):
            add(f"withdrawal-links:{w.withdrawal_id}",
                w.original_message_id in self.messages
                and w.retraction_message_id in self.messages)
        ok = all(c["ok"] for c in checks)
        return {"ref": ref_label, "ok": ok, "checks": checks, "report": self.report(ref_label)}


# --------------------------------------------------------------------------- #
# Materials notice post: plan + dispatch + retraction + retry
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class NoticeDecision:
    ref: TicketRef
    in_scope: bool
    action: str               # "send" | "skip"
    reason: str
    window_ids: tuple[str, ...] = ()
    areas: tuple[str, ...] = ()
    channel: Channel | None = None
    code: str | None = None

    @property
    def label(self) -> str:
        return self.ref.label


@dataclass
class NoticePlan:
    batch_id: str
    generated_at: datetime
    scope: DoorScopeFact
    decisions: list[NoticeDecision]

    @property
    def sendable(self) -> list[NoticeDecision]:
        return [d for d in self.decisions if d.action == "send"]

    @property
    def skipped(self) -> list[NoticeDecision]:
        return [d for d in self.decisions if d.action == "skip"]

    def decision_for(self, ref: TicketRef) -> NoticeDecision | None:
        return next((d for d in self.decisions if d.ref == ref), None)


@dataclass(frozen=True)
class DispatchOutcome:
    decision: NoticeDecision
    message: NoticeMessage
    receipt: DeliveryReceipt | None


class MaterialsNoticePost:
    """Holds equipment/authorization/channel facts and operates the box."""

    def __init__(self, post_id: str = "materials-notice-post",
                 key: crypto.PrivateKey | None = None):
        self.post_id = post_id
        self.key = key or crypto.PrivateKey.generate()
        self.public = self.key.public
        self._msg_seq = 0

    # -- planning -------------------------------------------------------- #
    def plan(self, scope: DoorScopeFact, ledger: ConsentLedger,
              spans_by_id: dict[str, ServiceSpan] | None = None,
              *, now: datetime | None = None) -> NoticePlan:
        spans_by_id = spans_by_id or {}
        # Collapse the door's per-window matches to one decision per original ref.
        by_ref: dict[TicketRef, list[ScopeMatch]] = {}
        for m in scope.matches:
            by_ref.setdefault(m.ref, []).append(m)

        decisions: list[NoticeDecision] = []
        for ref in scope.refs:  # scope.refs is already stable/unique
            matches = by_ref[ref]
            window_ids = tuple(sorted({m.window_id for m in matches}))
            areas = tuple(sorted({
                spans_by_id[w].area for w in window_ids if w in spans_by_id
            }))
            auth = ledger.get(ref)
            if auth is None:
                decisions.append(NoticeDecision(ref, True, "skip", "no authorization record",
                                                window_ids, areas))
                continue
            if not auth.opted_in:
                decisions.append(NoticeDecision(
                    ref, True, "skip", "audience did not consent to time-matched recall notices",
                    window_ids, areas))
                continue
            channels = auth.active_channels()
            if not channels:
                decisions.append(NoticeDecision(
                    ref, True, "skip",
                    "consent exists but no active contact channel (channel choice revoked)",
                    window_ids, areas))
                continue
            ch = channels[0]
            decisions.append(NoticeDecision(
                ref, True, "send", "lawfully reachable: scope overlap + consent + active channel",
                window_ids, areas, ch, ch.code))
        return NoticePlan(scope.batch_id or "unknown-batch", now or scope.generated_at,
                          scope, decisions)

    def lawful_labels(self, scope: DoorScopeFact, ledger: ConsentLedger) -> list[str]:
        """The minimal notified set: scope intersect consent intersect channel."""
        return [d.label for d in self.plan(scope, ledger).sendable]

    # -- message construction -------------------------------------------- #
    def _next_message_id(self, kind: str, now: datetime) -> str:
        self._msg_seq += 1
        tag = "RT" if kind == "retraction" else "NT"
        return f"{tag}-{now.strftime('%Y%m%d')}-{self._msg_seq:04d}"

    def issue_message(self, decision: NoticeDecision, box: SimulatedNoticeBox,
                      now: datetime, *, batch_id: str, kind: str = "recall",
                      title: str | None = None, body: str | None = None,
                      retracts: str | None = None, retry_of: str | None = None,
                      attempt: int = 1) -> NoticeMessage:
        if decision.channel is None or decision.code is None:
            raise ValueError(f"decision for {decision.label} has no usable channel")
        if kind == "recall":
            title = title or f"器材撤回通知（批次 {batch_id}）"
            body = body or (
                f"【模拟通知】您在 {decision.label} 对应场次的在馆时段与本批合成视听教具的"
                f"实际启用时段重叠；该批器材正临时撤回，请按现场指引交还/核对。"
            )
        else:
            title = title or "此前器材撤回通知的更正与撤回"
            body = body or (
                f"【模拟更正】经两班设备记录合并核对，您的在馆时段不在本批器材实际服务"
                f"时段内，此前发给您的撤回通知作废，请勿据此交还器材。"
            )
        body_hash = _hash_object({"title": title, "body": body, "kind": kind,
                                   "ref": decision.label, "batch": batch_id})
        message_id = self._next_message_id(kind, now)
        core = {
            "message_id": message_id, "seq": len(box.order) + 1,
            "ref_label": decision.label, "ticket_id": decision.ref.ticket_id,
            "index": decision.ref.index, "batch_id": batch_id,
            "kind": kind, "channel": decision.channel.channel_id,
            "contact_code": decision.code, "title": title, "body": body,
            "body_hash": body_hash, "created_at": now.isoformat(),
            "prev_hash": box.head_hash(), "retracts": retracts,
            "retry_of": retry_of, "attempt": attempt,
        }
        record_hash = _hash_object(core)
        envelope = {**core, "record_hash": record_hash}
        domain = DOMAIN["recall_retraction"] if kind == "retraction" else DOMAIN["recall_notice"]
        sig = self.key.sign(domain, envelope)
        return NoticeMessage(**core, record_hash=record_hash, sig=sig)

    # -- dispatch -------------------------------------------------------- #
    def dispatch(self, plan: NoticePlan, box: SimulatedNoticeBox, now: datetime,
                 transport: Callable[[NoticeMessage], str] | None = None
                 ) -> list[DispatchOutcome]:
        transport = transport or simulated_transport
        outcomes: list[DispatchOutcome] = []
        for d in plan.sendable:
            msg = self.issue_message(d, box, now, batch_id=plan.batch_id)
            box.post_message(msg)
            status = transport(msg)
            receipt = box.record_delivery(msg.message_id, status, now,
                                          detail="simulated carrier delivery")
            outcomes.append(DispatchOutcome(d, msg, receipt))
        return outcomes

    def retract_notice(self, box: SimulatedNoticeBox, original: NoticeMessage,
                       reason: str, now: datetime,
                       transport: Callable[[NoticeMessage], str] | None = None
                       ) -> tuple[NoticeMessage, DeliveryReceipt, WithdrawalRecord]:
        """Issue + send a retraction of one previously posted recall notice."""
        transport = transport or simulated_transport
        ref = TicketRef.parse(original.ref_label)
        channel = Channel(original.channel, original.contact_code, True)
        decision = NoticeDecision(ref, True, "send", f"retract {original.message_id}",
                                  (), (), channel, original.contact_code)
        msg = self.issue_message(
            decision, box, now, batch_id=original.batch_id, kind="retraction",
            body=f"【模拟更正】{reason} 您原编号 {original.ref_label} 收到的器材撤回通知"
                 f"（{original.message_id}）现予撤回，请勿按原通知行动。",
            retracts=original.message_id,
        )
        box.post_message(msg)
        status = transport(msg)
        receipt = box.record_delivery(msg.message_id, status, now,
                                      detail="simulated carrier retraction delivery")
        wd = box.record_withdrawal(original, msg, reason, now)
        return msg, receipt, wd

    # -- retry only the lawfully deliverable remainder ------------------- #
    def plan_retries(self, box: SimulatedNoticeBox, plan: NoticePlan,
                     ledger: ConsentLedger) -> list[NoticeDecision]:
        """Re-check authorization for messages whose latest delivery failed.

        The time scope is fixed by ``plan``; only the current channel choice is
        re-evaluated.  A viewer who revoked their channel drops out here and is
        never retried on the dead code.
        """
        retries: list[NoticeDecision] = []
        for d in plan.sendable:
            # Find the message this plan dispatched for the ref (the newest recall).
            msgs = [m for mid in box.order for m in [box.messages[mid]]
                    if m.ref_label == d.label and m.kind == "recall"]
            if not msgs:
                continue
            latest = msgs[-1]
            status = box.latest_delivery_status(latest.message_id)
            if status not in ("temporary_failure", "bounced"):
                continue
            auth = ledger.get(d.ref)
            if auth is None or not auth.opted_in:
                retries.append(NoticeDecision(d.ref, True, "skip",
                                              "consent no longer present"))
                continue
            channels = auth.active_channels()
            if not channels:
                retries.append(NoticeDecision(
                    d.ref, True, "skip",
                    f"retry blocked: channel choice revoked; last delivery status={status}"))
                continue
            ch = channels[0]
            retries.append(NoticeDecision(
                d.ref, True, "send",
                f"retry after {status} via active channel {ch.channel_id}",
                d.window_ids, d.areas, ch, ch.code))
        return retries

    def execute_retries(self, box: SimulatedNoticeBox,
                        retry_decisions: Sequence[NoticeDecision], now: datetime,
                        transport: Callable[[NoticeMessage], str] | None = None
                        ) -> list[DeliveryReceipt]:
        """Retry by adding a new delivery attempt to the SAME original message."""
        transport = transport or simulated_transport
        receipts: list[DeliveryReceipt] = []
        for d in retry_decisions:
            if d.action != "send" or d.channel is None:
                continue
            msgs = [box.messages[mid] for mid in box.order
                    if box.messages[mid].ref_label == d.label and box.messages[mid].kind == "recall"]
            if not msgs:
                continue
            target = msgs[-1]
            # A retry goes through the currently authorized code; if it differs
            # from the original message code we still record the attempt against
            # the original number/message.
            attempt_msg = NoticeMessage(
                message_id=target.message_id, seq=target.seq,
                ref_label=target.ref_label, ticket_id=target.ticket_id, index=target.index,
                batch_id=target.batch_id, kind=target.kind, channel=d.channel.channel_id,
                contact_code=d.code or target.contact_code, title=target.title,
                body=target.body, body_hash=target.body_hash, created_at=target.created_at,
                prev_hash=target.prev_hash, record_hash=target.record_hash, sig=target.sig,
                retracts=target.retracts, retry_of=target.retry_of,
                attempt=target.attempt + 1,
            )
            status = transport(attempt_msg)
            receipts.append(box.record_delivery(target.message_id, status, now,
                                                detail=f"retry attempt via {d.channel.channel_id}"))
        return receipts
