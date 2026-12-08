"""Commission-scoped audit of a relief terminal's handover.

The relief terminal answers the opening question -- *"can an outsider tell that
the next shift was taken over correctly?"* -- by handing on a signed
:meth:`DoorTerminal.handover` manifest.  A separate **audit service** then:

1. verifies the manifest against the terminal's public key and checks that it
   covers only that terminal's own screening;
2. checks the manifest against the **approved commission**: which terminal, which
   screening, how many operations may be sampled, and which operation kinds;
3. draws an actual sample with a published, re-derivable selection;
4. builds one signed review ("case") per sampled operation, ready for an
   independent verifier, together with the *minimum* evidence required;
5. keeps a dedupe set so an operation already delivered in one case can never be
   counted a second time as if it were a different accepted event.

Two commission modes mirror the two reviewing styles:

* ``"fragment"`` -- *甲*: accept the shift's own signed fragment and build a
  revisable local sample now.
* ``"continuous"`` -- *乙*: require the terminal's whole chain (all accepted
  operations, in order, with no gaps) before fixing a joint sample.

Because sampling a *fragment* can miss or later be contradicted by a *continuous*
record, a ``fragment`` sample is flagged ``provisional``; only a sample covering
the complete terminal chain is ``final``.  An operation already delivered in any
prior sample is marked ``duplicate`` if it shows up again.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from . import crypto
from .crypto import DOMAIN

_RECEIPT_DOMAIN = {"entry": DOMAIN["entry_receipt"], "exit": DOMAIN["exit_receipt"]}


# --------------------------------------------------------------------------- #
# The approved commission (what the outside reviewer is allowed to inspect)
# --------------------------------------------------------------------------- #
@dataclass
class AuditCommission:
    commission_id: str
    terminal_id: str
    program_id: str
    index: int
    allowed_kinds: tuple[str, ...]
    max_sample: int
    mode: str = "fragment"          # "fragment" (甲) | "continuous" (乙)
    key: crypto.PrivateKey = None   # type: ignore[assignment]

    def __post_init__(self):
        if self.mode not in ("fragment", "continuous"):
            raise ValueError("mode must be 'fragment' or 'continuous'")
        if self.key is None:                      # the approving authority's key
            self.key = crypto.PrivateKey.generate()

    @property
    def public(self) -> crypto.PublicKey:
        return self.key.public

    def body(self) -> dict:
        return {
            "commission_id": self.commission_id,
            "terminal_id": self.terminal_id,
            "program_id": self.program_id,
            "index": self.index,
            "allowed_kinds": list(self.allowed_kinds),
            "max_sample": self.max_sample,
            "mode": self.mode,
        }

    def signed(self) -> dict:
        out = self.body()
        out["sig"] = self.key.sign(DOMAIN["audit_commission"], out)
        return out


def verify_commission(authority_pub: crypto.PublicKey, commission: dict) -> bool:
    body = {k: v for k, v in commission.items() if k != "sig"}
    return crypto.verify(authority_pub, DOMAIN["audit_commission"], body, commission.get("sig"))


# --------------------------------------------------------------------------- #
# Deterministic, publicly re-derivable sample selection
# --------------------------------------------------------------------------- #
def op_id(op: dict) -> tuple:
    """Identity of one accepted operation.

    ``(ticket_id, index, kind, seq)`` makes an entry and its later exit distinct
    events, but a *re-showing* of the same stub never produces a new op -- the
    door refuses it and it is not in the accepted manifest -- so a re-showing is
    never mistaken for a second different successful event.
    """
    return (op["ticket_id"], op["index"], op["kind"], op["seq"])


def _order_key(seed: str, op: dict) -> str:
    return hashlib.sha256(
        b"festival/sample-order/v1\x00"
        + seed.encode()
        + str(op["seq"]).encode()
        + b"\x00"
        + op["kind"].encode()
        + b"\x00"
        + op["ticket_id"].encode()
        + b"\x00"
        + str(op["index"]).encode()
    ).hexdigest()


def select_sample(operations: list[dict], kinds: tuple[str, ...], k: int,
                  seed: str) -> list[dict]:
    """Pick up to ``k`` distinct in-scope operations, stable under ``seed``.

    The order depends only on the seed and the operation's content, so a verifier
    holding the same seed and manifest reproduces the selection exactly.
    """
    eligible = [op for op in operations if op["kind"] in kinds]
    return sorted(eligible, key=lambda op: _order_key(seed, op))[:k]


def sample_fingerprint(commission_id: str, seed: str, ops: list[dict]) -> str:
    payload = {
        "commission_id": commission_id,
        "seed": seed,
        "operations": [
            {"ticket_id": o["ticket_id"], "index": o["index"],
             "kind": o["kind"], "seq": o["seq"]}
            for o in ops
        ],
    }
    return crypto.sha256(crypto.canonical_bytes(payload)).hex()


# --------------------------------------------------------------------------- #
# The audit service
# --------------------------------------------------------------------------- #
@dataclass
class AuditCase:
    case_id: str
    commission_id: str
    sampled: dict
    evidence: dict
    status: str        # "provisional" | "final"
    duplicate: bool
    sig: dict | None = None

    def body(self) -> dict:
        return {
            "case_id": self.case_id,
            "commission_id": self.commission_id,
            "sampled": self.sampled,
            "evidence": self.evidence,
            "status": self.status,
            "duplicate": self.duplicate,
        }

    def signed(self) -> dict:
        import copy
        out = copy.deepcopy(self.body())
        out["sig"] = self.sig
        return out


@dataclass
class AuditRun:
    commission_id: str
    sample: dict            # the signed sample manifest (what was actually drawn)
    cases: list[AuditCase]
    completion: dict        # signed: what to deliver, and when it becomes final

    def case_by_key(self, key: tuple) -> AuditCase | None:
        for case in self.cases:
            if op_id(case.sampled) == key:
                return case
        return None


class AuditService:
    """Outside auditor.  Holds public keys only -- never a holder's secret."""

    def __init__(self, service_id: str = "external-audit"):
        self.service_id = service_id
        self.key = crypto.PrivateKey.generate()
        self.public = self.key.public
        self._case_seq = 0
        # (commission_id, op key) -> case_id, for duplicate accounting across runs.
        self._delivered: dict[tuple, str] = {}

    # -- the audit ------------------------------------------------------- #
    def audit(self, terminal, commission: AuditCommission,
              commission_signed: dict, *, seed: str | None = None,
              authority_pub: crypto.PublicKey | None = None,
              late_records: dict[str, list[dict]] | None = None) -> AuditRun:
        """Audit one terminal against one approved commission.

        ``terminal`` is the live :class:`DoorTerminal` the service is handed; it
        reads the terminal's ``handover()`` manifest and public key, and pulls
        each sampled operation's signed receipt out of band.  ``commission_signed``
        is the commissioned scope -- verified here, before any access is made.
        """
        scope = commission.body()

        # 1. the commission must be authentic and unchanged since approval.
        #    The reviewer only holds the approved commission; the signing key is
        #    the approving authority's, supplied independently of the object.
        authority_pub = authority_pub or commission.public
        if not verify_commission(authority_pub, commission_signed):
            raise PermissionError("commission signature invalid")
        if {k: commission_signed.get(k) for k in scope} != scope:
            raise PermissionError("commission changed after approval")

        manifest = terminal.handover()
        if not terminal.verify_handover(manifest):
            raise PermissionError("handover manifest signature invalid")
        kb = {k: v for k, v in manifest.items() if k != "sig"}

        # 2. scope checks: only what this commission named, nothing else.
        if kb["terminal_id"] != scope["terminal_id"]:
            raise PermissionError("manifest is from a terminal outside the commission")
        if kb["program_id"] != scope["program_id"] or kb["index"] != scope["index"]:
            raise PermissionError("manifest covers a screening outside the commission")

        ops = list(kb["operations"])
        kinds = tuple(scope["allowed_kinds"])
        in_scope = [o for o in ops if o["kind"] in kinds]
        actual_k = min(scope["max_sample"], len(in_scope))

        # 3. sample.  ``seed`` is fresh by default but published in the signed
        #    sample so the auditor's own pick can be re-derived by anyone.
        seed = seed if seed is not None else secrets.token_hex(8)
        chosen = select_sample(ops, kinds, actual_k, seed)
        # A sample is *final* only when it is the complete terminal chain and the
        # commission took the whole chain (continuous mode); otherwise revisable.
        final = (scope["mode"] == "continuous"
                 and len(chosen) == len(ops) == len(in_scope))
        status = "final" if final else "provisional"

        fp = sample_fingerprint(scope["commission_id"], seed, chosen)
        sample_body = {
            "service_id": self.service_id,
            "commission_id": scope["commission_id"],
            "terminal_id": kb["terminal_id"],
            "program_id": kb["program_id"],
            "index": kb["index"],
            "seed": seed,
            "allowed_kinds": list(kinds),
            "requested": scope["max_sample"],
            "drawn": len(chosen),
            "status": status,
            "fingerprint": fp,
            "operations": [
                {"ticket_id": o["ticket_id"], "index": o["index"],
                 "kind": o["kind"], "seq": o["seq"]}
                for o in chosen
            ],
        }
        sample_body["sig"] = self.key.sign(DOMAIN["audit_sample"], sample_body)

        # 4. one review case per sampled operation, a signed independently
        #    verifiable unit carrying the minimum evidence.
        cases: list[AuditCase] = []
        for op in chosen:
            ckey = (scope["commission_id"], op_id(op))
            duplicate = ckey in self._delivered
            self._case_seq += 1
            case_id = f"{self.service_id}-case-{self._case_seq:06d}"
            evidence = {
                "terminal_id": kb["terminal_id"],
                "terminal_public": terminal.public.hex,
                "operation": {"ticket_id": op["ticket_id"], "index": op["index"],
                              "kind": op["kind"], "seq": op["seq"],
                              "seat": op["seat"]},
                "receipt": self._receipt_for(terminal, op),
                "manifest": manifest,
                "sample": sample_body,
            }
            case = AuditCase(case_id, scope["commission_id"], op, evidence,
                             status, duplicate)
            case.sig = self.key.sign(DOMAIN["audit_case"], case.body())
            cases.append(case)
            self._delivered.setdefault(ckey, case_id)

        # 5. completion record: delivery timing + late-record accounting.
        completion_body = {
            "service_id": self.service_id,
            "commission_id": scope["commission_id"],
            "terminal_id": kb["terminal_id"],
            "program_id": kb["program_id"],
            "index": kb["index"],
            "mode": scope["mode"],
            "sample_fingerprint": fp,
            "status": status,
            "deliverable": [c.case_id for c in cases],
            "duplicates": [c.case_id for c in cases if c.duplicate],
            "late": measure_late_records(
                [{"ticket_id": o["ticket_id"], "index": o["index"],
                  "kind": o["kind"], "seq": o["seq"]} for o in chosen],
                late_records or {}, self._delivered, scope["commission_id"],
            ),
            # When can the delegator hold a *verifiable* actual record, and how
            # do later copies count?  These fields answer the brief's closing
            # question in one signed place.
            "available_now": True,
            "final_when": (
                "when the complete terminal chain is captured (continuous mode)"
                if not final else
                "now -- the sample already covers the whole terminal chain"
            ),
            "late_policy": (
                "a later copy of an already-delivered operation is the same "
                "accepted event (a duplicate, no second seat); a genuinely new "
                "operation needs its own draw"
            ),
        }
        completion_body["sig"] = self.key.sign(DOMAIN["audit_completion"], completion_body)
        return AuditRun(scope["commission_id"], sample_body, cases, completion_body)

    def _receipt_for(self, terminal, op: dict) -> dict | None:
        """The terminal's own signed receipt for one accepted local operation."""
        for rec in terminal.log:
            if (rec.origin == "local" and rec.accepted and rec.kind == op["kind"]
                    and rec.ticket_id == op["ticket_id"] and rec.index == op["index"]
                    and rec.seq == op["seq"]):
                body = dict(rec.receipt_body) if rec.receipt_body else {
                    "terminal_id": terminal.terminal_id,
                    "program_id": terminal.view.program_id,
                    "program_fingerprint": terminal.view.program_fingerprint,
                    "index": rec.index,
                    "day": terminal.view.day.isoformat(),
                    "tier": terminal.view.tier,
                    "ticket_id": rec.ticket_id,
                    "seat": rec.seat,
                    "seq": rec.seq,
                }
                body["sig"] = rec.sig
                return body
        return None


# --------------------------------------------------------------------------- #
# Independent verification of what was delivered (public material only)
# --------------------------------------------------------------------------- #
def verify_case(auditor_pub: crypto.PublicKey, case_signed: dict) -> dict:
    """Re-check one delivered case with only public material.

    Confirms the auditor signed the case, the terminal signed its manifest, the
    operation's receipt verifies under the terminal key, the sampled operation
    really sits in the manifest *and* in the sample that was drawn, and the
    sample the case references is itself authentic.
    """
    checks: dict = {}
    body = {k: v for k, v in case_signed.items() if k != "sig"}
    checks["case_signed"] = crypto.verify(
        auditor_pub, DOMAIN["audit_case"], body, case_signed.get("sig"))

    ev = body.get("evidence", {})
    term_pub = crypto.PublicKey.from_hex(ev.get("terminal_public", "0"))
    op = ev.get("operation", {})

    manifest = ev.get("manifest", {})
    checks["manifest_signed"] = crypto.verify(
        term_pub, DOMAIN["door_handover"],
        {k: v for k, v in manifest.items() if k != "sig"}, manifest.get("sig"))

    receipt = ev.get("receipt")
    domain = _RECEIPT_DOMAIN.get(op.get("kind"), DOMAIN["entry_receipt"])
    if receipt:
        body_r = {k: v for k, v in receipt.items() if k != "sig"}
        checks["receipt_signed"] = crypto.verify(term_pub, domain, body_r, receipt.get("sig"))
    else:
        checks["receipt_signed"] = False

    checks["operation_in_manifest"] = any(
        m.get("seq") == op.get("seq") and m.get("kind") == op.get("kind")
        and m.get("ticket_id") == op.get("ticket_id")
        and m.get("index") == op.get("index")
        for m in manifest.get("operations", [])
    )

    sample = ev.get("sample", {})
    checks["sample_signed"] = verify_sample(auditor_pub, sample)
    # Recompute the fingerprint from the sample and confirm the operation is one
    # of the drawn operations.
    recomputed = sample_fingerprint(
        sample.get("commission_id"),
        sample.get("seed"),
        sample.get("operations", []),
    )
    checks["sample_fingerprint_matches"] = (
        sample.get("fingerprint") == recomputed
        and recomputed == ev.get("sample", {}).get("fingerprint")
    )
    checks["operation_in_sample"] = any(
        o.get("seq") == op.get("seq") and o.get("kind") == op.get("kind")
        and o.get("ticket_id") == op.get("ticket_id")
        and o.get("index") == op.get("index")
        for o in sample.get("operations", [])
    )

    checks["ok"] = all(checks.values())
    return checks


def verify_sample(auditor_pub: crypto.PublicKey, sample_signed: dict) -> bool:
    body = {k: v for k, v in sample_signed.items() if k != "sig"}
    return crypto.verify(auditor_pub, DOMAIN["audit_sample"], body, sample_signed.get("sig"))


def verify_completion(auditor_pub: crypto.PublicKey, completion_signed: dict) -> bool:
    body = {k: v for k, v in completion_signed.items() if k != "sig"}
    return crypto.verify(auditor_pub, DOMAIN["audit_completion"], body, completion_signed.get("sig"))


# --------------------------------------------------------------------------- #
# Late / back-filled records: how they count against already-sent samples
# --------------------------------------------------------------------------- #
def measure_late_records(sampled: list[dict], late_records: dict[str, list[dict]],
                         delivered: dict[tuple, str],
                         commission_id: str) -> dict:
    """Account for records that arrive *after* a sample was delivered.

    ``sampled`` is the operation set already drawn; ``late_records`` maps a
    terminal id to operations added later (e.g. records back-filled from the
    predecessor after handover).  Each late record is classified:

    * ``duplicates`` -- its operation was already drawn or delivered; it is the
      *same* accepted event seen again, **not** a second event, so it adds no
      seat;
    * ``new`` -- genuinely new and in scope, so it would need its own draw.
    """
    seen = {op_id(o) for o in sampled}
    duplicates: list[dict] = []
    novel: list[dict] = []
    for terminal_id, ops in late_records.items():
        for op in ops:
            key = op_id(op)
            if key in seen or (commission_id, key) in delivered:
                duplicates.append({"terminal_id": terminal_id, **op})
            else:
                novel.append({"terminal_id": terminal_id, **op})
    return {
        "duplicates": duplicates,
        "new": novel,
        "duplicate_count": len(duplicates),
        "new_count": len(novel),
    }
