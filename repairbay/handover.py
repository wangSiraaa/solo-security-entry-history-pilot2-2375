"""Hash-chained, signed handover log.

When the inspection terminal is replaced mid-session, the successor must keep
exactly the records the original terminal had already verified -- no more, no
less, and tamper-evident.  Each record stores:

    seq, kind, body, prev_hash, sig

where ``prev_hash`` chains to the previous record and ``sig`` is the emitting
terminal's Schnorr signature.  A successor verifies the whole chain before it
trusts a single entry: a dropped, reordered, edited or forged record breaks
either a hash link or a signature.

The chain is deliberately just JSON-able Python objects so it can be copied
through a git worktree, an offline file, or a seed call -- the transport does
not matter, the verification does.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from festival import crypto
from festival.crypto import DOMAIN, canonical_bytes

GENESIS = "repairbay/handover/genesis/v1"


def _hash_record(kind: str, body: dict, prev_hash: str) -> str:
    return hashlib.sha256(
        canonical_bytes({"kind": kind, "body": body, "prev_hash": prev_hash})
    ).hexdigest()


@dataclass(frozen=True)
class HandoverRecord:
    seq: int
    kind: str
    body: dict
    prev_hash: str
    record_hash: str
    terminal_id: str
    sig: dict | None

    def to_dict(self) -> dict:
        return {
            "seq": self.seq,
            "kind": self.kind,
            "body": self.body,
            "prev_hash": self.prev_hash,
            "record_hash": self.record_hash,
            "terminal_id": self.terminal_id,
            "sig": self.sig,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "HandoverRecord":
        return cls(
            seq=data["seq"], kind=data["kind"], body=data["body"],
            prev_hash=data["prev_hash"], record_hash=data["record_hash"],
            terminal_id=data["terminal_id"], sig=data["sig"],
        )


class HandoverChain:
    def __init__(self, terminal_id: str, key: crypto.PrivateKey | None = None):
        self.terminal_id = terminal_id
        self.key = key or crypto.PrivateKey.generate()
        self.public = self.key.public
        self._records: list[HandoverRecord] = []
        self._tip = GENESIS

    # -- write side ------------------------------------------------------ #
    def append(self, kind: str, body: dict) -> HandoverRecord:
        seq = len(self._records) + 1
        record_hash = _hash_record(kind, body, self._tip)
        sig = self.key.sign(DOMAIN["handover_record"], {
            "seq": seq, "kind": kind, "body": body,
            "prev_hash": self._tip, "record_hash": record_hash,
            "terminal_id": self.terminal_id,
        })
        record = HandoverRecord(seq, kind, dict(body), self._tip, record_hash,
                                self.terminal_id, sig)
        self._records.append(record)
        self._tip = record_hash
        return record

    # -- read side ------------------------------------------------------- #
    def records(self) -> list[HandoverRecord]:
        return list(self._records)

    def export(self) -> list[dict]:
        return [r.to_dict() for r in self._records]

    def bodies(self, kind: str | None = None) -> list[dict]:
        return [r.body for r in self._records if kind is None or r.kind == kind]

    def tip(self) -> str:
        return self._tip

    def __len__(self) -> int:
        return len(self._records)


def verify_chain(exported: list[dict], trusted_keys: dict[str, crypto.PublicKey],
                 *, expected_terminal: str | None = None) -> tuple[bool, str]:
    """Full chain verification used by a fresh replacement terminal.

    Every record must: link to its predecessor by hash, be signed by a trusted
    terminal key, and (when requested) come from the expected predecessor id.
    """
    prev_hash = GENESIS
    for i, data in enumerate(exported, start=1):
        record = HandoverRecord.from_dict(data)
        if record.seq != i:
            return False, f"record {i}: sequence gap or reorder"
        if record.record_hash != _hash_record(record.kind, record.body, record.prev_hash):
            return False, f"record {i}: hash mismatch (edited body or broken link)"
        if record.prev_hash != prev_hash:
            return False, f"record {i}: predecessor link mismatch (dropped record)"
        if expected_terminal is not None and record.terminal_id != expected_terminal:
            return False, f"record {i}: emitted by {record.terminal_id!r}, not the handover source"
        pub = trusted_keys.get(record.terminal_id)
        if pub is None:
            return False, f"record {i}: no trusted key for {record.terminal_id!r}"
        signed_body = {
            "seq": record.seq, "kind": record.kind, "body": record.body,
            "prev_hash": record.prev_hash, "record_hash": record.record_hash,
            "terminal_id": record.terminal_id,
        }
        if not crypto.verify(pub, DOMAIN["handover_record"], signed_body, record.sig):
            return False, f"record {i}: signature invalid"
        prev_hash = record.record_hash
    return True, f"{len(exported)} handover records verified"


def load_chain(exported: list[dict], terminal_id: str,
               key: crypto.PrivateKey | None = None) -> HandoverChain:
    """Rehydrate a chain on the successor; new appends continue from its tip."""
    chain = HandoverChain(terminal_id, key)
    for data in exported:
        record = HandoverRecord.from_dict(data)
        chain._records.append(record)  # noqa: SLF001 - controlled rehydration
        chain._tip = record.record_hash
    return chain
