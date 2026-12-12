"""Generic append-only hash-chained log with an external checkpoint.

Used for the retention ledger, the segment registry, the recovery
logbooks and the external anchor store (contract 7.4, 7.5, 8.1). The
chain rule mirrors Phase A store.py: record_hash = SHA-256 of
prev_hash + "\\n" + canonical JSON of the record body; records carry
seq / prev_hash / record_hash; an external checkpoint holds the record
count and the tip hash so tail truncation is detectable (contract
7.4). There is no update or delete API; the only rewrite operation is
the recovery-only truncation of an incomplete tail fragment (contract
7.5 path 4), exposed as truncate_to() for the recovery manager.

Boundary verification (contract audit 182-REPLY R-28-A): a log may be
constructed with a boundary_root (the store root that owns it). Every
read and write entry point then re-verifies, before touching the
files, that no component of the log / checkpoint / lock paths below
the root is a symbolic link and that the resolved paths stay inside
the resolved root. The check lives here, in the one class through
which all registry / ledger / logbook traffic flows, so no individual
call site can forget it: a directory or file swapped for a symlink
after construction is refused on the next operation, not silently
followed. Logs without a boundary root (standalone test logs, the
external anchor store, which by design lives in a different tree)
are not boundary-checked.
"""
import fcntl
import json
import os
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Optional

from .errors import FailClosedError
from .policy import CHECKPOINT_FORMAT
from .util import (GENESIS_HASH, assert_dir_boundary, canonical_json,
                   durable_append_bytes, durable_write_bytes, read_bytes,
                   sha256_hex)

_HASH_FIELDS = ("seq", "prev_hash", "record_hash")


def compute_record_hash(body: dict, prev_hash: str) -> str:
    payload = prev_hash + "\n" + canonical_json(body)
    return sha256_hex(payload.encode("utf-8"))


@dataclass
class LogInspection:
    """Result of inspecting a log file without trusting it."""
    complete_records: list = field(default_factory=list)
    tip_hash: str = GENESIS_HASH
    chain_ok_count: int = 0          # records verified before any break
    chain_error: Optional[str] = None
    fragment: Optional[dict] = None  # {"byte_length", "sha256"} tail bytes
    checkpoint_status: str = "MISSING"   # PRESENT / MISSING / UNREADABLE
    checkpoint_count: Optional[int] = None
    checkpoint_tip: Optional[str] = None
    checkpoint_sha256: Optional[str] = None
    file_size: int = 0


def parse_log_bytes(data: bytes):
    """Split raw log bytes into (complete line dicts, fragment bytes).

    A fragment is a non-empty tail not terminated by a newline. A
    newline-terminated line that does not parse as a JSON object is a
    chain break, not a fragment (contract 7.5: the incomplete record is
    the unterminated tail).
    """
    records = []
    fragment = None
    if not data:
        return records, None
    if data.endswith(b"\n"):
        body = data
    else:
        cut = data.rfind(b"\n")
        if cut < 0:
            return [], data
        body, fragment = data[:cut + 1], data[cut + 1:]
        if fragment == b"":
            fragment = None
    for raw in body.split(b"\n"):
        if raw == b"":
            continue
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            raise FailClosedError(
                "newline-terminated line is not valid JSON (chain break)")
        if not isinstance(obj, dict):
            raise FailClosedError("log line is not a JSON object")
        records.append(obj)
    return records, fragment


def verify_records(records) -> str:
    """Verify seq / prev_hash / record_hash over parsed records;
    returns the tip hash. Raises FailClosedError on any mismatch."""
    prev = GENESIS_HASH
    for i, rec in enumerate(records):
        seq = i + 1
        if rec.get("seq") != seq:
            raise FailClosedError(f"seq mismatch at record {seq}")
        if rec.get("prev_hash") != prev:
            raise FailClosedError(f"prev_hash mismatch at record {seq}")
        body = {k: v for k, v in rec.items() if k not in _HASH_FIELDS}
        expect = compute_record_hash(body, prev)
        if rec.get("record_hash") != expect:
            raise FailClosedError(f"record_hash mismatch at record {seq}")
        prev = rec["record_hash"]
    return prev


class ChainedLog:
    def __init__(self, path, checkpoint_path=None, *, boundary_root=None):
        self.path = os.fspath(path)
        self.checkpoint_path = (os.fspath(checkpoint_path)
                                if checkpoint_path else self.path + ".checkpoint.json")
        self.lock_path = self.path + ".lock"
        # R-28-A: the store root this log belongs to, if any. When
        # set, every operation re-verifies the path boundary first
        # (see the module docstring).
        self._boundary_root = (os.fspath(boundary_root)
                               if boundary_root is not None else None)
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        self._assert_boundary()
        if not os.path.exists(self.path) and not os.path.exists(self.checkpoint_path):
            durable_write_bytes(self.path, b"")
            self._write_checkpoint(0, GENESIS_HASH)
        # If exactly one of the pair exists, leave the state untouched:
        # verification fails closed and recovery (7.5) handles it.

    # -------------------------------------------------------- boundary
    def _assert_boundary(self):
        """Re-verify the path boundary of this log's files (R-28-A).
        No-op for logs constructed without a boundary root."""
        if self._boundary_root is None:
            return
        for p in (self.path, self.checkpoint_path, self.lock_path):
            assert_dir_boundary(self._boundary_root, p)

    # ---------------------------------------------------------- locking
    @contextmanager
    def _locked(self):
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    # ------------------------------------------------------ checkpoint
    def _write_checkpoint(self, count: int, tip: str) -> None:
        self._assert_boundary()
        doc = {"format": CHECKPOINT_FORMAT, "record_count": count,
               "tip_hash": tip}
        durable_write_bytes(self.checkpoint_path,
                            (canonical_json(doc) + "\n").encode("utf-8"))

    def _read_checkpoint(self):
        try:
            raw = read_bytes(self.checkpoint_path)
        except FileNotFoundError:
            return None
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception:
            return "UNREADABLE"
        if (not isinstance(doc, dict)
                or doc.get("format") != CHECKPOINT_FORMAT
                or not isinstance(doc.get("record_count"), int)
                or not isinstance(doc.get("tip_hash"), str)):
            return "UNREADABLE"
        return doc

    # -------------------------------------------------------- inspect
    def inspect(self) -> LogInspection:
        self._assert_boundary()
        insp = LogInspection()
        try:
            data = read_bytes(self.path)
        except FileNotFoundError:
            data = b""
        insp.file_size = len(data)
        try:
            records, fragment = parse_log_bytes(data)
        except FailClosedError as exc:
            insp.chain_error = str(exc)
            records, fragment = [], None
        insp.complete_records = records
        if fragment:
            insp.fragment = {"byte_length": len(fragment),
                             "sha256": sha256_hex(fragment)}
        prev = GENESIS_HASH
        ok = 0
        if insp.chain_error is None:
            try:
                for i, rec in enumerate(records):
                    seq = i + 1
                    if rec.get("seq") != seq or rec.get("prev_hash") != prev:
                        raise FailClosedError(f"linkage break at record {seq}")
                    body = {k: v for k, v in rec.items()
                            if k not in _HASH_FIELDS}
                    if rec.get("record_hash") != compute_record_hash(body, prev):
                        raise FailClosedError(f"hash break at record {seq}")
                    prev = rec["record_hash"]
                    ok = seq
            except FailClosedError as exc:
                insp.chain_error = str(exc)
        insp.chain_ok_count = ok
        insp.tip_hash = prev if insp.chain_error is None else (
            records[ok - 1]["record_hash"] if ok else GENESIS_HASH)
        cp = self._read_checkpoint()
        if cp is None:
            insp.checkpoint_status = "MISSING"
        elif cp == "UNREADABLE":
            insp.checkpoint_status = "UNREADABLE"
        else:
            insp.checkpoint_status = "PRESENT"
            insp.checkpoint_count = cp["record_count"]
            insp.checkpoint_tip = cp["tip_hash"]
            insp.checkpoint_sha256 = sha256_hex(read_bytes(self.checkpoint_path))
        return insp

    # ----------------------------------------------------------- read
    def verify(self):
        """Full verification: chain + checkpoint agreement.
        Returns (records, tip_hash). Raises FailClosedError."""
        insp = self.inspect()
        if insp.chain_error is not None:
            raise FailClosedError(f"chain verification failed: {insp.chain_error}")
        if insp.fragment is not None:
            raise FailClosedError("log has an incomplete tail fragment")
        if insp.checkpoint_status != "PRESENT":
            raise FailClosedError(
                f"checkpoint {insp.checkpoint_status.lower()}")
        if (insp.checkpoint_count != len(insp.complete_records)
                or insp.checkpoint_tip != insp.tip_hash):
            raise FailClosedError("checkpoint does not match the log tip")
        return insp.complete_records, insp.tip_hash

    def read_all(self):
        records, _ = self.verify()
        return records

    def next_seq(self) -> int:
        records, _ = self.verify()
        return len(records) + 1

    # ---------------------------------------------------------- append
    def append(self, body: dict) -> dict:
        self._assert_boundary()
        if not isinstance(body, dict):
            raise FailClosedError("record body must be a JSON object")
        for key in _HASH_FIELDS:
            if key in body:
                raise FailClosedError(f"body must not contain {key}")
        with self._locked():
            records, tip = self.verify()
            seq = len(records) + 1
            stored = dict(body)
            stored["seq"] = seq
            stored["prev_hash"] = tip
            stored["record_hash"] = compute_record_hash(body, tip)
            line = (canonical_json(stored) + "\n").encode("utf-8")
            durable_append_bytes(self.path, line)
            self._write_checkpoint(seq, stored["record_hash"])
            # Read-back confirmation of the appended record.
            back, _ = self.verify()
            if back[-1]["record_hash"] != stored["record_hash"]:
                raise FailClosedError("appended record read-back mismatch")
            return stored

    # ------------------------------------------- recovery-only helpers
    def regenerate_checkpoint(self) -> dict:
        """Rewrite the checkpoint from the verified chain prefix.
        Recovery stage 4 only; the caller enforces the conditions."""
        insp = self.inspect()
        if insp.chain_error is not None or insp.fragment is not None:
            raise FailClosedError(
                "cannot regenerate checkpoint over a broken/fragmented log")
        self._write_checkpoint(len(insp.complete_records), insp.tip_hash)
        return {"record_count": len(insp.complete_records),
                "tip_hash": insp.tip_hash}

    def truncate_to(self, count: int) -> None:
        """Rewrite the log keeping only the first `count` complete
        records. Recovery stage 3 only (path 4 fragment removal)."""
        self._assert_boundary()
        data = read_bytes(self.path)
        records, _fragment = parse_log_bytes(data)
        if count > len(records):
            raise FailClosedError("truncate target beyond complete records")
        kept = data.split(b"\n")[:count]
        out = b"\n".join(kept) + (b"\n" if count else b"")
        durable_write_bytes(self.path, out)
        back, _frag = parse_log_bytes(read_bytes(self.path))
        if len(back) != count:
            raise FailClosedError("truncation read-back mismatch")
