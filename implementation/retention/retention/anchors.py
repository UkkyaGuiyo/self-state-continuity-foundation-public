"""External anchor store (contract 7.5 path 2, 7.4).

A model of the external anchor: the retention ledger's checkpoint
summary (record count, tip hash, checkpoint hash, sent time) is sent
to a store kept in a different directory from the ledger itself. In
this isolated implementation the "external" destination is a separate
directory tree chosen by the caller; the real destination selection is
undetermined (contract 14) and recorded as such in the report.

Anchor records are themselves an append-only chained log, so a rolled
back or truncated anchor store is detectable on its own chain.
"""
import os

from .chained_log import ChainedLog
from .errors import FailClosedError
from .util import format_utc


class AnchorStore:
    def __init__(self, path):
        self.log = ChainedLog(path)

    def send(self, *, ledger_record_count: int, ledger_tip_hash: str,
             checkpoint_sha256: str, sent_at_utc) -> dict:
        body = {
            "record_kind": "EXTERNAL_ANCHOR",
            "ledger_record_count": ledger_record_count,
            "ledger_tip_hash": ledger_tip_hash,
            "checkpoint_sha256": checkpoint_sha256,
            "sent_at_utc": format_utc(sent_at_utc),
        }
        return self.log.append(body)

    def latest(self):
        records = self.log.read_all()
        if not records:
            raise FailClosedError("anchor store is empty")
        return records[-1]

    def verify(self):
        return self.log.verify()
