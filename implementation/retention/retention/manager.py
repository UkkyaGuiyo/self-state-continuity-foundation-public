"""Segment manager: registry, routing, creation, reading, history.

Implements contract sections 3 (segments and registration), 4
(transition overview), 8 (registration and reading), 9.4 (the single
processing entry point driven by the heartbeat tick) and 10
(derivation feasibility) at the manager level; the transitions
themselves live in transitions.py, recovery in recovery.py.

Layout under the manager root:
  segments/    Phase A segment logs (one file per segment)
  compressed/  Stage 1 compressed-original bundles
  summaries/   Stage 2 summary files
  ledger/      retention ledger + its recovery logbook and evidence
  registry/    segment registry + its recovery logbook and evidence
  scratch/     bundle restores (working area)

The Phase A write premise (phase_a.isolation) applies to the segment
logs: PHASE_A_ALLOWED_ROOT must cover the manager root.
"""
import os
import re
import zlib
from datetime import datetime, timezone

from . import _phasea  # noqa: F401

from phase_a import schema as pa_schema  # noqa: E402
from phase_a.store import AppendOnlyLog  # noqa: E402

from . import classify as classify_mod  # noqa: E402
from . import summary as summary_mod  # noqa: E402
from .anchors import AnchorStore  # noqa: E402
from .chained_log import ChainedLog  # noqa: E402
from .errors import FailClosedError, QuarantineError  # noqa: E402
from .recovery import RecoveryManager  # noqa: E402
from .util import (assert_dir_boundary, durable_delete,  # noqa: E402
                   durable_write_bytes, format_utc, iter_months,
                   month_bounds_utc, parse_utc, period_id_for,
                   read_bytes, sha256_hex)

LEGACY_RE = re.compile(r"^LEGACY-\d{4}$")

# File-name boundary rules (contract audit 179-REPLY R-28): a segment
# file name is only ever a plain basename of one of the two registered
# shapes, and every path derived from a stored or supplied name must
# resolve inside its permitted root directory.
SEGMENT_FILE_RE = re.compile(r"^(LEGACY-\d{4}|\d{4}-\d{2})\.jsonl$")
LEGACY_FILE_RE = re.compile(r"^LEGACY-\d{4}\.jsonl$")
_BUNDLE_ENTRY_RE = re.compile(
    r"^(LEGACY-\d{4}|\d{4}-\d{2})\.jsonl(\.checkpoint\.json)?$")


def _validate_basename(name, pattern, what):
    if not isinstance(name, str) or not name \
            or os.path.basename(name) != name \
            or "/" in name or "\\" in name or ".." in name \
            or os.path.isabs(name) or pattern.match(name) is None:
        raise FailClosedError(f"invalid {what}: {name!r}")
    return name


def _safe_child_path(root_dir, name, pattern, what):
    """Join name onto root_dir after basename/format validation and
    confirm the resolved real path stays inside the resolved root."""
    _validate_basename(name, pattern, what)
    root_real = os.path.realpath(root_dir)
    path = os.path.realpath(os.path.join(root_real, name))
    if os.path.commonpath([root_real, path]) != root_real:
        raise FailClosedError(
            f"{what} escapes its permitted root: {name!r}")
    return path


SEGMENT_ID_RE = re.compile(r"^(LEGACY-\d{4}|\d{4}-\d{2})$")


def _validate_segment_id(segment_id):
    if not isinstance(segment_id, str) \
            or SEGMENT_ID_RE.match(segment_id) is None:
        raise FailClosedError(f"invalid segment id: {segment_id!r}")
    return segment_id


def _system_clock():
    """The production time source: the system clock, read at the
    moment of the call (second precision, UTC)."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def _assert_dir_boundary(root_dir, path):
    """Directory boundary check (contract audit 181-REPLY R-28,
    182-REPLY R-28-A). The canonical implementation lives in
    util.assert_dir_boundary and is shared with the chained log, so
    the directory checks here and the per-operation checks inside
    ChainedLog can never diverge. Callers run this after creating a
    directory and again immediately before writing into it."""
    return assert_dir_boundary(root_dir, path)


def _ledger_stage5_body(event, _det):
    """Stage-5 record for the retention ledger: a transition-history
    record with phase RECOVERY_COMPLETED (contract 7.3)."""
    from .recovery import PATH3_LIMITATION
    return {
        "record_kind": "TRANSITION",
        "record_schema": "PHASE-A-RETENTION-TRANSITION/0.1",
        "transition_id": "NONE",
        "seal_id": "NONE",
        "summary_binding_id": "NONE",
        "period_id": "NONE",
        "segment_kind": "NONE",
        "phase": "復旧完了",
        "from_stage": "NONE",
        "to_stage": "NONE",
        "recovery_id": event["recovery_id"],
        "recovery": {
            "recovery_id": event["recovery_id"],
            "detection_fingerprint": event["detection_fingerprint"],
            "detection_state": event["detection_state"],
            "path": event["path"],
            "operations": event["operations"],
            "limitations": PATH3_LIMITATION if event["path"] == 3 else "NONE",
        },
        "executed_at_utc": event["started_at_utc"],
    }


class SegmentManager:
    def __init__(self, root, policy, *, derivations=(), signal_attachments=(),
                 protections=(), delay_directives=(), approvals=(),
                 anchor_store=None, time_source=None):
        self.root = os.fspath(root)
        self.policy = policy
        # Clock consulted at the transitions' logical determination
        # points (contract audit 179-REPLY R-25, 181-REPLY R-25).
        # The default is the system clock: a completion instant is
        # always a clock reading taken at the determination point
        # itself, never the request instant the caller passed in.
        # Tests inject a fixed/stepping clock explicitly.
        self.time_source = time_source if time_source is not None \
            else _system_clock
        self.derivations = list(derivations)
        self.signal_attachments = list(signal_attachments)
        self.protections = list(protections)
        self.delay_directives = list(delay_directives)
        self.approvals = list(approvals)
        for sub in ("segments", "compressed", "summaries", "ledger",
                    "registry", "scratch"):
            path = os.path.join(self.root, sub)
            os.makedirs(path, exist_ok=True)
            # R-28: a store subdirectory that is (or contains) a
            # symbolic link is refused at startup.
            _assert_dir_boundary(self.root, path)
        # R-28-A: every chained log of this store carries the store
        # root as its boundary root, so its reads and writes are
        # re-verified on every operation (a registry / ledger /
        # logbook directory or file swapped for a symbolic link after
        # construction is refused, not followed). The recovery
        # managers receive the same root for their evidence dirs.
        self.registry = ChainedLog(
            os.path.join(self.root, "registry", "segment_registry.jsonl"),
            boundary_root=self.root)
        self.ledger = ChainedLog(
            os.path.join(self.root, "ledger", "retention_ledger.jsonl"),
            boundary_root=self.root)
        self.anchor_store = anchor_store
        self._registry_recovery = RecoveryManager(
            self.registry,
            ChainedLog(os.path.join(self.root, "registry",
                                    "registry_recovery_logbook.jsonl"),
                       boundary_root=self.root),
            os.path.join(self.root, "registry", "recovery_evidence"),
            name="registry", time_source=self._recovery_clock,
            boundary_root=self.root)
        self._ledger_recovery = RecoveryManager(
            self.ledger,
            ChainedLog(os.path.join(self.root, "ledger",
                                    "recovery_logbook.jsonl"),
                       boundary_root=self.root),
            os.path.join(self.root, "ledger", "recovery_evidence"),
            anchor_store=anchor_store,
            stage5_body_factory=_ledger_stage5_body,
            name="ledger", time_source=self._recovery_clock,
            boundary_root=self.root)
        # Startup: run the section 7.5 check/recovery on both chained
        # logs before anything else (contract 7.5 preamble, 8.1).
        self._registry_recovery.ensure_healthy()
        self._ledger_recovery.ensure_healthy()
        self._check_unregistered_files()

    def _recovery_clock(self):
        """Clock handed to the recovery managers: follows this
        manager's (possibly later replaced) time source. A source
        returning None means 'no reading', in which case the recovery
        manager falls back to the system clock."""
        ts = self.time_source
        return ts() if ts is not None else None

    # ------------------------------------------------------------ paths
    def _subdir(self, sub):
        """A store subdirectory, with its boundary re-verified on
        every use (R-28): no component below the manager root may be
        a symbolic link, and the resolved path must stay inside the
        resolved root."""
        return _assert_dir_boundary(
            self.root, os.path.join(self.root, sub))

    def _seg_path(self, file_name):
        return _safe_child_path(self._subdir("segments"),
                                file_name, SEGMENT_FILE_RE,
                                "segment file name")

    def _bundle_path(self, segment_id):
        _validate_segment_id(segment_id)
        return os.path.join(self._subdir("compressed"),
                            segment_id + ".bundle")

    def _summary_path(self, segment_id):
        _validate_segment_id(segment_id)
        return os.path.join(self._subdir("summaries"),
                            segment_id + ".summary.json")

    # -------------------------------------------------------- registry
    def _registry_state(self):
        records = self.registry.read_all()
        state = {"segments": {}, "closed_months": {}, "requests": {},
                 "legacy_set": None, "records": records}
        for rec in records:
            kind = rec.get("record_kind")
            if kind == "REGISTRATION_REQUEST":
                state["requests"][rec["registration_request_id"]] = {
                    "target_month": rec["target_month"], "resolved": None,
                    "creating_segment": None}
            elif kind == "REGISTRATION_CLOSE":
                state["closed_months"][rec["month"]] = rec
            elif kind == "SEGMENT_CREATING":
                state["segments"][rec["segment_id"]] = {
                    "segment_id": rec["segment_id"],
                    "kind": rec["segment_kind"],
                    "file_name": rec["file_name"], "state": "CREATING",
                    "registration_request_id": rec.get("registration_request_id"),
                    "closed_info": None}
                req = state["requests"].get(rec.get("registration_request_id"))
                if req is not None:
                    req["creating_segment"] = rec["segment_id"]
            elif kind == "LEGACY_SEGMENT_REGISTERED":
                state["segments"][rec["segment_id"]] = {
                    "segment_id": rec["segment_id"], "kind": "LEGACY",
                    "file_name": rec["file_name"], "state": "CREATED",
                    "registration_request_id": None, "closed_info": None}
            elif kind == "SEGMENT_CREATED":
                seg = state["segments"].get(rec["segment_id"])
                if seg is not None:
                    seg["state"] = "CREATED"
            elif kind == "SEGMENT_CREATION_DISCARDED":
                seg = state["segments"].get(rec["segment_id"])
                if seg is not None:
                    seg["state"] = "DISCARDED"
            elif kind == "SEGMENT_CLOSED":
                seg = state["segments"].get(rec["segment_id"])
                if seg is not None:
                    seg["state"] = "CLOSED"
                    seg["closed_info"] = rec
            elif kind == "LEGACY_SET_DETERMINED":
                state["legacy_set"] = rec["segment_ids"]
            elif kind == "REGISTRATION_REQUEST_RESOLVED":
                req = state["requests"].get(rec["registration_request_id"])
                if req is not None:
                    req["resolved"] = rec["resolution"]
        return state

    def pending_creating(self):
        state = self._registry_state()
        return [s for s in state["segments"].values()
                if s["state"] == "CREATING"]

    def pending_requests(self):
        state = self._registry_state()
        return {rid: r for rid, r in state["requests"].items()
                if r["resolved"] is None and r["creating_segment"] is None}

    def _check_unregistered_files(self):
        state = self._registry_state()
        known = {s["file_name"] for s in state["segments"].values()}
        segdir = os.path.join(self.root, "segments")
        for name in sorted(os.listdir(segdir)):
            if name.endswith(".jsonl") and name not in known:
                # Legacy segment files legitimately pre-exist and are
                # taken in by the adoption procedure (contract 3.2);
                # any other unregistered segment file is quarantined.
                if LEGACY_RE.match(name[:-len(".jsonl")]):
                    continue
                raise QuarantineError(
                    f"segment file without a registry creation record: {name}",
                    {"reason": "UNREGISTERED_SEGMENT_FILE", "file": name})

    def verify_all(self):
        self.registry.verify()
        self.ledger.verify()
        self._check_unregistered_files()
        return {"registry": "OK", "ledger": "OK", "files": "OK"}

    def total_order(self):
        state = self._registry_state()
        ids = [s["segment_id"] for s in state["segments"].values()
               if s["state"] != "DISCARDED"]
        legacy = sorted(i for i in ids if LEGACY_RE.match(i))
        monthly = sorted(i for i in ids if not LEGACY_RE.match(i))
        return legacy + monthly

    # ---------------------------------------------------------- legacy
    def adopt_legacy_segment(self, segment_id, file_name, now):
        if not LEGACY_RE.match(segment_id):
            raise FailClosedError(f"not a legacy segment id: {segment_id}")
        # R-28: the supplied file name is confined to the legacy
        # basename format and to the segments directory.
        _validate_basename(file_name, LEGACY_FILE_RE,
                           "legacy segment file name")
        state = self._registry_state()
        if state["legacy_set"] is not None:
            raise FailClosedError(
                "legacy set already determined; late registration refused "
                "(contract 3.2)")
        if segment_id in state["segments"]:
            raise FailClosedError(f"segment already registered: {segment_id}")
        path = self._seg_path(file_name)
        if not os.path.exists(path):
            raise FailClosedError(f"legacy segment file not found: {file_name}")
        log = AppendOnlyLog(path)
        # R9-03 (194-REPLY): the registry records
        # "verification": "PASSED" for this adoption, and PASSED
        # means what it says -- the hash chain and the external
        # checkpoint were verified, not merely that the log parsed.
        # The records come from the store's atomic verified read,
        # so the PASSED rests on exactly the records counted here.
        records = log.verify_and_read()
        self.registry.append({
            "record_kind": "LEGACY_SEGMENT_REGISTERED",
            "segment_id": segment_id, "file_name": file_name,
            "record_count": len(records),
            "verification": "PASSED",
            "registered_at_utc": format_utc(now),
        })
        return segment_id

    def determine_legacy_set(self, now):
        state = self._registry_state()
        if state["legacy_set"] is not None:
            raise FailClosedError("legacy set already determined")
        ids = sorted(s for s, v in state["segments"].items()
                     if v["kind"] == "LEGACY")
        self.registry.append({
            "record_kind": "LEGACY_SET_DETERMINED", "segment_ids": ids,
            "determined_at_utc": format_utc(now),
        })
        return ids

    def perform_handoff(self, handoff_at, now):
        state = self._registry_state()
        legacy = [s for s in state["segments"].values()
                  if s["kind"] == "LEGACY" and s["state"] == "CREATED"]
        if len(legacy) != 1:
            raise FailClosedError("handoff requires exactly one open "
                                  "legacy segment")
        seg = legacy[0]
        month = period_id_for(handoff_at, self.policy.timezone)
        start, _end = month_bounds_utc(month, self.policy.timezone)
        if start != handoff_at:
            raise FailClosedError(
                "handoff instant is not a month boundary in the "
                "retention timezone (contract 3.3)")
        log = AppendOnlyLog(self._seg_path(seg["file_name"]))
        # R9-03 (194-REPLY): the handoff boundary judgement below
        # (the last record's instant against the handoff instant)
        # is made over the atomically verified records, never over
        # an unverified read: a chain-broken legacy log refuses
        # here, before any boundary judgement is formed.
        # R10-02 (200-REPLY): the judgement and the close it feeds
        # were two separate verified reads, and a perfectly normal
        # append() landing between them put a record past the
        # handoff boundary into a segment that then closed as
        # verified. The whole sequence now runs under the log's
        # lock -- append() takes the same lock, so no append
        # interleaves between the judgement and the close -- over
        # the one snapshot judged here, which is handed to
        # _close_segment as the expected snapshot: the close
        # re-verifies under the lock and refuses if the log has
        # moved since the judgement (an append that bypassed the
        # lock from inside the holding thread is caught there).
        with log.locked():
            records = log.verify_and_read()
            if records and parse_utc(records[-1]["recorded_at_utc"]) \
                    >= handoff_at:
                raise FailClosedError(
                    "legacy segment holds records at or after the "
                    "handoff instant")
            return self._close_segment(seg["segment_id"], now,
                                       handoff_at=handoff_at,
                                       expected_records=records)

    # --------------------------------------------------------- closing
    def _close_segment(self, segment_id, now, handoff_at=None,
                       expected_records=None):
        state = self._registry_state()
        seg = state["segments"].get(segment_id)
        if seg is None:
            raise FailClosedError(f"unknown segment: {segment_id}")
        log = AppendOnlyLog(self._seg_path(seg["file_name"]))
        # R207-A (207-REPLY): the close is one processing unit with
        # the appends it excludes, so the state validation, the
        # verified read and the SEGMENT_CLOSED append all run under
        # the segment's own lock -- the same lock append_record()
        # holds across its routing re-check and its append. A close
        # therefore runs either entirely before a pending append
        # routes (the append then re-reads the registry under the
        # lock, sees CLOSED, and never lands here) or entirely
        # after it (the verified read below covers the appended
        # record, so the recorded count and tip are the log's).
        # The registry state is re-read under the lock: a state
        # read before the lock was taken is a routing hint, never
        # the basis of the close. On the handoff path the caller
        # already holds this lock; the acquisition is re-entrant
        # within the holding thread.
        with log.locked():
            state = self._registry_state()
            seg = state["segments"].get(segment_id)
            if seg is None:
                raise FailClosedError(f"unknown segment: {segment_id}")
            if seg["state"] == "CLOSED":
                raise FailClosedError(
                    f"segment already closed: {segment_id}")
            if seg["state"] != "CREATED":
                raise FailClosedError(
                    f"segment not in CREATED state: {segment_id} "
                    f"({seg['state']})")
            # R9-03 (194-REPLY): the SEGMENT_CLOSED record below
            # carries "verification": "PASSED" together with the
            # record count and the first/last/tip references taken
            # from these records, so the records are the atomically
            # verified ones: PASSED is recorded only after the
            # chain and the external checkpoint have actually been
            # verified over them.
            records = log.verify_and_read()
            if expected_records is not None:
                # R10-02 (200-REPLY): a caller that already judged
                # a verified snapshot (the handoff boundary
                # judgement) passes it as the expected snapshot.
                # The close covers exactly the judged records or
                # nothing: the log is re-verified here -- under the
                # caller's lock, on the handoff path -- and any
                # movement since the judgement (a different count,
                # a different tip) refuses the close instead of
                # recording PASSED over records the judgement never
                # saw. The close body below is then built from the
                # judged snapshot itself.
                expected_tip = (expected_records[-1]["record_hash"]
                                if expected_records else "0" * 64)
                actual_tip = (records[-1]["record_hash"]
                              if records else "0" * 64)
                if len(records) != len(expected_records) \
                        or actual_tip != expected_tip:
                    raise FailClosedError(
                        "segment log changed after the judgement "
                        "snapshot was taken; the close is refused "
                        "(R10-02)")
                records = expected_records
            tip = records[-1]["record_hash"] if records else "0" * 64
            body = {
                "record_kind": "SEGMENT_CLOSED",
                "segment_id": segment_id,
                "closed_at_utc": format_utc(now),
                "record_count": len(records),
                "first_record_ref": (
                    {"seq": records[0]["seq"],
                     "record_hash": records[0]["record_hash"]}
                    if records else "NONE"),
                "last_record_ref": (
                    {"seq": records[-1]["seq"],
                     "record_hash": records[-1]["record_hash"]}
                    if records else "NONE"),
                "tip_hash": tip,
                "verification": "PASSED",
                "handoff_at_utc": format_utc(handoff_at)
                if handoff_at else None,
            }
            return self.registry.append(body)

    def close_segment(self, segment_id, now):
        return self._close_segment(segment_id, now)

    # -------------------------------------------------------- creation
    def _months_to_close(self, state, target_month):
        monthly_ids = sorted(s for s in state["segments"]
                             if not LEGACY_RE.match(s))
        if not monthly_ids and not state["closed_months"]:
            return []
        first_known = min(monthly_ids + sorted(state["closed_months"]))
        out = []
        if first_known < target_month:
            prev = first_known
            for month in iter_months(first_known, target_month):
                if month == target_month:
                    break
                if month not in state["segments"] \
                        and month not in state["closed_months"]:
                    out.append(month)
                prev = month
        return out

    def _create_segment(self, month, now, request_id=None):
        state = self._registry_state()
        if request_id is None:
            request_id = f"RR-{self.registry.next_seq():06d}"
            self.registry.append({
                "record_kind": "REGISTRATION_REQUEST",
                "registration_request_id": request_id,
                "target_month": month,
                "requested_at_utc": format_utc(now),
            })
            state = self._registry_state()
        # Registration closes for the months in between (basis (a):
        # the registration request record, persisted first).
        for m in self._months_to_close(state, month):
            self.registry.append({
                "record_kind": "REGISTRATION_CLOSE", "month": m,
                "basis_event_ref": request_id,
                "closed_at_utc": format_utc(now),
            })
        # Close the currently open previous monthly segment.
        state = self._registry_state()
        open_prev = [s for s in state["segments"].values()
                     if s["kind"] == "MONTHLY" and s["state"] == "CREATED"
                     and s["segment_id"] < month]
        for seg in open_prev:
            self._close_segment(seg["segment_id"], now)
        file_name = month + ".jsonl"
        start, end = month_bounds_utc(month, self.policy.timezone)
        self.registry.append({
            "record_kind": "SEGMENT_CREATING", "segment_id": month,
            "segment_kind": "MONTHLY", "file_name": file_name,
            "registration_request_id": request_id,
            "coverage_start_utc": format_utc(start),
            "coverage_end_utc": format_utc(end),
            "requested_at_utc": format_utc(now),
        })
        AppendOnlyLog(self._seg_path(file_name))  # creates log + checkpoint
        self.registry.append({
            "record_kind": "SEGMENT_CREATED", "segment_id": month,
            "file_name": file_name, "created_at_utc": format_utc(now),
        })
        return month

    def resolve_creating(self, segment_id, action, now):
        state = self._registry_state()
        seg = state["segments"].get(segment_id)
        if seg is None or seg["state"] != "CREATING":
            raise FailClosedError(f"segment is not CREATING: {segment_id}")
        if action == "discard":
            path = self._seg_path(seg["file_name"])
            for p in (path, path + ".checkpoint.json"):
                if os.path.exists(p):
                    durable_delete(p)
            return self.registry.append({
                "record_kind": "SEGMENT_CREATION_DISCARDED",
                "segment_id": segment_id,
                "reason": "CREATING leftover resolved by discard after "
                          "startup inspection (contract 8.1)",
                "discarded_at_utc": format_utc(now),
            })
        if action == "complete":
            path = self._seg_path(seg["file_name"])
            if not os.path.exists(path):
                raise FailClosedError(
                    "cannot complete creation: segment file does not exist")
            log = AppendOnlyLog(path)
            log.verify()
            return self.registry.append({
                "record_kind": "SEGMENT_CREATED", "segment_id": segment_id,
                "file_name": seg["file_name"],
                "created_at_utc": format_utc(now),
            })
        raise FailClosedError(f"unknown resolve action: {action}")

    def resolve_registration_request(self, request_id, action, now):
        state = self._registry_state()
        req = state["requests"].get(request_id)
        if req is None or req["resolved"] is not None \
                or req["creating_segment"] is not None:
            raise FailClosedError(
                f"registration request is not pending: {request_id}")
        if action == "abandon":
            return self.registry.append({
                "record_kind": "REGISTRATION_REQUEST_RESOLVED",
                "registration_request_id": request_id,
                "resolution": "ABANDONED",
                "resolved_at_utc": format_utc(now),
            })
        if action == "resume":
            self._create_segment(req["target_month"], now,
                                 request_id=request_id)
            return self.registry.append({
                "record_kind": "REGISTRATION_REQUEST_RESOLVED",
                "registration_request_id": request_id,
                "resolution": "RESUMED",
                "resolved_at_utc": format_utc(now),
            })
        raise FailClosedError(f"unknown resolve action: {action}")

    # ---------------------------------------------------------- append
    def _prevalidate(self, record, existing_records):
        pa_schema.validate_record(record)
        if record.get("record_kind") == "EVIDENCE_VERIFICATION":
            pa_schema.validate_verification_event(
                record["payload"], existing_records,
                len(existing_records) + 1)

    def append_record(self, record, now):
        """Route a Phase A record to its segment (contract 3.5, 3.9):
        legacy segment while it is open, otherwise the monthly segment
        of the record's recorded_at month, created lazily by the
        section 8.1 procedure. A record rejected by Phase A validation
        never triggers creation.

        The routing decision and the append it drives are one
        processing unit (audit EVP/1-20261207-207-REPLY, R207-A).
        Through rev11 the target segment was selected from the
        registry state and appended to afterwards, as two separate
        steps with no lock held between them: a writer that had
        selected the open legacy segment and paused before its
        append resumed after a handoff had closed that segment,
        and the append landed in the closed segment -- past the
        handoff boundary, against a SEGMENT_CLOSED that counted
        fewer records than the log then held. The selection is
        therefore re-made under the candidate segment's own lock:
        the registry is re-read after the lock is taken, the
        append proceeds only while the segment is still CREATED,
        and the lock is held across the read, the validation and
        the append itself. The handoff and every other close take
        the same lock (see _close_segment), so a close either runs
        entirely before the selection -- and this call re-routes
        over the fresh state, never into the closed segment -- or
        entirely after the append, judging a log that already
        contains this record. A routing that changed while this
        call waited for the lock is re-run over the fresh state;
        a routing that will not settle refuses, fail closed."""
        for _attempt in range(4):
            stored = self._append_record_once(record, now)
            if stored is not None:
                return stored
        raise FailClosedError(
            "append routing changed repeatedly while waiting for "
            "the target segment; refused (R207-A)")

    def _append_record_once(self, record, now):
        """One routing attempt for append_record(). Returns the
        stored record, or None when the routing changed while this
        attempt waited for the target segment's lock and the whole
        routing must be re-run over the fresh registry state."""
        state = self._registry_state()
        legacy_open = [s for s in state["segments"].values()
                       if s["kind"] == "LEGACY" and s["state"] == "CREATED"]
        if legacy_open:
            seg = legacy_open[0]
            log = AppendOnlyLog(self._seg_path(seg["file_name"]))
            with log.locked():
                current = self._registry_state()["segments"].get(
                    seg["segment_id"])
                if current is None or current["kind"] != "LEGACY" \
                        or current["state"] != "CREATED":
                    return None
                existing = log.read_all()
                self._prevalidate(record, existing)
                return log.append(record)
        month = period_id_for(parse_utc(record["recorded_at_utc"]),
                              self.policy.timezone)
        seg = state["segments"].get(month)
        if seg is not None and seg["state"] == "CREATING":
            raise FailClosedError(
                f"segment {month} is CREATING (pending resolution)")
        if seg is not None and seg["state"] == "CLOSED":
            raise FailClosedError(
                f"segment {month} is closed; retroactive append refused")
        if seg is None or seg["state"] == "DISCARDED":
            if month in state["closed_months"]:
                raise FailClosedError(
                    f"month {month} is registration-closed; retroactive "
                    "registration refused (contract 8.1)")
            self._prevalidate(record, [])
            self._create_segment(month, now)
            seg = self._registry_state()["segments"][month]
        log = AppendOnlyLog(self._seg_path(seg["file_name"]))
        with log.locked():
            current = self._registry_state()["segments"].get(month)
            if current is None or current["state"] != "CREATED":
                return None
            existing = log.read_all()
            self._prevalidate(record, existing)
            return log.append(record)

    # ---------------------------------------------------------- reading
    def segment_meta(self, segment_id):
        state = self._registry_state()
        seg = state["segments"].get(segment_id)
        if seg is None:
            raise FailClosedError(f"unknown segment: {segment_id}")
        if seg["kind"] == "MONTHLY":
            start, end = month_bounds_utc(segment_id, self.policy.timezone)
            return {"segment_id": segment_id, "segment_kind": "MONTHLY",
                    "coverage_start": start, "coverage_end": end,
                    "file_name": seg["file_name"]}
        stage = self.period_stage(segment_id)
        if stage >= 2:
            seal = next(r for r in self._period_ledger(segment_id)
                        if r.get("record_kind") == "SEAL"
                        and r.get("from_stage") == 0)
            return {"segment_id": segment_id, "segment_kind": "LEGACY",
                    "coverage_start": parse_utc(seal["coverage_start"]["utc"]),
                    "coverage_end": parse_utc(seal["coverage_end"]["utc"]),
                    "file_name": seg["file_name"]}
        records = self.segment_records(segment_id)
        if not records:
            raise FailClosedError(f"legacy segment is empty: {segment_id}")
        start = parse_utc(records[0]["recorded_at_utc"])
        closed = seg.get("closed_info") or {}
        if closed.get("handoff_at_utc"):
            end = parse_utc(closed["handoff_at_utc"])
        else:
            end = parse_utc(records[-1]["recorded_at_utc"])
        return {"segment_id": segment_id, "segment_kind": "LEGACY",
                "coverage_start": start, "coverage_end": end,
                "file_name": seg["file_name"]}

    def _records_stage0(self, seg):
        log = AppendOnlyLog(self._seg_path(seg["file_name"]))
        # R-190-A: read_all() alone validates only the schema
        # versions of the existing records; it does not verify the
        # hash chain or the external checkpoint. The log is verified
        # explicitly here, so no caller -- above all the Stage 0->1
        # transition, which records "segment_verification: PASSED"
        # on the strength of these records -- ever proceeds over a
        # log whose integrity was never established. A log that is
        # still readable as JSON but whose chain is broken is
        # refused here, before any transition step runs.
        # R9-01 (194-REPLY): the verification and the read are the
        # store's single atomic verify_and_read(), not a verify()
        # followed by a read_all(). The rev9 pair still re-read the
        # file between the two calls, and the audit replaced the
        # log in that gap and received the replaced records.
        return log.verify_and_read()

    def _restore_bundle(self, segment_id, bundle_bytes=None):
        _validate_segment_id(segment_id)
        # R9-02 (194-REPLY): a caller that has already hash-checked
        # a bundle passes those very bytes in, and the restore runs
        # over them; the bundle is re-read from disk only when no
        # bytes are supplied. Re-reading inside the restore would
        # reopen the gap the audit exploited -- the bytes whose
        # SHA-256 matched the seal and the bytes actually restored
        # could be two different bundles.
        data = bundle_bytes if bundle_bytes is not None \
            else read_bytes(self._bundle_path(segment_id))
        files = _unbundle(data)
        scratch_root = self._subdir("scratch")
        scratch = os.path.join(scratch_root, segment_id)
        # R-28 (181-REPLY): the per-segment scratch directory must be
        # a real directory inside the manager root. A symbolic link
        # planted there is refused, never followed: with only
        # realpath containment, the link target would be accepted as
        # the legitimate restore location and the restore would write
        # outside the scratch area.
        if os.path.islink(scratch):
            raise FailClosedError(
                f"scratch directory of {segment_id} is a symbolic link")
        os.makedirs(scratch, exist_ok=True)
        _assert_dir_boundary(self.root, scratch)
        state = self._registry_state()
        file_name = state["segments"][segment_id]["file_name"]
        # R-28: a bundle may only carry the segment log and its
        # checkpoint, each written inside the scratch directory.
        allowed = {file_name, file_name + ".checkpoint.json"}
        if file_name not in files or not set(files) <= allowed:
            raise FailClosedError(
                f"bundle of {segment_id} carries unexpected entries: "
                f"{sorted(files)}")
        for name, content in files.items():
            # Re-verify the boundary immediately before each write.
            _assert_dir_boundary(self.root, scratch)
            durable_write_bytes(
                _safe_child_path(scratch, name, _BUNDLE_ENTRY_RE,
                                 "bundle entry name"), content)
        return AppendOnlyLog(os.path.join(scratch, file_name))

    def _records_from_bundle(self, segment_id, bundle_bytes):
        """The records of a Stage 1 segment, verified over the
        bundle bytes themselves (R10-01, 200-REPLY).

        Rev10 restored the bundle into the scratch directory and
        verified the scratch log there; the audit appended a
        perfectly valid record to the scratch log between the
        restore and the verified read and received a record the
        seal never covered -- the verified object and the returned
        object were the scratch files, not the sealed bundle. The
        records are now parsed and verified from the bundle's own
        log bytes, against the bundle's own checkpoint, through
        the store's verify_snapshot(): the bundle is the sealed
        object, so the records returned are the sealed records,
        whatever the state of any scratch copy. The bundle's entry
        set is confined exactly as the restore confines it."""
        files = _unbundle(bundle_bytes)
        state = self._registry_state()
        file_name = state["segments"][segment_id]["file_name"]
        allowed = {file_name, file_name + ".checkpoint.json"}
        if file_name not in files or not set(files) <= allowed:
            raise FailClosedError(
                f"bundle of {segment_id} carries unexpected entries: "
                f"{sorted(files)}")
        return AppendOnlyLog.verify_snapshot(
            files[file_name], files.get(file_name + ".checkpoint.json"))

    def _seal_for(self, segment_id, from_stage):
        for rec in self._period_ledger(segment_id):
            if rec.get("record_kind") == "SEAL" \
                    and rec.get("from_stage") == from_stage:
                return rec
        return None

    def verify_summary_against_seal(self, segment_id, seal):
        """Contract 8.2 reading verification (audit 179-REPLY R-26):
        the stored summary must hash to the seal's summary_sha256 and
        correspond to the seal semantically (binding, record count,
        coverage boundaries, first/last record references). Returns
        the verified summary dict."""
        if seal is None:
            raise FailClosedError(f"no seal to verify {segment_id} against")
        summary, digest = summary_mod.read_summary_file(
            self._summary_path(segment_id))
        if digest != seal["summary_sha256"]:
            raise FailClosedError(
                f"summary of {segment_id} does not match its seal "
                "(summary_sha256)")
        mismatches = []
        if summary.get("summary_binding_id") != seal["summary_binding_id"]:
            mismatches.append("summary_binding_id")
        if summary.get("period_id") != segment_id:
            mismatches.append("period_id")
        if summary.get("segment_kind") != seal["segment_kind"]:
            mismatches.append("segment_kind")
        if summary.get("original_record_count") \
                != seal["original_record_count"]:
            mismatches.append("original_record_count")
        if summary.get("coverage_start") != seal["coverage_start"]:
            mismatches.append("coverage_start")
        if summary.get("coverage_end") != seal["coverage_end"]:
            mismatches.append("coverage_end")
        if summary.get("first_record_ref") != seal["first_record_ref"]:
            mismatches.append("first_record_ref")
        if summary.get("last_record_ref") != seal["last_record_ref"]:
            mismatches.append("last_record_ref")
        if mismatches:
            raise FailClosedError(
                f"summary of {segment_id} does not correspond to its "
                f"seal: {', '.join(mismatches)}")
        return summary

    def segment_records(self, segment_id):
        """Records of a Stage 0 or Stage 1 segment, always verified
        (contract 8.2). Refused at Stage >= 2. At Stage 0 the
        original log itself is verified -- hash chain and external
        checkpoint -- before its records are returned (R-190-A).
        At Stage 1 the compressed original is verified against the
        seal's compressed_original_sha256 and the summary against
        the seal before anything is restored (R-26), and the
        log is then verified in its own right (chain and
        checkpoint) -- over the bundle bytes themselves, not over
        the scratch restore -- before its records are returned
        (R-190-A, R10-01)."""
        stage = self.period_stage(segment_id)
        state = self._registry_state()
        seg = state["segments"][segment_id]
        if stage == 0:
            return self._records_stage0(seg)
        if stage == 1:
            seal = self._seal_for(segment_id, 0)
            bundle_bytes = read_bytes(self._bundle_path(segment_id))
            if seal is None \
                    or sha256_hex(bundle_bytes) \
                    != seal["compressed_original_sha256"]:
                raise FailClosedError(
                    f"compressed original of {segment_id} does not "
                    "match its seal (compressed_original_sha256)")
            self.verify_summary_against_seal(segment_id, seal)
            # The restore still materializes the scratch working
            # copy, and its refusals stand (a scratch directory
            # planted as a symbolic link is refused here, R-28) --
            # but the records returned below are NOT read from it.
            self._restore_bundle(segment_id,
                                 bundle_bytes=bundle_bytes)
            # R-190-A: the restored log itself is verified (hash
            # chain + external checkpoint), not merely read back.
            # The bundle-hash and summary checks above bind the
            # bundle to the seal, but only verification establishes
            # that the log's own chain and checkpoint are intact.
            # R9-01/R9-02 (194-REPLY): the restore ran over the
            # very bytes whose SHA-256 was checked against the
            # seal above (no re-read inside the restore), and the
            # bundle on disk is read once more and re-checked
            # against the seal before anything is returned.
            # R10-01 (200-REPLY): the verification and the return
            # now run over the bundle bytes themselves, through
            # verify_snapshot() -- rev10 verified the scratch
            # restore instead, and the audit appended a valid
            # record to the scratch log after the restore and
            # received a record the seal never covered. The state
            # of the scratch copy, before, during or after the
            # restore, cannot influence what is returned here.
            records = self._records_from_bundle(segment_id,
                                                bundle_bytes)
            if sha256_hex(read_bytes(self._bundle_path(segment_id))) \
                    != seal["compressed_original_sha256"]:
                raise FailClosedError(
                    f"compressed original of {segment_id} changed "
                    "during the verified read; the snapshot is "
                    "refused (R9-02)")
            return records
        raise FailClosedError(
            f"segment {segment_id} is at stage {stage}; raw records are "
            "no longer available")

    def verify_segment(self, segment_id):
        """Per-segment integrity verification, callable from the
        retention layer's public surface for watcher use (R-190-A).

        Stage 0: the original log itself is verified -- hash chain
        and external checkpoint, through the Phase A store's
        verify(). Stage 1: the combination of segment_records() --
        the compressed original against the seal's
        compressed_original_sha256, the summary against the seal,
        and the restored log's own verify(). Returns a status dict
        on success; raises FailClosedError on any mismatch. At
        Stage >= 2 the raw records no longer exist by design, so
        there is no log left to verify; that is reported as
        NOT_APPLICABLE, not papered over as a pass."""
        state = self._registry_state()
        seg = state["segments"].get(segment_id)
        if seg is None:
            raise FailClosedError(f"unknown segment: {segment_id}")
        stage = self.period_stage(segment_id)
        if stage == 0:
            log = AppendOnlyLog(self._seg_path(seg["file_name"]))
            log.verify()
            return {"segment_id": segment_id, "stage": 0,
                    "log_verification": "PASSED"}
        if stage == 1:
            self.segment_records(segment_id)
            return {"segment_id": segment_id, "stage": 1,
                    "log_verification": "PASSED"}
        return {"segment_id": segment_id, "stage": stage,
                "log_verification": "NOT_APPLICABLE"}

    def verify_all_segments(self):
        """Watcher entry point (R-190-A): verify_segment() over
        every segment in total order. A segment that fails is
        reported FAILED with its reason; one segment's failure does
        not suppress the verification of the others."""
        out = {}
        for segment_id in self.total_order():
            try:
                out[segment_id] = self.verify_segment(segment_id)
            except Exception as exc:  # noqa: BLE001
                out[segment_id] = {
                    "segment_id": segment_id,
                    "stage": self.period_stage(segment_id),
                    "log_verification": "FAILED",
                    "reason": f"{type(exc).__name__}: {exc}"}
        return out

    # ---------------------------------------------------------- history
    def history_for(self, segment_id):
        """(keys, complete) of all segments before segment_id in the
        total order (contract 3.6, 5.2). History is complete only while
        every prior segment is at Stage 0 or 1."""
        order = self.total_order()
        keys = set()
        complete = True
        for other in order:
            if other == segment_id:
                break
            stage = self.period_stage(other)
            if stage <= 1:
                keys |= summary_mod.keys_from_records(
                    self.segment_records(other))
            elif stage == 2:
                summary = self.verify_summary_against_seal(
                    other, self._seal_for(other, 1))
                keys |= summary_mod.keys_from_summary(summary)
                complete = False
            else:
                complete = False
        return keys, complete

    def empty_month_determinable(self, month):
        """Contract 8.1: an empty month is determinable only when the
        month has ended, no segment exists for it, and a registration
        close record exists whose basis reference points at an
        already-persisted record."""
        state = self._registry_state()
        if month in state["segments"]:
            return False
        close = state["closed_months"].get(month)
        if close is None:
            return False
        basis = close.get("basis_event_ref")
        seqs = {r["seq"] for r in state["records"]}
        ids = set()
        for r in state["records"]:
            if r.get("registration_request_id"):
                ids.add(r["registration_request_id"])
            if r.get("record_kind") == "TRANSITION":
                ids.add(r.get("transition_id"))
        if basis not in ids:
            return False
        basis_rec = next(r for r in state["records"]
                         if r.get("registration_request_id") == basis
                         or r.get("transition_id") == basis)
        return basis_rec["seq"] < close["seq"]

    # --------------------------------------------------- ledger queries
    def ledger_records(self):
        return self.ledger.read_all()

    def _period_ledger(self, segment_id):
        return [r for r in self.ledger.read_all()
                if r.get("period_id") == segment_id]

    def period_stage(self, segment_id):
        recs = self._period_ledger(segment_id)
        seals = {r["from_stage"]: r for r in recs
                 if r.get("record_kind") == "SEAL"}
        confirmed = {r["transition_id"] for r in recs
                     if r.get("record_kind") == "TRANSITION"
                     and r.get("phase") == "確定"}
        stage = 0
        if 0 in seals:
            stage = 1
        if 1 in seals:
            if seals[1]["transition_id"] not in confirmed:
                return stage  # seal persisted, confirmation outstanding
            stage = 2
        if 2 in seals:
            tombs = [r for r in recs if r.get("record_kind") == "TOMBSTONE"
                     and r.get("tombstone_state") == "CONFIRMED"]
            if seals[2]["transition_id"] in confirmed and tombs:
                stage = 3
        return stage

    def send_anchor(self, now):
        if self.anchor_store is None:
            raise FailClosedError("no anchor store configured")
        records, tip = self.ledger.verify()
        insp = self.ledger.inspect()
        return self.anchor_store.send(
            ledger_record_count=len(records), ledger_tip_hash=tip,
            checkpoint_sha256=insp.checkpoint_sha256, sent_at_utc=now)


# ------------------------------------------------------------ bundles
def _bundle(files: dict, level: int) -> bytes:
    out = b""
    for name in sorted(files):
        data = files[name]
        out += name.encode("utf-8") + b"\n" + str(len(data)).encode() + b"\n" + data
    return zlib.compress(out, level)


def _unbundle(data: bytes) -> dict:
    """Inverse of _bundle, with the entry boundary enforced (R-28):
    entry names must be permitted basenames, duplicates are refused,
    declared sizes must match the bytes actually present, and the
    framing must consume the payload exactly."""
    try:
        raw = zlib.decompress(data)
    except zlib.error as exc:
        raise FailClosedError(f"bundle does not decompress: {exc}") from exc
    files = {}
    pos = 0
    while pos < len(raw):
        try:
            nl = raw.index(b"\n", pos)
            name = raw[pos:nl].decode("utf-8")
            nl2 = raw.index(b"\n", nl + 1)
            size = int(raw[nl + 1:nl2])
        except (ValueError, UnicodeDecodeError) as exc:
            raise FailClosedError(
                f"malformed bundle framing: {exc}") from exc
        _validate_basename(name, _BUNDLE_ENTRY_RE, "bundle entry name")
        if name in files:
            raise FailClosedError(f"duplicate bundle entry: {name!r}")
        if size < 0 or nl2 + 1 + size > len(raw):
            raise FailClosedError(
                f"bundle entry size mismatch: {name!r} declares {size} "
                "bytes beyond the payload")
        files[name] = raw[nl2 + 1:nl2 + 1 + size]
        pos = nl2 + 1 + size
    if pos != len(raw):
        raise FailClosedError("bundle framing does not consume the payload")
    return files
