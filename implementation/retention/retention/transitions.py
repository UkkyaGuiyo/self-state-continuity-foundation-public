"""Stage transitions, state judgement and transition recovery.

Implements contract 4.5 (eligibility and approvals), 7.1-7.3 (seals,
tombstones, transition history), 9.1 (Stage 0->1), 9.2 (Stage 1->2,
including the restart state-judgement table and its recovery paths),
9.3 (Stage 2->3, likewise), 9.4 (the tick entry point), 8.2 (reading)
and 10 (derivation feasibility).

Direct stage jumps are impossible: every transition function requires
the period to be at exactly its from-stage, requires eligibility
(elapsed time decided by policy; unset means never eligible), and for
Stage 1->2 / 2->3 requires a per-period approval recorded at or after
the eligibility instant. A transition with an open attempt (a start
record without a closing record) refuses to start again; the judge /
recover functions handle the restart windows instead.

Commit-time records (contract audit 182-REPLY R-25-A): the contract's
logical determination point of a transition is the instant the
determination record's own append -- write, fsync, checkpoint update
and read-back confirmation -- completes (section 9.1 step 8 for the
Stage 0->1 seal; section 9.2 step 6 (iii) / 9.3 step 7 (iii) for the
phase=確定 records of the irreversible transitions). A record cannot
carry an instant read after its own append, so the elapsed-time
origins (T12, T23) are NOT taken from the determination record's own
executed_at. Instead, immediately after the determination record's
append returns, a commit-time record (phase=確定時刻) is appended to
the same ledger, carrying a clock reading taken at that point and a
reference (seq + record_hash) to the determination record it
certifies. That reading is never earlier than the determination
point, so an eligibility origin derived from it can never make the
next stage eligible early -- provided the time source does not move
backwards (the system clock is not monotonic; the operational
condition is stated in the rev5 report). A transition whose
commit-time record is missing (a crash in the window between the
two appends) is treated as not yet time-determined: eligibility
fails closed until ensure_commit_time() completes the record --
with a reading taken at completion time, which is later still,
never earlier. A completed origin therefore means "the first
instant at which the determination could be recorded as complete",
not the determination instant itself; after a crash-and-recovery
gap the origin is the recovery-time reading, which postpones
eligibility (the conservative direction), as the rev5 report
states explicitly.

Semantic verification of the certification (contract audit
184-REPLY R-25-B): a commit-time record is only ever used after
_verified_commit_time_record() has matched it against the
determination record it claims to certify -- target_record seq /
record_hash / record_kind / phase, and the transition_id, seal_id,
summary_binding_id, period and stage fields. A missing reference, a
mismatch, or more than one commit-time record for the same target
fails closed; an invalid existing record is never "repaired" by
appending a fresh one over it.

Candidate discovery is part of that verification (contract audit
185-REPLY R-25-B): a record counts as a candidate for a target when
it carries the target's transition_id OR when its target_record
reference points at the target (seq or record_hash match).
Discovery keyed on the transition_id alone would let a record that
references the right target under a wrong transition_id escape
detection entirely, and ensure would then append a second
certification for the same target. Discovery is therefore
deliberately generous -- every record claiming any relation to the
target becomes a candidate -- and the strict verification decides:
exactly one candidate, fully matching, is required.

Candidate discovery is separated from form verification (contract
audit 186-REPLY R-25-C): the rev6 discovery still pre-filtered the
ledger on record_kind == TRANSITION and phase == 確定時刻 -- the
very fields the strict verification exists to judge -- before
either discovery key was consulted. A record carrying a correct
target_record under a falsified record_kind or phase therefore
escaped detection exactly as the wrong-transition_id record had,
and ensure_commit_time() appended a fresh certification over it.
A field under verification must never double as a discovery
precondition. Discovery now keys only on the identity claims a
certification makes -- the transition_id it carries and the
target_record reference it bears -- and never on record_kind or
phase; the strict verification in _verified_commit_time_record()
judges record_kind and phase explicitly, as fields under
verification like every other.

The same separation applies to the field's presence itself
(contract audit 187-REPLY R-25-C residual): discovery judged
"bears a target_record field" by the field's value not being
None, so a record with an explicitly null target_record -- the
field present, its value null -- escaped discovery exactly as
the falsified-form records had, and ensure appended over it.
Presence is now judged by presence ("target_record" in rec);
what the value is, is for the strict verification to judge.
"""
import os

from . import classify as classify_mod
from . import summary as summary_mod
from .errors import (ApprovalError, FailClosedError, NotEligibleError,
                     QuarantineError, SimulatedCrash)
from .manager import _bundle, _unbundle
from .util import (add_months, dual_time, durable_delete,  # noqa: E402
                   durable_write_bytes, format_utc, parse_utc,
                   period_id_for, read_bytes, sha256_hex)

# The Phase A store raises its own FailClosedError class (a separate
# class from retention.errors.FailClosedError, with the same
# semantics). Segment-log verification failures surface as that
# class, so the tick entry point below names both.
from phase_a.errors import FailClosedError as PhaseAFailClosedError  # noqa: E402
from phase_a.store import AppendOnlyLog  # noqa: E402


# ------------------------------------------------------------- helpers
def _completion_now(mgr):
    """The instant of a transition's logical determination point
    (contract audit 179-REPLY R-25, 181-REPLY R-25): always a reading
    of the manager's time source, taken at the determination point
    itself, never the request instant the caller passed in. The
    manager's time source defaults to the system clock, so a normally
    constructed manager cannot silently record the request instant
    as a completion instant; a source that yields no reading fails
    closed."""
    ts = getattr(mgr, "time_source", None)
    if ts is None:
        raise FailClosedError(
            "manager carries no time source; a completion instant "
            "cannot be established")
    t = ts()
    if t is None:
        raise FailClosedError(
            "the manager's time source yielded no reading at a "
            "determination point")
    return t


def _compression_block(mgr):
    """Compression method and concrete library versions, recorded in
    the policy and in every seal (R-29)."""
    p = mgr.policy
    return {"name": p.compression_name, "level": p.compression_level,
            "library": p.compression_library,
            "zlib_version": p.compression_zlib_version,
            "zlib_runtime_version": p.compression_zlib_runtime_version}


def _seal(mgr, segment_id, from_stage):
    for rec in mgr._period_ledger(segment_id):
        if rec.get("record_kind") == "SEAL" and rec.get("from_stage") == from_stage:
            return rec
    return None


def _binding(mgr, segment_id):
    for rec in mgr._period_ledger(segment_id):
        if rec.get("summary_binding_id") not in (None, "NONE"):
            return rec["summary_binding_id"]
    return None


def _open_attempt(mgr, segment_id, from_stage):
    recs = mgr._period_ledger(segment_id)
    closed = {r["transition_id"] for r in recs
              if r.get("record_kind") == "TRANSITION"
              and r.get("phase") in ("確定", "中止")}
    for rec in recs:
        if rec.get("record_kind") == "TRANSITION" \
                and rec.get("phase") == "開始" \
                and rec.get("from_stage") == from_stage \
                and rec["transition_id"] not in closed:
            return rec
    return None


def _eligible_from(mgr, segment_id, from_stage):
    """(eligible_from_datetime, reason). reason is None when eligible
    in principle (the caller compares against now)."""
    months = mgr.policy.elapsed_months_for(from_stage)
    if months is None:
        return None, "ELAPSED_TIME_UNSET"
    if from_stage == 0:
        base = mgr.segment_meta(segment_id)["coverage_end"]
    elif from_stage == 1:
        seal = _seal(mgr, segment_id, 0)
        if seal is None:
            return None, "STAGE1_COMPLETION_MISSING"
        # R-25-A: T12 runs from the seal's commit-time record (the
        # reading taken after the seal append completed), never from
        # the seal's own executed_at, which is read before its
        # append. No commit-time record: not yet time-determined.
        # R-25-B: the record is used only after it has been verified
        # to certify this seal; an invalid one fails closed here.
        ct = _verified_commit_time_record(mgr, segment_id, seal)
        if ct is None:
            return None, "STAGE1_COMMIT_TIME_MISSING"
        base = parse_utc(ct["executed_at_utc"])
    else:
        recs = mgr._period_ledger(segment_id)
        seal = _seal(mgr, segment_id, 1)
        confirm = next((r for r in recs
                        if r.get("record_kind") == "TRANSITION"
                        and r.get("phase") == "確定"
                        and seal is not None
                        and r["transition_id"] == seal["transition_id"]), None)
        if confirm is None:
            return None, "STAGE2_COMPLETION_MISSING"
        # R-25-A: T23 runs from the confirmation record's commit-time
        # record, for the same reason as T12 above. R-25-B: verified
        # against the confirmation record before use.
        ct = _verified_commit_time_record(mgr, segment_id, confirm)
        if ct is None:
            return None, "STAGE2_COMMIT_TIME_MISSING"
        base = parse_utc(ct["executed_at_utc"])
    return add_months(base, months, mgr.policy.timezone), None


def _require_eligibility(mgr, segment_id, from_stage, now):
    eligible_from, reason = _eligible_from(mgr, segment_id, from_stage)
    if eligible_from is None:
        raise NotEligibleError(
            f"transition {from_stage}->{from_stage + 1} for {segment_id} "
            f"is not eligible: {reason}")
    if now < eligible_from:
        raise NotEligibleError(
            f"transition {from_stage}->{from_stage + 1} for {segment_id} "
            f"becomes eligible at {format_utc(eligible_from)}")
    return eligible_from


def _require_approval(mgr, segment_id, from_stage, eligible_from):
    for a in mgr.approvals:
        if a.get("segment_id") == segment_id \
                and a.get("from_stage") == from_stage \
                and a.get("to_stage") == from_stage + 1 \
                and parse_utc(a["approved_at_utc"]) >= eligible_from:
            return a
    raise ApprovalError(
        f"no valid per-period approval for {segment_id} "
        f"{from_stage}->{from_stage + 1} (approvals before the "
        "eligibility instant do not count, contract 4.5)")


def _delayed(mgr, segment_id):
    """Returns a validated delay basis dict when a backpropagation
    delay directive applies to this segment, else None. An unusable
    directive fails closed (contract 11: protection requires a
    traceable basis)."""
    directives = [d for d in mgr.delay_directives
                  if d.get("segment_id") == segment_id]
    if not directives:
        return None
    derivations_by_id = {d["derivation_id"]: d for d in mgr.derivations}
    attachments = [a for a in mgr.signal_attachments
                   if a.get("segment_id") == segment_id]
    basis = None
    for d in directives:
        basis = classify_mod.validate_delay_basis(
            d.get("basis"), derivations_by_id=derivations_by_id,
            segment_signal_attachments=attachments)
    return basis


def _validated_protections(mgr, segment_id, records):
    by_hash = {(r["seq"], r["record_hash"]): r for r in records}
    derivations_by_id = {d["derivation_id"]: d for d in mgr.derivations}
    attachments = {(a["segment_id"], a["record_seq"], a["record_hash"]): a
                   for a in mgr.signal_attachments}
    out = {}
    for p in mgr.protections:
        if p.get("segment_id") != segment_id:
            continue
        if (p["record_seq"], p["record_hash"]) not in by_hash:
            raise FailClosedError(
                f"protection targets a record outside {segment_id}")
        out[p["record_seq"]] = classify_mod.validate_granularity_protection(
            p, derivations_by_id=derivations_by_id,
            signal_attachments_by_ref=attachments)
    return out


def _attachments_for(mgr, segment_id):
    return [a for a in mgr.signal_attachments
            if a.get("segment_id") == segment_id]


def _ensure_registration_close(mgr, month, basis_ref, now):
    state = mgr._registry_state()
    if month in state["segments"]:
        raise FailClosedError(
            f"month {month} has a segment; it is not an empty period")
    if month in state["closed_months"]:
        return
    mgr.registry.append({
        "record_kind": "REGISTRATION_CLOSE", "month": month,
        "basis_event_ref": basis_ref, "closed_at_utc": format_utc(now),
    })


def _months_between(mgr, prev_id, segment_id):
    if prev_id is None:
        return []
    order = mgr.total_order()
    prev_meta = mgr.segment_meta(prev_id)
    if prev_meta["segment_kind"] == "MONTHLY":
        first = _next_month(prev_id)
    else:
        first = period_id_for(prev_meta["coverage_end"], mgr.policy.timezone)
    out = []
    month = first
    while month < segment_id:
        out.append(month)
        month = _next_month(month)
    return out


def _next_month(period_id):
    y, m = (int(p) for p in period_id.split("-"))
    m += 1
    if m == 13:
        y, m = y + 1, 1
    return f"{y:04d}-{m:02d}"


def _previous_anchor(mgr, segment_id):
    order = mgr.total_order()
    idx = order.index(segment_id)
    if idx == 0:
        return None, "NONE"
    prev = order[idx - 1]
    seal = _seal(mgr, prev, 0)
    if seal is None:
        raise FailClosedError(
            f"previous period {prev} has no anchor seal; seal creation "
            "stops here (contract 7.1 stop rule)")
    return prev, seal["record_hash"]


def _transition_start(mgr, *, segment_id, seg_kind, from_stage, to_stage,
                      transition_id, seal_id, binding, approval_ref, now,
                      verification, deletion_targets, backprop_bases=()):
    return mgr.ledger.append({
        "record_kind": "TRANSITION",
        "record_schema": mgr.policy.transition_schema_version,
        "transition_id": transition_id, "seal_id": seal_id,
        "summary_binding_id": binding, "period_id": segment_id,
        "segment_kind": seg_kind, "phase": "開始",
        "from_stage": from_stage, "to_stage": to_stage,
        "executed_at_utc": format_utc(now),
        "program_version": mgr.policy.program_version,
        "policy_version": mgr.policy.version,
        "approval_ref": approval_ref if approval_ref else "NONE",
        "verification": verification,
        "deletion_targets": deletion_targets,
        "backpropagation_basis": list(backprop_bases),
        "result": None, "reason": None,
    })


def _transition_close(mgr, *, segment_id, seg_kind, from_stage, to_stage,
                      transition_id, seal_id, binding, approval_ref, now,
                      phase, result=None, reason=None):
    return mgr.ledger.append({
        "record_kind": "TRANSITION",
        "record_schema": mgr.policy.transition_schema_version,
        "transition_id": transition_id, "seal_id": seal_id,
        "summary_binding_id": binding, "period_id": segment_id,
        "segment_kind": seg_kind, "phase": phase,
        "from_stage": from_stage, "to_stage": to_stage,
        "executed_at_utc": format_utc(now),
        "program_version": mgr.policy.program_version,
        "policy_version": mgr.policy.version,
        "approval_ref": approval_ref if approval_ref else "NONE",
        "verification": {}, "deletion_targets": [],
        "backpropagation_basis": [], "result": result, "reason": reason,
    })


def _append_commit_time(mgr, *, segment_id, target):
    """Append the commit-time record (phase=確定時刻) certifying a
    determination record (R-25-A). The caller invokes this only after
    the target record's append has returned -- i.e. after its write,
    fsync, checkpoint update and read-back confirmation have all
    completed -- so the reading taken here is never earlier than the
    contract's logical determination point of that record. Recorded
    instants are second-precision; that precision is this
    implementation's format_utc() specification, not a contract
    prescription (contract 6.1 defines the summary schema format --
    the rev4 report's citation of it for time precision was an
    error, corrected in rev5). At that precision a reading taken
    after completion never precedes the determination point either.
    The guarantee also presumes the time source does not move
    backwards: the system clock is not a monotonic clock, so a
    backwards step (e.g. an NTP correction) between the target
    append and this reading could invert the recorded order. That
    operational condition is stated in the rev5 report."""
    now = _completion_now(mgr)
    return mgr.ledger.append({
        "record_kind": "TRANSITION",
        "record_schema": mgr.policy.transition_schema_version,
        "transition_id": target["transition_id"],
        "seal_id": target["seal_id"],
        "summary_binding_id": target["summary_binding_id"],
        "period_id": segment_id,
        "segment_kind": target["segment_kind"],
        "phase": "確定時刻",
        "from_stage": target["from_stage"],
        "to_stage": target["to_stage"],
        "executed_at_utc": format_utc(now),
        "program_version": mgr.policy.program_version,
        "policy_version": mgr.policy.version,
        "approval_ref": target.get("approval_ref") or "NONE",
        "verification": {},
        "deletion_targets": [],
        "backpropagation_basis": [],
        "result": "COMMITTED", "reason": None,
        "target_record": {
            "record_kind": target["record_kind"],
            "phase": target.get("phase") or "NONE",
            "seq": target["seq"],
            "record_hash": target["record_hash"],
        },
    })


def _commit_time_record(mgr, segment_id, transition_id):
    """The first raw commit-time record of a transition, or None.
    Unverified lookup: callers that act on the record must use
    _verified_commit_time_record() instead (R-25-B)."""
    for rec in mgr._period_ledger(segment_id):
        if rec.get("record_kind") == "TRANSITION" \
                and rec.get("phase") == "確定時刻" \
                and rec.get("transition_id") == transition_id:
            return rec
    return None


def _commit_time_candidates(mgr, segment_id, target):
    """All raw records that claim to certify `target` (a
    determination record), however malformed the claim.

    Discovery is separated from form verification (contract audit
    186-REPLY R-25-C): record_kind and phase are fields the strict
    verification exists to judge, so they are never used as
    discovery preconditions -- keying discovery on them would let
    a record that falsifies exactly one of them escape detection
    entirely, and _ensure_commit_time_for() would append a fresh
    certification over it. Discovery keys only on the two identity
    claims a certification makes:

    - its target_record reference points at the target (a seq or
      record_hash match), whatever its own transition_id,
      record_kind or phase says; or
    - it carries the target's transition_id AND presents as a
      certification: it bears a target_record field (of any shape),
      or it declares phase == 確定時刻 (a certification whose
      target_record field was dropped is still discovered this
      way, as before). "Bears the field" is judged by the field's
      presence, never by its value: a record whose target_record
      is explicitly null still bears the field, and must be
      discovered so the strict verification can refuse it
      (contract audit 187-REPLY R-25-C residual -- judging
      presence by `ref is not None` let exactly that record
      escape).

    Ordinary records of the same transition make neither claim in
    this sense -- the start record, an abort record and the seal
    bear no target_record field and do not declare 確定時刻, and
    the determination record itself never certifies itself -- so
    widening discovery does not flood the verification with
    unrelated records. A certification of a different transition
    is likewise not discovered here: its transition_id differs and
    its target_record points at its own target. Whether a
    candidate actually certifies the target is decided solely by
    the strict verification in _verified_commit_time_record()."""
    out = []
    for rec in mgr._period_ledger(segment_id):
        if rec.get("seq") == target.get("seq") \
                and rec.get("record_hash") == target.get("record_hash"):
            continue  # the target never certifies itself
        ref = rec.get("target_record")
        if isinstance(ref, dict) and (
                ref.get("seq") == target["seq"]
                or ref.get("record_hash") == target["record_hash"]):
            out.append(rec)
            continue
        if rec.get("transition_id") == target["transition_id"] \
                and ("target_record" in rec
                     or rec.get("phase") == "確定時刻"):
            out.append(rec)
    return out


def _verified_commit_time_record(mgr, segment_id, target):
    """The commit-time record certifying `target` (a determination
    record), semantically verified against it (contract audit
    184-REPLY R-25-B). Returns None when no commit-time record
    exists for the target's transition. Raises FailClosedError when
    a record exists but does not certify this target: its own
    record_kind is not TRANSITION or its phase is not 確定時刻
    (186-REPLY R-25-C -- both are verified here, explicitly, and
    are never assumed by candidate discovery), a missing or
    mismatched target_record reference (seq / record_hash /
    record_kind / phase), a mismatch of transition_id, seal_id,
    summary_binding_id, period, segment kind or stage fields, or
    more than one commit-time record claiming this target. The
    candidates are discovered by both identity keys -- the
    transition_id and the target_record reference -- independently
    of record_kind and phase, so a record that points at this
    target under a different transition_id, or under a falsified
    record_kind or phase, is discovered and refused here, not
    overlooked (185-REPLY R-25-B, 186-REPLY R-25-C). The
    hash chain alone does not establish this correspondence -- a
    chain-valid record can still point at the wrong target -- so
    the reference is verified here, at every use, and an invalid
    existing record is never silently reused or repaired over."""
    if target is None:
        return None
    candidates = _commit_time_candidates(mgr, segment_id, target)
    if not candidates:
        return None
    if len(candidates) > 1:
        raise FailClosedError(
            f"multiple commit-time records claim the determination "
            f"record of transition {target['transition_id']} of "
            f"{segment_id}; the certification is ambiguous and is "
            "refused")
    rec = candidates[0]
    if rec.get("record_kind") != "TRANSITION" \
            or rec.get("phase") != "確定時刻":
        raise FailClosedError(
            f"record claiming to certify the determination record "
            f"of transition {target['transition_id']} of "
            f"{segment_id} is not a TRANSITION/確定時刻 record: "
            f"record_kind={rec.get('record_kind')!r} "
            f"phase={rec.get('phase')!r}")
    ref = rec.get("target_record")
    expect_ref = {
        "record_kind": target["record_kind"],
        "phase": target.get("phase") or "NONE",
        "seq": target["seq"],
        "record_hash": target["record_hash"],
    }
    if not isinstance(ref, dict) or ref != expect_ref:
        raise FailClosedError(
            f"commit-time record of transition "
            f"{target['transition_id']} of {segment_id} does not "
            f"reference its determination record: {ref!r} != "
            f"{expect_ref!r}")
    for field in ("transition_id", "seal_id", "summary_binding_id",
                  "segment_kind", "from_stage", "to_stage"):
        if rec.get(field) != target.get(field):
            raise FailClosedError(
                f"commit-time record of transition "
                f"{target['transition_id']} of {segment_id} "
                f"mismatches its determination record on {field}")
    if rec.get("period_id") != segment_id \
            or target.get("period_id") != segment_id:
        raise FailClosedError(
            f"commit-time record of transition "
            f"{target['transition_id']} belongs to a different "
            f"period than {segment_id}")
    return rec


def _ensure_commit_time_for(mgr, segment_id, target):
    """Append the commit-time record for `target` (a determination
    record) unless a verified one already exists. Returns the
    record, or None when there is no determination record to
    certify. An existing record that fails verification is NOT
    repaired by appending a fresh one over it: verification raises
    FailClosedError and the state is left untouched (R-25-B)."""
    if target is None:
        return None
    existing = _verified_commit_time_record(mgr, segment_id, target)
    if existing is not None:
        return existing
    return _append_commit_time(mgr, segment_id=segment_id, target=target)


def ensure_commit_time(mgr, segment_id, from_stage):
    """Complete a missing commit-time record for the transition out
    of `from_stage` (R-25-A). Idempotent. The determination record is
    the Stage 0->1 seal itself (contract 9.1 step 8) and the phase=確定
    record for the irreversible transitions (9.2 / 9.3). A reading
    taken at completion time is later than the determination point,
    never earlier, so completing the record late can only postpone
    eligibility, never advance it. Returns the commit-time record, or
    None when the transition has no determination record yet."""
    if from_stage == 0:
        target = _seal(mgr, segment_id, 0)
    else:
        seal = _seal(mgr, segment_id, from_stage)
        if seal is None:
            return None
        target = _find(mgr, segment_id, "TRANSITION",
                       seal["transition_id"], phase="確定")
    return _ensure_commit_time_for(mgr, segment_id, target)


def _seal_body(mgr, *, segment_id, seg_kind, binding, seal_id,
               transition_id, from_stage, to_stage, now, approval_ref,
               verification, period_facts, summary_ref, summary_sha256,
               compressed_field, previous_seal_hash, previous_anchor_hash,
               empty_period_ids, extra=None):
    body = {
        "record_kind": "SEAL",
        "record_schema": mgr.policy.seal_schema_version,
        "period_id": segment_id, "segment_kind": seg_kind,
        "summary_binding_id": binding, "seal_id": seal_id,
        "transition_id": transition_id,
        "empty_period_ids": empty_period_ids,
        "coverage_start": period_facts["coverage_start"],
        "coverage_end": period_facts["coverage_end"],
        "first_record_at": period_facts["first_record_at"],
        "last_record_at": period_facts["last_record_at"],
        "original_record_count": period_facts["original_record_count"],
        "first_record_ref": period_facts["first_record_ref"],
        "last_record_ref": period_facts["last_record_ref"],
        "original_tail_hash": period_facts["last_record_ref"]["record_hash"]
        if isinstance(period_facts["last_record_ref"], dict) else "NONE",
        "source_schema_version": period_facts["source_schema_version"],
        "summary_schema_version": mgr.policy.summary_schema_version,
        "summary_ref": summary_ref, "summary_sha256": summary_sha256,
        "compressed_original_sha256": compressed_field,
        "previous_seal_hash": previous_seal_hash,
        "previous_anchor_hash": previous_anchor_hash,
        "from_stage": from_stage, "to_stage": to_stage,
        "program_version": mgr.policy.program_version,
        "policy_version": mgr.policy.version,
        "executed_at_utc": format_utc(now),
        "verification": verification,
        "approval_ref": approval_ref if approval_ref else "NONE",
    }
    if extra:
        body.update(extra)
    return body


def _period_facts(mgr, segment_id, meta, records, summary):
    return {
        "coverage_start": summary["coverage_start"],
        "coverage_end": summary["coverage_end"],
        "first_record_at": summary["first_record_at"],
        "last_record_at": summary["last_record_at"],
        "original_record_count": len(records),
        "first_record_ref": summary["first_record_ref"],
        "last_record_ref": summary["last_record_ref"],
        "source_schema_version": summary["source_schema_version"],
    }


# --------------------------------------------------------- Stage 0->1
def transition_0_to_1(mgr, segment_id, now, _crash_at=None):
    policy = mgr.policy
    meta = mgr.segment_meta(segment_id)
    state = mgr._registry_state()
    seg = state["segments"][segment_id]
    if mgr.period_stage(segment_id) != 0:
        raise FailClosedError(f"{segment_id} is not at stage 0")
    if seg["state"] != "CLOSED":
        raise FailClosedError(
            f"period {segment_id} is not confirmed: its segment is not "
            "closed (contract 4.3)")
    if _open_attempt(mgr, segment_id, 0) is not None:
        raise FailClosedError(
            f"an open 0->1 attempt exists for {segment_id}; recover it "
            "instead of starting a new one")
    if _delayed(mgr, segment_id) is not None:
        raise FailClosedError(
            f"transition of {segment_id} is delayed by a backpropagation "
            "protection (contract 11.1)")
    _require_eligibility(mgr, segment_id, 0, now)
    if not policy.preapproval_ref_stage_0_to_1:
        raise ApprovalError(
            "Stage 0->1 runs only within a pre-approved policy "
            "(contract 4, 9.1): the policy records no pre-approval "
            "reference, so the transition is refused (R-24)")
    _prev, prev_anchor_hash = _previous_anchor(mgr, segment_id)

    records = mgr.segment_records(segment_id)
    seg_path = mgr._seg_path(seg["file_name"])
    if os.path.exists(seg_path + ".quarantine.json"):
        raise QuarantineError(
            f"segment {segment_id} is quarantined at the Phase A layer",
            {"reason": "PHASE_A_QUARANTINE", "segment_id": segment_id})
    history_keys, history_complete = mgr.history_for(segment_id)
    protections = _validated_protections(mgr, segment_id, records)
    attachments = _attachments_for(mgr, segment_id)

    next_seq = mgr.ledger.next_seq()
    transition_id = f"TR-{next_seq:06d}"
    seal_id = f"SEAL-{transition_id}"
    binding = _binding(mgr, segment_id) or f"SB-{transition_id}"
    approval_ref = policy.preapproval_ref_stage_0_to_1
    verification = {
        "segment_verification": "PASSED",
        "record_count": len(records),
        "tip_hash": records[-1]["record_hash"] if records else "NONE",
    }
    start = _transition_start(
        mgr, segment_id=segment_id, seg_kind=meta["segment_kind"],
        from_stage=0, to_stage=1, transition_id=transition_id,
        seal_id=seal_id, binding=binding, approval_ref=approval_ref,
        now=now, verification=verification,
        deletion_targets=[seg["file_name"],
                          seg["file_name"] + ".checkpoint.json"],
        backprop_bases=[{"seq": s, "basis": b}
                        for s, b in sorted(protections.items())])
    if _crash_at == "after_start":
        raise SimulatedCrash("after_start")
    summary_path = mgr._summary_path(segment_id)
    bundle_path = mgr._bundle_path(segment_id)
    try:
        # Empty months between the previous segment and this one are
        # registration-closed now, on the basis of this transition's
        # start record (contract 7.1 basis (b)).
        order = mgr.total_order()
        prev_id = order[order.index(segment_id) - 1] \
            if order.index(segment_id) > 0 else None
        empty_ids = _months_between(mgr, prev_id, segment_id)
        for month in empty_ids:
            _ensure_registration_close(mgr, month, transition_id, now)
        summary, _cls = summary_mod.generate_summary(
            segment_id=segment_id, segment_kind=meta["segment_kind"],
            coverage_start_utc=meta["coverage_start"],
            coverage_end_utc=meta["coverage_end"], records=records,
            policy=policy, summary_binding_id=binding,
            history_keys=history_keys, history_complete=history_complete,
            derivations=mgr.derivations, signal_attachments=attachments,
            protections=protections)
        summary_sha = summary_mod.write_summary_file(summary_path, summary)
        if _crash_at == "after_summary":
            raise SimulatedCrash("after_summary")
        files = {seg["file_name"]: read_bytes(seg_path),
                 seg["file_name"] + ".checkpoint.json":
                     read_bytes(seg_path + ".checkpoint.json")}
        bundle = _bundle(files, policy.compression_level)
        durable_write_bytes(bundle_path, bundle)
        bundle_sha = sha256_hex(bundle)
        # Restore test before the seal (contract 9.1 step 3-5).
        restored_files = _unbundle(read_bytes(bundle_path))
        if restored_files != files:
            raise FailClosedError("bundle restore does not reproduce "
                                  "the original files")
        mgr._restore_bundle(segment_id, bundle_bytes=bundle)
        # R-190-A: the restored log is verified in its own right
        # (hash chain + external checkpoint) before its records are
        # compared, so the seal's "bundle_restore: PASSED" rests on
        # a verified log, not on a read-back alone.
        # R9-02 (194-REPLY): the restore runs over the in-memory
        # bundle bytes -- the very bytes whose SHA-256 is recorded
        # in the seal below -- not over a re-read of the bundle
        # file, and the restored records come from the atomic
        # verified read (R9-01).
        # R10-01 (200-REPLY): the records compared here are
        # verified over the bundle bytes themselves
        # (verify_snapshot), not read back from the scratch files
        # the restore just wrote: the scratch copy is a working
        # materialization, and its state after the restore must
        # not be able to substitute records the bundle does not
        # carry into this comparison either.
        restored_records = AppendOnlyLog.verify_snapshot(
            restored_files[seg["file_name"]],
            restored_files.get(seg["file_name"] + ".checkpoint.json"))
        if restored_records != records:
            raise FailClosedError("restored segment records differ")
        if _crash_at == "after_bundle":
            raise SimulatedCrash("after_bundle")
        facts = _period_facts(mgr, segment_id, meta, records, summary)
        # R-25: the seal is the determination point of Stage 0->1;
        # its executed_at is taken here, not at function entry, and
        # is the base instant for T12.
        seal_now = _completion_now(mgr)
        seal = mgr.ledger.append(_seal_body(
            mgr, segment_id=segment_id, seg_kind=meta["segment_kind"],
            binding=binding, seal_id=seal_id, transition_id=transition_id,
            from_stage=0, to_stage=1, now=seal_now,
            approval_ref=approval_ref,
            verification={**verification,
                          "summary_sha256": summary_sha,
                          "bundle_restore": "PASSED"},
            period_facts=facts,
            summary_ref=os.path.basename(summary_path),
            summary_sha256=summary_sha, compressed_field=bundle_sha,
            previous_seal_hash="NONE",
            previous_anchor_hash=prev_anchor_hash,
            empty_period_ids=empty_ids,
            extra={"compression": _compression_block(mgr)}))
        if _crash_at == "after_seal":
            raise SimulatedCrash("after_seal")
        # R-25-A: the seal append has completed (write, fsync,
        # checkpoint, read-back -- the chained log's append returns
        # only after all of them), which is this transition's logical
        # determination point (contract 9.1 step 8). The commit-time
        # record appended now carries the post-determination reading
        # that T12 runs from.
        _append_commit_time(mgr, segment_id=segment_id, target=seal)
    except SimulatedCrash:
        raise
    except Exception as exc:
        _transition_close(
            mgr, segment_id=segment_id, seg_kind=meta["segment_kind"],
            from_stage=0, to_stage=1, transition_id=transition_id,
            seal_id=seal_id, binding=binding, approval_ref=approval_ref,
            now=now, phase="中止", result="FAILED", reason=str(exc))
        for path in (summary_path, bundle_path):
            if os.path.exists(path):
                durable_delete(path)
        raise FailClosedError(f"0->1 transition aborted: {exc}") from exc
    # Commit point passed (seal appended and read back by the chained
    # log). Replace the raw files with the bundle (contract 9.1 step 8).
    durable_delete(seg_path)
    durable_delete(seg_path + ".checkpoint.json")
    if os.path.exists(seg_path + ".lock"):
        durable_delete(seg_path + ".lock")
    return {"transition_id": transition_id, "seal_id": seal_id,
            "summary_binding_id": binding, "seal": seal,
            "summary_sha256": summary_sha}


def cleanup_stage1_leftovers(mgr, segment_id):
    """Remove raw segment files left behind when a crash happened
    after the 0->1 seal (the period is Stage 1; the raw files are
    byte-identical to the bundle contents, verified here)."""
    if mgr.period_stage(segment_id) != 1:
        raise FailClosedError(f"{segment_id} is not at stage 1")
    seg = mgr._registry_state()["segments"][segment_id]
    seg_path = mgr._seg_path(seg["file_name"])
    if not os.path.exists(seg_path):
        return {"removed": []}
    restored = _unbundle(read_bytes(mgr._bundle_path(segment_id)))
    if restored.get(seg["file_name"]) != read_bytes(seg_path):
        raise QuarantineError(
            f"leftover raw file of {segment_id} differs from its bundle",
            {"reason": "LEFTOVER_MISMATCH", "segment_id": segment_id})
    removed = []
    for p in (seg_path, seg_path + ".checkpoint.json", seg_path + ".lock"):
        if os.path.exists(p):
            durable_delete(p)
            removed.append(os.path.basename(p))
    return {"removed": removed}


# --------------------------------------------------------- Stage 1->2
def _facts_from_seal(seal):
    return {
        "coverage_start": seal["coverage_start"],
        "coverage_end": seal["coverage_end"],
        "first_record_at": seal["first_record_at"],
        "last_record_at": seal["last_record_at"],
        "original_record_count": seal["original_record_count"],
        "first_record_ref": seal["first_record_ref"],
        "last_record_ref": seal["last_record_ref"],
        "source_schema_version": seal["source_schema_version"],
    }


def _append_seal_1_to_2(mgr, segment_id, start, approval_ref, now,
                        verification, _crash_at=None):
    anchor = _seal(mgr, segment_id, 0)
    seal_id = start["seal_id"]
    # R-25 (181-REPLY): the seal's instant and the confirmation
    # record's instant are taken separately. The seal carries the
    # reading taken immediately before its append. The confirmation
    # record is written last (contract 9.2, R-12): its executed_at
    # is read only after the seal append has completed -- the chained
    # log's append performs the write, the fsync, the checkpoint
    # update and the read-back confirmation.
    # R-25-A (182-REPLY): the confirmation record's own executed_at
    # still precedes the completion of its own append, so it is NOT
    # the T23 origin. After the confirmation append returns, a
    # commit-time record is appended carrying a reading taken at
    # that point -- never earlier than the logical determination
    # point (the confirmation record's read-back completion,
    # contract 9.2 step 6 (iii)) -- and T23 runs from it.
    seal_now = _completion_now(mgr)
    seal = mgr.ledger.append(_seal_body(
        mgr, segment_id=segment_id, seg_kind=start["segment_kind"],
        binding=start["summary_binding_id"], seal_id=seal_id,
        transition_id=start["transition_id"], from_stage=1, to_stage=2,
        now=seal_now, approval_ref=approval_ref, verification=verification,
        period_facts=_facts_from_seal(anchor),
        summary_ref=anchor["summary_ref"],
        summary_sha256=anchor["summary_sha256"],
        compressed_field="DESTROYED",
        previous_seal_hash=anchor["record_hash"],
        previous_anchor_hash=anchor["previous_anchor_hash"],
        empty_period_ids=anchor["empty_period_ids"],
        extra={"compressed_original_destruction_approval_ref":
               approval_ref if approval_ref else "NONE",
               "compression": anchor.get("compression")
               or _compression_block(mgr)}))
    if _crash_at == "after_seal":
        raise SimulatedCrash("after_seal")
    confirm_now = _completion_now(mgr)
    confirm = _transition_close(
        mgr, segment_id=segment_id, seg_kind=start["segment_kind"],
        from_stage=1, to_stage=2, transition_id=start["transition_id"],
        seal_id=seal_id, binding=start["summary_binding_id"],
        approval_ref=approval_ref, now=confirm_now, phase="確定",
        result="COMPLETED")
    if _crash_at == "after_confirm":
        raise SimulatedCrash("after_confirm")
    _append_commit_time(mgr, segment_id=segment_id, target=confirm)
    return seal


def transition_1_to_2(mgr, segment_id, now, _crash_at=None):
    meta = mgr.segment_meta(segment_id)
    if mgr.period_stage(segment_id) != 1:
        raise FailClosedError(f"{segment_id} is not at stage 1")
    if _open_attempt(mgr, segment_id, 1) is not None:
        raise FailClosedError(
            f"an open 1->2 attempt exists for {segment_id}; judge and "
            "recover it instead of starting a new one")
    if _delayed(mgr, segment_id) is not None:
        raise FailClosedError(
            f"transition of {segment_id} is delayed by a backpropagation "
            "protection (contract 11.1)")
    eligible_from = _require_eligibility(mgr, segment_id, 1, now)
    approval = _require_approval(mgr, segment_id, 1, eligible_from)
    anchor = _seal(mgr, segment_id, 0)
    # Regeneration check (contract 9.2 step 2): rebuild the summary
    # from the restored records and compare with the stored file.
    records = mgr.segment_records(segment_id)
    history_keys, history_complete = mgr.history_for(segment_id)
    protections = _validated_protections(mgr, segment_id, records)
    summary, _cls = summary_mod.generate_summary(
        segment_id=segment_id, segment_kind=meta["segment_kind"],
        coverage_start_utc=meta["coverage_start"],
        coverage_end_utc=meta["coverage_end"], records=records,
        policy=mgr.policy, summary_binding_id=anchor["summary_binding_id"],
        history_keys=history_keys, history_complete=history_complete,
        derivations=mgr.derivations,
        signal_attachments=_attachments_for(mgr, segment_id),
        protections=protections)
    regenerated_sha = sha256_hex(summary_mod.summary_bytes(summary))
    stored_sha = sha256_hex(read_bytes(mgr._summary_path(segment_id)))
    if regenerated_sha != stored_sha or stored_sha != anchor["summary_sha256"]:
        raise FailClosedError(
            "regenerated summary does not match the sealed summary "
            f"for {segment_id}")
    bundle_name = os.path.basename(mgr._bundle_path(segment_id))
    next_seq = mgr.ledger.next_seq()
    transition_id = f"TR-{next_seq:06d}"
    seal_id = f"SEAL-{transition_id}"
    start = _transition_start(
        mgr, segment_id=segment_id, seg_kind=meta["segment_kind"],
        from_stage=1, to_stage=2, transition_id=transition_id,
        seal_id=seal_id, binding=anchor["summary_binding_id"],
        approval_ref=approval["approval_ref"], now=now,
        verification={"bundle_restore": "PASSED",
                      "summary_regeneration": "MATCHED",
                      "regenerated_summary_sha256": regenerated_sha},
        deletion_targets=[bundle_name])
    if _crash_at == "after_start":
        raise SimulatedCrash("after_start")
    durable_delete(mgr._bundle_path(segment_id))
    if _crash_at == "after_delete":
        raise SimulatedCrash("after_delete")
    if os.path.exists(mgr._bundle_path(segment_id)):
        raise FailClosedError("bundle deletion could not be confirmed")
    if sha256_hex(read_bytes(mgr._summary_path(segment_id))) \
            != anchor["summary_sha256"]:
        raise FailClosedError("summary file changed during 1->2")
    mgr.ledger.verify()
    seal = _append_seal_1_to_2(mgr, segment_id, start,
                               approval["approval_ref"], now,
                               {"summary_sha256": anchor["summary_sha256"],
                                "bundle_deleted": True},
                               _crash_at=_crash_at)
    return {"transition_id": transition_id, "seal_id": seal_id,
            "seal": seal}


def _find(mgr, segment_id, kind, transition_id, **extra):
    for rec in mgr._period_ledger(segment_id):
        if rec.get("record_kind") != kind:
            continue
        if rec.get("transition_id") != transition_id:
            continue
        if all(rec.get(k) == v for k, v in extra.items()):
            return rec
    return None


def judge_1_to_2(mgr, segment_id, transition_id):
    """Contract 9.2 restart judgement table for Stage 1->2."""
    anchor = _seal(mgr, segment_id, 0)
    start = _find(mgr, segment_id, "TRANSITION", transition_id, phase="開始")
    seal = _find(mgr, segment_id, "SEAL", transition_id)
    confirm = _find(mgr, segment_id, "TRANSITION", transition_id, phase="確定")
    bundle_exists = os.path.exists(mgr._bundle_path(segment_id))
    summary_path = mgr._summary_path(segment_id)
    summary_ok = os.path.exists(summary_path) and anchor is not None \
        and sha256_hex(read_bytes(summary_path)) == anchor["summary_sha256"]
    if start is None:
        return "INCONSISTENT_DELETED_WITHOUT_START" if not bundle_exists \
            else "NOT_STARTED"
    if confirm is not None and seal is None:
        return "INCONSISTENT_CONFIRM_WITHOUT_SEAL"
    if seal is not None:
        seal_ok = anchor is not None \
            and seal["summary_binding_id"] == anchor["summary_binding_id"] \
            and seal["summary_sha256"] == anchor["summary_sha256"] \
            and seal["previous_seal_hash"] == anchor["record_hash"] \
            and summary_ok
        if not seal_ok:
            return "INCONSISTENT_SEAL_VERIFICATION_FAILED"
        if confirm is not None:
            return "INCONSISTENT_CONFIRMED_BUT_BUNDLE_REMAINS" \
                if bundle_exists else "STAGE_2_CONFIRMED"
        return "INCONSISTENT_SEAL_BUT_BUNDLE_REMAINS" if bundle_exists \
            else "SEAL_PERSISTED_RECOVERABLE"
    if bundle_exists:
        return "DELETION_NOT_STARTED"
    return "IN_PROGRESS_DELETION_DONE"


def recover_1_to_2(mgr, segment_id, transition_id, now):
    """Contract 9.2 recovery paths for an interrupted 1->2 attempt."""
    state = judge_1_to_2(mgr, segment_id, transition_id)
    start = _find(mgr, segment_id, "TRANSITION", transition_id, phase="開始")
    if state == "STAGE_2_CONFIRMED":
        # R-25-A: a crash between the confirmation append and its
        # commit-time record leaves the transition confirmed but not
        # time-determined; complete the commit-time record here.
        # R-25-B: an existing record is used only after verification
        # against the confirmation record; an invalid one fails
        # closed instead of being reused or repaired over.
        seal1 = _seal(mgr, segment_id, 1)
        confirm = _find(mgr, segment_id, "TRANSITION", transition_id,
                        phase="確定")
        if seal1 is not None and confirm is not None \
                and _verified_commit_time_record(
                    mgr, segment_id, confirm) is None:
            ensure_commit_time(mgr, segment_id, 1)
            return {"judged": state, "action": "COMMIT_TIME_RECORDED"}
        return {"judged": state, "action": "NONE"}
    if state == "DELETION_NOT_STARTED":
        # Path (a): the deletion never started, so the attempt can be
        # aborted without any consistency work.
        _transition_close(
            mgr, segment_id=segment_id, seg_kind=start["segment_kind"],
            from_stage=1, to_stage=2, transition_id=transition_id,
            seal_id=start["seal_id"],
            binding=start["summary_binding_id"],
            approval_ref=start["approval_ref"], now=now, phase="中止",
            result="ABORTED",
            reason="recovery path (a): deletion not started")
        return {"judged": state, "action": "ABORTED"}
    if state == "IN_PROGRESS_DELETION_DONE":
        # Path (b): re-verify from what remains (summary and ledger),
        # then complete the deletion's bookkeeping.
        anchor = _seal(mgr, segment_id, 0)
        summary_path = mgr._summary_path(segment_id)
        if not os.path.exists(summary_path) \
                or sha256_hex(read_bytes(summary_path)) != anchor["summary_sha256"]:
            raise QuarantineError(
                "summary cannot be re-verified for recovery of "
                f"{transition_id}", {"reason": "SUMMARY_REVERIFY_FAILED"})
        mgr.ledger.verify()
        _append_seal_1_to_2(
            mgr, segment_id, start, start["approval_ref"], now,
            {"summary_sha256": anchor["summary_sha256"],
             "bundle_deleted": True, "recovered": True})
        return {"judged": state, "action": "COMPLETED"}
    if state == "SEAL_PERSISTED_RECOVERABLE":
        confirm = _transition_close(
            mgr, segment_id=segment_id, seg_kind=start["segment_kind"],
            from_stage=1, to_stage=2, transition_id=transition_id,
            seal_id=start["seal_id"],
            binding=start["summary_binding_id"],
            approval_ref=start["approval_ref"], now=now, phase="確定",
            result="COMPLETED")
        _append_commit_time(mgr, segment_id=segment_id, target=confirm)
        return {"judged": state, "action": "CONFIRMED"}
    raise QuarantineError(
        f"1->2 attempt {transition_id} judged {state}; quarantined",
        {"reason": state, "segment_id": segment_id})


# --------------------------------------------------------- Stage 2->3
def _tombstone_body(mgr, *, segment_id, state, transition_id, seal12,
                    prepared_hash, deleted_at, absence_verified_at, now,
                    approval_ref, prepared_at_utc=None):
    return {
        "record_kind": "TOMBSTONE",
        "record_schema": mgr.policy.tombstone_schema_version,
        "period_id": segment_id, "segment_kind": seal12["segment_kind"],
        "coverage_start": seal12["coverage_start"],
        "coverage_end": seal12["coverage_end"],
        "first_record_at": seal12["first_record_at"],
        "last_record_at": seal12["last_record_at"],
        "original_tail_hash": seal12["original_tail_hash"],
        "summary_binding_id": seal12["summary_binding_id"],
        "summary_sha256": seal12["summary_sha256"],
        "previous_anchor_ref": seal12["previous_anchor_hash"],
        "tombstone_state": state,
        "transition_id": transition_id,
        "prepared_tombstone_hash": prepared_hash,
        "prepared_at_utc": prepared_at_utc or format_utc(now),
        "deleted_at": deleted_at,
        "absence_verified_at": absence_verified_at,
        "policy_version": mgr.policy.version,
        "approval_ref": approval_ref if approval_ref else "NONE",
    }


def _finish_2_to_3(mgr, segment_id, start, prepared, *, deleted_at,
                   absence_verified_at, now, _crash_at=None):
    seal12 = _seal(mgr, segment_id, 1)
    transition_id = start["transition_id"]
    seal = _find(mgr, segment_id, "SEAL", transition_id)
    if seal is None:
        seal = mgr.ledger.append(_seal_body(
            mgr, segment_id=segment_id, seg_kind=start["segment_kind"],
            binding=start["summary_binding_id"],
            seal_id=start["seal_id"], transition_id=transition_id,
            from_stage=2, to_stage=3, now=now,
            approval_ref=start["approval_ref"],
            verification={"summary_sha256": seal12["summary_sha256"],
                          "summary_deleted": True},
            period_facts=_facts_from_seal(seal12),
            summary_ref=seal12["summary_ref"],
            summary_sha256=seal12["summary_sha256"],
            compressed_field="DESTROYED",
            previous_seal_hash=seal12["record_hash"],
            previous_anchor_hash=seal12["previous_anchor_hash"],
            empty_period_ids=seal12["empty_period_ids"],
            extra={"compression": seal12.get("compression")
                   or _compression_block(mgr)}))
    if _crash_at == "after_seal":
        raise SimulatedCrash("after_seal")
    confirmed = _find(mgr, segment_id, "TOMBSTONE", transition_id,
                      tombstone_state="CONFIRMED")
    if confirmed is None:
        confirmed = mgr.ledger.append(_tombstone_body(
            mgr, segment_id=segment_id, state="CONFIRMED",
            transition_id=transition_id, seal12=seal12,
            prepared_hash=prepared["record_hash"],
            deleted_at=deleted_at,
            absence_verified_at=absence_verified_at, now=now,
            approval_ref=start["approval_ref"],
            prepared_at_utc=prepared["prepared_at_utc"]))
    if _crash_at == "after_confirmed_tombstone":
        raise SimulatedCrash("after_confirmed_tombstone")
    if _find(mgr, segment_id, "TRANSITION", transition_id,
             phase="確定") is None:
        # R-25, as in Stage 1->2: the confirmation record is written
        # last (contract 9.3, R-12) and carries its own reading, taken
        # after the seal and the CONFIRMED tombstone appends (each
        # with its read-back confirmation) have completed.
        _transition_close(
            mgr, segment_id=segment_id, seg_kind=start["segment_kind"],
            from_stage=2, to_stage=3, transition_id=transition_id,
            seal_id=start["seal_id"],
            binding=start["summary_binding_id"],
            approval_ref=start["approval_ref"], now=_completion_now(mgr),
            phase="確定", result="COMPLETED")
    # R-25-A, as in Stage 1->2: the confirmation record is certified
    # by a commit-time record carrying a post-append reading. (No
    # elapsed time runs from this transition -- there is no Stage 4 --
    # but the certification is kept uniform so the determination
    # point of every irreversible transition is on record in the
    # same form.)
    confirm = _find(mgr, segment_id, "TRANSITION", transition_id,
                    phase="確定")
    _ensure_commit_time_for(mgr, segment_id, confirm)
    return {"seal": seal, "tombstone": confirmed}


def transition_2_to_3(mgr, segment_id, now, _crash_at=None):
    meta = mgr.segment_meta(segment_id)
    if mgr.period_stage(segment_id) != 2:
        raise FailClosedError(f"{segment_id} is not at stage 2")
    if _open_attempt(mgr, segment_id, 2) is not None:
        raise FailClosedError(
            f"an open 2->3 attempt exists for {segment_id}; judge and "
            "recover it instead of starting a new one")
    if _delayed(mgr, segment_id) is not None:
        raise FailClosedError(
            f"transition of {segment_id} is delayed by a backpropagation "
            "protection (contract 11.1)")
    eligible_from = _require_eligibility(mgr, segment_id, 2, now)
    approval = _require_approval(mgr, segment_id, 2, eligible_from)
    seal12 = _seal(mgr, segment_id, 1)
    summary_path = mgr._summary_path(segment_id)
    if not os.path.exists(summary_path) \
            or sha256_hex(read_bytes(summary_path)) != seal12["summary_sha256"]:
        raise FailClosedError(
            f"summary of {segment_id} fails verification before 2->3")
    next_seq = mgr.ledger.next_seq()
    transition_id = f"TR-{next_seq:06d}"
    seal_id = f"SEAL-{transition_id}"
    prepared = mgr.ledger.append(_tombstone_body(
        mgr, segment_id=segment_id, state="PREPARED",
        transition_id=transition_id, seal12=seal12,
        prepared_hash="NONE", deleted_at="NONE",
        absence_verified_at="NONE", now=now,
        approval_ref=approval["approval_ref"]))
    if _crash_at == "after_prepared":
        raise SimulatedCrash("after_prepared")
    start = _transition_start(
        mgr, segment_id=segment_id, seg_kind=meta["segment_kind"],
        from_stage=2, to_stage=3, transition_id=transition_id,
        seal_id=seal_id, binding=seal12["summary_binding_id"],
        approval_ref=approval["approval_ref"], now=now,
        verification={"summary_sha256": seal12["summary_sha256"],
                      "seal_chain": "PASSED",
                      "prepared_tombstone_ref": prepared["record_hash"]},
        deletion_targets=[os.path.basename(summary_path)])
    # The start record carries the prepared tombstone reference in its
    # verification block (contract 9.3 step 4).
    if _crash_at == "after_start":
        raise SimulatedCrash("after_start")
    durable_delete(summary_path)
    if _crash_at == "after_delete":
        raise SimulatedCrash("after_delete")
    if os.path.exists(summary_path):
        raise FailClosedError("summary deletion could not be confirmed")
    # R-25 / contract 9.3: deleted_at is the instant at which the
    # deletion, the parent-directory fsync and the absence
    # re-confirmation have all completed -- taken here, after the
    # confirmation, not at function entry. The finish records share
    # this determination instant.
    deleted_now = _completion_now(mgr)
    deleted_at = format_utc(deleted_now)
    mgr.ledger.verify()
    out = _finish_2_to_3(mgr, segment_id, start, prepared,
                         deleted_at=deleted_at,
                         absence_verified_at="NONE", now=deleted_now,
                         _crash_at=_crash_at)
    return {"transition_id": transition_id, "seal_id": seal_id, **out}


def judge_2_to_3(mgr, segment_id, transition_id):
    """Contract 9.3 restart judgement table for Stage 2->3."""
    prepared = _find(mgr, segment_id, "TOMBSTONE", transition_id,
                     tombstone_state="PREPARED")
    start = _find(mgr, segment_id, "TRANSITION", transition_id, phase="開始")
    seal = _find(mgr, segment_id, "SEAL", transition_id)
    confirmed = _find(mgr, segment_id, "TOMBSTONE", transition_id,
                      tombstone_state="CONFIRMED")
    confirm = _find(mgr, segment_id, "TRANSITION", transition_id, phase="確定")
    summary_exists = os.path.exists(mgr._summary_path(segment_id))
    if start is None and prepared is None:
        return "NOT_STARTED" if summary_exists \
            else "INCONSISTENT_DELETED_WITHOUT_START"
    if prepared is not None and start is None:
        return "INCONSISTENT_PREPARED_WITHOUT_START"
    if start is not None and prepared is None:
        return "INCONSISTENT_START_WITHOUT_PREPARED"
    if confirm is not None:
        if seal is not None and confirmed is not None and not summary_exists:
            return "STAGE_3_CONFIRMED"
        return "INCONSISTENT_CONFIRM_STATE"
    if confirmed is not None:
        if seal is None:
            return "INCONSISTENT_TOMBSTONE_WITHOUT_SEAL"
        return "TOMBSTONE_CONFIRMED_RECOVERABLE"
    if seal is not None:
        return "INCONSISTENT_SEAL_BUT_SUMMARY_REMAINS" if summary_exists \
            else "SEAL_PERSISTED_RECOVERABLE"
    if summary_exists:
        return "DELETION_NOT_STARTED"
    return "IN_PROGRESS_DELETION_DONE"


def recover_2_to_3(mgr, segment_id, transition_id, now):
    """Contract 9.3 recovery paths for an interrupted 2->3 attempt."""
    state = judge_2_to_3(mgr, segment_id, transition_id)
    start = _find(mgr, segment_id, "TRANSITION", transition_id, phase="開始")
    prepared = _find(mgr, segment_id, "TOMBSTONE", transition_id,
                     tombstone_state="PREPARED")
    if state == "STAGE_3_CONFIRMED":
        # R-25-A: complete a commit-time record lost to a crash
        # between the confirmation append and its certification.
        # R-25-B: as in recover_1_to_2, an existing record must
        # verify against the confirmation record before it is used.
        seal2 = _seal(mgr, segment_id, 2)
        confirm = _find(mgr, segment_id, "TRANSITION", transition_id,
                        phase="確定")
        if seal2 is not None and confirm is not None \
                and _verified_commit_time_record(
                    mgr, segment_id, confirm) is None:
            ensure_commit_time(mgr, segment_id, 2)
            return {"judged": state, "action": "COMMIT_TIME_RECORDED"}
        return {"judged": state, "action": "NONE"}
    if state == "DELETION_NOT_STARTED":
        _transition_close(
            mgr, segment_id=segment_id, seg_kind=start["segment_kind"],
            from_stage=2, to_stage=3, transition_id=transition_id,
            seal_id=start["seal_id"],
            binding=start["summary_binding_id"],
            approval_ref=start["approval_ref"], now=now, phase="中止",
            result="ABORTED",
            reason="recovery path (a): deletion not started; the "
                   "prepared tombstone remains as an invalidated "
                   "preparation")
        return {"judged": state, "action": "ABORTED"}
    if state == "IN_PROGRESS_DELETION_DONE":
        # The summary is gone but no seal exists: deletion happened at
        # an unknown time, so deleted_at stays NONE and the absence
        # confirmation time is recorded instead (contract 9.3, R-13).
        _finish_2_to_3(mgr, segment_id, start, prepared,
                       deleted_at="NONE",
                       absence_verified_at=format_utc(now), now=now)
        return {"judged": state, "action": "COMPLETED"}
    if state == "SEAL_PERSISTED_RECOVERABLE":
        _finish_2_to_3(mgr, segment_id, start, prepared,
                       deleted_at="NONE",
                       absence_verified_at=format_utc(now), now=now)
        return {"judged": state, "action": "COMPLETED"}
    if state == "TOMBSTONE_CONFIRMED_RECOVERABLE":
        confirmed = _find(mgr, segment_id, "TOMBSTONE", transition_id,
                          tombstone_state="CONFIRMED")
        seal = _find(mgr, segment_id, "SEAL", transition_id)
        if confirmed["prepared_tombstone_hash"] != prepared["record_hash"] \
                or confirmed["summary_sha256"] != seal["summary_sha256"]:
            raise QuarantineError(
                "tombstone/seal/prepared trio does not verify for "
                f"{transition_id}", {"reason": "TRIO_MISMATCH"})
        confirm = _transition_close(
            mgr, segment_id=segment_id, seg_kind=start["segment_kind"],
            from_stage=2, to_stage=3, transition_id=transition_id,
            seal_id=start["seal_id"],
            binding=start["summary_binding_id"],
            approval_ref=start["approval_ref"], now=now, phase="確定",
            result="COMPLETED")
        _append_commit_time(mgr, segment_id=segment_id, target=confirm)
        return {"judged": state, "action": "CONFIRMED"}
    raise QuarantineError(
        f"2->3 attempt {transition_id} judged {state}; quarantined",
        {"reason": state, "segment_id": segment_id})


# ------------------------------------------------------------- reading
def read_period(mgr, segment_id):
    """Contract 8.2: what can be read depends on the stage, and every
    read verifies what it returns."""
    stage = mgr.period_stage(segment_id)
    if stage == 0:
        return {"stage": 0, "state": "RAW",
                "records": mgr.segment_records(segment_id)}
    if stage == 1:
        return {"stage": 1, "state": "COMPRESSED",
                "records": mgr.segment_records(segment_id)}
    if stage == 2:
        summary = mgr.verify_summary_against_seal(
            segment_id, _seal(mgr, segment_id, 1))
        return {"stage": 2, "state": "SUMMARY_ONLY", "summary": summary}
    tomb = None
    for rec in mgr._period_ledger(segment_id):
        if rec.get("record_kind") == "TOMBSTONE" \
                and rec.get("tombstone_state") == "CONFIRMED":
            tomb = rec
    if tomb is None:
        raise FailClosedError(
            f"{segment_id} judged stage 3 without a confirmed tombstone")
    return {"stage": 3, "state": "TOMBSTONE_ONLY", "tombstone": tomb}


# -------------------------------------------------- derivation support
def derivation_feasibility(mgr, segment_ids, granularity,
                           cross_segment=False):
    """Contract 10: G1 counts / G2 order / G3 individual evidence.
    Cross-segment G3 is not executable in this implementation at any
    stage (implementation constraint recorded in the contract)."""
    if cross_segment and granularity == "G3":
        return {"result": "UNKNOWN",
                "reason": "IMPLEMENTATION_CONSTRAINT_CROSS_SEGMENT_G3"}
    reasons = []
    for segment_id in segment_ids:
        stage = mgr.period_stage(segment_id)
        ok = False
        if granularity == "G1":
            if stage <= 1:
                ok = True
            elif stage == 2:
                # Contract 10: at Stage 2, G1 is possible only when
                # the counts it needs remain in the summary. The
                # summary is verified against the seal first (audit
                # 181-REPLY R-26: an unverified -- e.g. tampered --
                # summary must never ground a G1 judgement; a
                # mismatch raises Fail Closed here, exactly as on the
                # G2 path), and the count blocks must be present.
                summary = mgr.verify_summary_against_seal(
                    segment_id, _seal(mgr, segment_id, 1))
                ok = "counts_by_record_kind" in summary \
                    and "counts_by_retention_class" in summary \
                    and "original_record_count" in summary
        elif granularity == "G2":
            if stage <= 1:
                ok = True
            elif stage == 2:
                summary = mgr.verify_summary_against_seal(
                    segment_id, _seal(mgr, segment_id, 1))
                ok = "state_transitions" in summary
        elif granularity == "G3":
            ok = stage <= 1
        if not ok:
            reasons.append(f"{segment_id}: stage {stage} cannot serve "
                           f"{granularity}")
    if reasons:
        return {"result": "UNKNOWN", "reason": "; ".join(reasons)}
    return {"result": "OK", "reason": None}


# ---------------------------------------------------------------- tick
def run_tick(mgr, now):
    """Contract 9.4: process at most one period per tick, in total
    order; a period that cannot be judged or is not eligible is left
    for a later tick."""
    report = {"processed": None, "skipped": []}
    for segment_id in mgr.total_order():
        stage = mgr.period_stage(segment_id)
        if stage >= 3:
            continue
        if _open_attempt(mgr, segment_id, stage) is not None:
            report["skipped"].append(
                {"segment_id": segment_id, "reason": "OPEN_ATTEMPT"})
            continue
        if stage in (1, 2):
            # R-25-A: complete a commit-time record lost to a crash
            # between the previous transition's determination record
            # and its certification, so the eligibility judgement
            # below sees the transition as time-determined. The
            # reading is taken now -- later than the determination
            # point, never earlier.
            # R-25-B: an existing record that fails verification is
            # not completed over; the period fails closed for this
            # tick and is left for investigation, like an invalid
            # delay basis below.
            try:
                ensure_commit_time(mgr, segment_id, stage - 1)
            except FailClosedError as exc:
                report["skipped"].append(
                    {"segment_id": segment_id,
                     "reason": f"COMMIT_TIME_INVALID: {exc}"})
                continue
        try:
            delayed = _delayed(mgr, segment_id)
        except FailClosedError as exc:
            report["skipped"].append(
                {"segment_id": segment_id,
                 "reason": f"DELAY_BASIS_INVALID: {exc}"})
            continue
        if delayed is not None:
            report["skipped"].append(
                {"segment_id": segment_id, "reason": "DELAYED_BY_PROTECTION"})
            continue
        eligible_from, reason = _eligible_from(mgr, segment_id, stage)
        if eligible_from is None or now < eligible_from:
            report["skipped"].append(
                {"segment_id": segment_id,
                 "reason": reason or "NOT_YET_ELIGIBLE"})
            continue
        if stage >= 1:
            try:
                _require_approval(mgr, segment_id, stage, eligible_from)
            except ApprovalError:
                report["skipped"].append(
                    {"segment_id": segment_id, "reason": "NO_APPROVAL"})
                continue
        try:
            if stage == 0:
                out = transition_0_to_1(mgr, segment_id, now)
            elif stage == 1:
                out = transition_1_to_2(mgr, segment_id, now)
            else:
                out = transition_2_to_3(mgr, segment_id, now)
        except (FailClosedError, PhaseAFailClosedError) as exc:
            # A transition that fails closed leaves the period for a
            # later tick and for investigation; the reason is
            # recorded here, in the tick report -- the
            # operations-side record -- the same way
            # COMMIT_TIME_INVALID and DELAY_BASIS_INVALID are
            # recorded above. Since R-190-A this is above all the
            # path taken when a segment's log verification fails
            # before the transition starts: nothing is appended and
            # nothing proceeds on an unverified log. (An abort after
            # the Stage 0->1 start record additionally writes its
            # own phase=中止 record to the ledger inside the
            # transition itself.)
            report["skipped"].append(
                {"segment_id": segment_id,
                 "reason": f"TRANSITION_FAILED: {exc}"})
            continue
        report["processed"] = {"segment_id": segment_id,
                               "from_stage": stage,
                               "transition_id": out["transition_id"]}
        return report
    return report
