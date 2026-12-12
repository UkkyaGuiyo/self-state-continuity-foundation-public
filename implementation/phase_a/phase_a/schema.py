"""Record schema and validation for Phase A (rev3).

Rev2 replaces the rev1 forbidden-key (denylist) scan with a strict
allowlist (audit findings F-11, F-13): every record kind has a fixed
set of allowed payload fields, nested objects have their own fixed
field sets, and any unknown field is refused (Fail Closed). Field
types are validated strictly:

- UTC timestamps must match YYYY-MM-DDTHH:MM:SSZ and be real dates,
- identifiers must be non-empty strings,
- boolean fields must be actual booleans (the string "false" is not
  accepted),
- enumerations must belong to their fixed vocabulary,
- duplicate item_id values inside one episode are refused.

The schema also records the full section 5.1 field set (finding F-12):
as_of_utc, the completeness block (observation period, record
continuity, gap intervals, identity confirmation status, external
monitor references), the extended observation-contract fields, C31
ancillary references, and the D7 recording forms (effect_ref, identity
/ difference evidence references). Version fields for role, value
principles and purpose are mandatory; when a version is not yet
determined the explicit sentinel UNDEFINED_VERSION is recorded instead
of leaving the field absent.

Rev3 completes the section 5.1 evidence record (finding F-18): an
EVIDENCE_REF registration now also records the evidence's own
observation time (observed_at_utc) and observation scope, the
competing evidence that was NOT used together with the reason for
each (competing_evidence), and a correction link
(corrects_evidence_ref_id) tying a corrected registration back to the
registration it corrects. Verification outcomes are persisted as
their own append-only record kind, EVIDENCE_VERIFICATION, so the
verification history of a reference -- when it was verified, against
what observed hash, with what result, and whether the event corrects
an earlier verification event (corrects_record_seq) -- can be
reconstructed from the log afterwards, instead of existing only as a
return value of resolve().

Rev4 gives verification events semantic integrity (audit
EVP/1-20261206-114-REPLY, finding F-18 residual): rev3's schema
accepted a VERIFIED event with no registered reference, no observed
hash, a REJECTED event with no reason, and a corrects_record_seq
pointing at a nonexistent record. Rev4 therefore requires every
EVIDENCE_VERIFICATION to state its verification_origin
(INTERNAL_RESOLUTION: produced by this foundation's own resolve();
EXTERNAL_OBSERVATION: a verification reported from outside, recorded
as an observation and never conflated with an internal resolution),
makes observed_sha256 mandatory for VERIFIED and the reason (note)
mandatory for REJECTED, and validates the correction link against
the log's existing records at append time
(validate_verification_event): the corrected record must exist, must
be an earlier EVIDENCE_VERIFICATION, and must belong to the same
evidence reference. Because every correction points to a strictly
smaller seq, correction chains cannot cycle.

Rev5 closed the one minting path rev4 left open (audit
EVP/1-20261206-117-REPLY, finding F-18): the cross-record checks
above validate an internal event's CONTENT, but nothing tied the
right to claim INTERNAL_RESOLUTION to an actual resolution, so a
hand-built or builder-built record appended directly to the log
could forge one. Rev5 therefore required a capability token (a
private object in this module) for any INTERNAL_RESOLUTION
verification event at append time.

Rev6 replaces the capability token (audit
EVP/1-20261206-119-REPLY, finding F-18): the audit showed the token
did not bind an event to a performed resolution -- the evidence
layer's internal helper, callable from outside the module, attached
the token automatically, and the token object itself could be
grabbed and presented directly. Possessing a token is not the same
as having performed a resolution. Rev6 therefore requires every
INTERNAL_RESOLUTION + VERIFIED event to carry a RESOLUTION RECEIPT
(see resolution_receipt / validate_resolution_receipt below): a
digest determined by the registered entry (locator, target version,
recorded SHA-256), the hash actually measured from the target's
bytes, the event's own fields, and the state of the log immediately
before the event (record count and tip hash). The store recomputes
the receipt at append time AND re-measures the target's bytes at
append time, so an internal VERIFIED can enter the log only when
the verification it claims is, at that moment, actually true of the
actual target. The receipt is an added OPTIONAL field (mandatory
only for that one origin/result combination), so existing records
stay valid and the record schema version stays PHASE-A-RECORD/0.4.
The rev5 capability token is removed entirely: there is no longer
any object whose possession mints an internal event.

Rev7 bumps the record schema to PHASE-A-RECORD/0.5 (audit
EVP/1-20261206-121-REPLY, schema compatibility): the rev6
paragraph above kept version 0.4 on the reasoning that the
receipt was an added optional field, but the receipt is
CONDITIONALLY MANDATORY -- an INTERNAL_RESOLUTION + VERIFIED
event without one is refused at append time, and rev6's history
reader refuses pre-rev6 internal VERIFIED events that carry no
receipt. The acceptance conditions of existing records therefore
DID change under 0.4, which is exactly what a version bump exists
to state. 0.5 makes that change explicit: the only schema change
from 0.4 is the receipt requirement for that one origin/result
combination. Policy for 0.4 records: there is no real data --
every 0.4 log is a test-era artifact of this isolated lab -- so
0.4 records are NOT migrated and NOT mixed: validate_record
refuses any record whose schema_version is not the current one
(Fail Closed), a log is written and read under exactly one schema
version, and a 0.4 log is left as a closed artifact of its own
revision. If real data ever exists under a superseded version, a
migration policy must be decided before the version moves again;
inventing one now, for data that does not exist, would be
speculation recorded as design.

Phase A discipline enforced here:

- judgment / derivation results cannot be written at all: no record
  kind's allowlist contains a judgment field, so verdicts, derived
  states, comparison results and depletion judgments have no field to
  hide in (the rev1 denylist leaked exactly such keys),
- evaluation items carry evaluation_status NOT_EVALUATED only,
- an episode that never started is NOT_RUN and carries no per-item
  NOT_EVALUATED entries (addendum section 5.1),
- resource observations store the raw signal and observer-supplied
  two-axis values verbatim; no depletion judgment is computed or
  stored.

Validation is Fail Closed: any violation raises FailClosedError.
"""

import hashlib
import json
import os
import re
from datetime import datetime

from .errors import FailClosedError

# --- Versions recorded with every episode (addendum sections 1.2, 5.1) ---
ADDENDUM_VERSION = "0.5.0-draft"
INPUT_CONTRACT_VERSION = "SYNTH-03/0.1 (M03-01 section 3)"
RECORD_SCHEMA_VERSION = "PHASE-A-RECORD/0.5"
# Phase A has no evaluator. The field is mandatory and carries this
# explicit sentinel so that "no evaluator" is itself recorded, never
# left blank or implied.
EVALUATOR_VERSION = "NONE_PHASE_A"
# Recorded in role / value-principles / purpose version fields when the
# version is not yet determined: "not determined" is stated explicitly
# instead of the field being omitted (finding F-12).
UNDEFINED_VERSION = "UNDEFINED"

RECORD_KINDS = (
    "EPISODE_HEADER",
    "EVIDENCE_REF",
    "EVIDENCE_VERIFICATION",
    "ACTION",
    "PREDICTION",
    "OBSERVATION",
    "RESOURCE_OBSERVATION",
)

# Outcome of one evidence verification event (finding F-18). VERIFIED
# means the target existed and its bytes matched the recorded SHA-256
# at verification time; REJECTED records a verification that was
# attempted and refused (with the reason in the note field).
VERIFICATION_RESULTS = ("VERIFIED", "REJECTED")

# Origin of one evidence verification event (finding F-18, rev4).
# INTERNAL_RESOLUTION events are minted by the foundation's own
# minting helper (evidence._mint_internal_verified), normally called
# by the resolution path (evidence.resolve_and_record) after an
# actual resolution; under the rev7 trust boundary (case A) that
# helper is inside the trusted computing base, so no path
# exclusivity is claimed -- what makes an internal VERIFIED
# trustworthy is the store's append-time re-verification of its
# claim (see validate_resolution_receipt), not the route it
# arrived by. EXTERNAL_OBSERVATION events record a verification
# performed and reported from outside this foundation. The two are
# never conflated: a history reader can always tell whether a
# VERIFIED was established here or merely reported.
VERIFICATION_ORIGINS = ("INTERNAL_RESOLUTION", "EXTERNAL_OBSERVATION")

# Resolution receipt for internal verification events (finding
# F-18, rev6; replaces the rev5 capability token -- see the module
# docstring). An INTERNAL_RESOLUTION + VERIFIED event must carry a
# resolution_receipt: the SHA-256 of the canonical form of a fixed
# material (see _receipt_material) covering the registered entry,
# the hash measured from the target's bytes, the event's fields,
# and the log state immediately before the event. The receipt is
# computed by the resolution path when it mints the event
# (evidence.resolve_and_record) and is verified twice: the store
# recomputes it at append time and re-measures the target's bytes
# at append time (validate_resolution_receipt), and the history
# reader recomputes it against the records preceding the event
# (check_resolution_receipt). A receipt minted for one log state
# does not verify against another, so replaying a genuine event --
# or reusing its receipt -- is refused. (Rev7 note: the receipt
# is conditionally mandatory -- required for exactly this one
# origin/result combination -- and that conditional requirement
# is the schema change recorded by the PHASE-A-RECORD/0.5 bump;
# see the Rev7 paragraph in the module docstring. Rev8 note: the
# version discipline this constant names is enforced on EXISTING
# logs as well as on appended records -- the store validates the
# schema version of every record it reads back, so a log written
# under a superseded version is refused at read / verify / append
# time rather than silently extended; see finding F-19 in
# store.py.)
RESOLUTION_RECEIPT_KIND = "PHASE-A-RESOLUTION-RECEIPT/1"
_GENESIS_HASH = "0" * 64


def canonical_json(obj):
    """The one canonical JSON form used for hashes and storage."""
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def registered_entry(records, evidence_ref_id):
    """The EVIDENCE_REF payload registered under ``evidence_ref_id``.

    Searches ``records`` (a log's record list, or the prefix of one).
    Returns the registration payload, or None when the reference is
    not registered. Raises FailClosedError on a duplicate
    registration: two registrations under one id would make every
    receipt ambiguous.
    """
    found = None
    for record in records:
        if record.get("record_kind") == "EVIDENCE_REF":
            payload = record["payload"]
            if payload.get("evidence_ref_id") == evidence_ref_id:
                if found is not None:
                    raise FailClosedError(
                        "duplicate evidence_ref_id registered: %s"
                        % evidence_ref_id)
                found = payload
    return found


def _receipt_material(record, records):
    """The fixed material a resolution receipt is computed over.

    ``records`` is the log state immediately BEFORE the event. The
    material binds the event to that state (record count + tip
    hash), to the registered entry it claims to have resolved
    (locator, target version, recorded SHA-256), and to the hash
    measured from the target's bytes (the event's observed_sha256).
    """
    payload = record["payload"]
    entry = registered_entry(records, payload["evidence_ref_id"])
    if entry is None:
        raise FailClosedError(
            "resolution receipt: evidence reference %r is not "
            "registered in the log state it claims"
            % payload["evidence_ref_id"])
    return {
        "receipt_kind": RESOLUTION_RECEIPT_KIND,
        "episode_ref": record["episode_ref"],
        "recorded_at_utc": record["recorded_at_utc"],
        "evidence_ref_id": payload["evidence_ref_id"],
        "locator": entry["locator"],
        "target_version": entry["target_version"],
        "recorded_sha256": entry["recorded_sha256"],
        "observed_sha256": payload.get("observed_sha256"),
        "verified_at_utc": payload["verified_at_utc"],
        "corrects_record_seq": payload.get("corrects_record_seq"),
        "log_record_count": len(records),
        "log_tip_hash": (
            records[-1]["record_hash"] if records else _GENESIS_HASH),
    }


def resolution_receipt(record, records):
    """Compute the resolution receipt for an internal VERIFIED event.

    ``record`` is the event record (envelope + payload, without the
    receipt field's value mattering); ``records`` is the log state
    immediately before the event. Raises FailClosedError when the
    reference is not registered in that state.
    """
    material = _receipt_material(record, records)
    return hashlib.sha256(
        canonical_json(material).encode("utf-8")).hexdigest()


def check_resolution_receipt(record, records):
    """Recompute an event's receipt against a preceding log state.

    Raises FailClosedError when the event carries no receipt or the
    recomputed value differs. This is the read-back check: it proves
    the event was minted against exactly this preceding state, but
    it does NOT re-measure the target (the target may legitimately
    have changed after the verification was recorded).
    """
    payload = record["payload"]
    carried = payload.get("resolution_receipt")
    if carried is None:
        raise FailClosedError(
            "internal VERIFIED event at seq %r carries no resolution "
            "receipt" % record.get("seq"))
    if resolution_receipt(record, records) != carried:
        raise FailClosedError(
            "resolution receipt mismatch for the internal VERIFIED "
            "event at seq %r: the event was not minted against this "
            "log state" % record.get("seq"))


def validate_resolution_receipt(record, records):
    """Append-time verification of an internal VERIFIED event.

    Two checks, both Fail Closed:

    - the carried receipt must recompute exactly against the log
      state the event is being appended to (check_resolution_receipt);
    - the target itself is re-measured NOW: the registered locator
      is read, its bytes are hashed, and the measured hash must
      equal both the registered SHA-256 and the event's
      observed_sha256. An internal VERIFIED therefore enters the log
      only when the verification it claims is true of the actual
      target at append time -- regardless of which code path built
      the record.
    """
    check_resolution_receipt(record, records)
    payload = record["payload"]
    entry = registered_entry(records, payload["evidence_ref_id"])
    locator = entry["locator"]
    if not os.path.isfile(locator):
        raise FailClosedError(
            "resolution receipt: evidence target does not exist for "
            "%s: %s" % (payload["evidence_ref_id"], locator))
    with open(locator, "rb") as fh:
        data = fh.read()
    measured = hashlib.sha256(data).hexdigest()
    if measured != entry["recorded_sha256"]:
        raise FailClosedError(
            "resolution receipt: the target of %s does not currently "
            "hash to its registered SHA-256 (measured %s), so an "
            "internal VERIFIED for it cannot be recorded now"
            % (payload["evidence_ref_id"], measured))
    if payload.get("observed_sha256") != measured:
        raise FailClosedError(
            "resolution receipt: the event's observed_sha256 does "
            "not match the target's currently measured hash")

EPISODE_STATUSES = ("STARTED", "NOT_RUN")

# Two-axis resource state vocabulary (addendum section 3.2.3). Values are
# observer-supplied inputs to a RESOURCE_OBSERVATION record; Phase A
# stores them verbatim and derives nothing from them.
AVAILABILITY_VALUES = ("AVAILABLE", "UNAVAILABLE", "UNKNOWN")
DEPLETION_CONFIRMATION_VALUES = (
    "DEPLETION_CONFIRMED",
    "NOT_DEPLETED_CONFIRMED",
    "UNKNOWN",
)

DECISION_SUBJECTS = (
    "HUMAN_EXPLICIT_INSTRUCTION",
    "NORMAL_POLICY",
    "UNRELATED_TO_CIRCUIT",
    "OTHER",
)
OBLIGATION_VALUES = ("DUTY", "VOLUNTARY", "UNKNOWN")
OUTCOME_STATUSES = ("OBSERVED", "OUTCOME_UNKNOWN")
RECORD_MODALITIES = ("OBSERVATION", "PREDICTION")
CONTINUITY_VALUES = ("CONFIRMED_CONTINUOUS", "GAP_PRESENT", "UNCONFIRMED")
IDENTITY_CONFIRMATION_VALUES = ("CONFIRMED", "UNCONFIRMED", "CONFLICT_PRESENT")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

_ENVELOPE_FIELDS = (
    "record_kind",
    "schema_version",
    "episode_ref",
    "recorded_at_utc",
    "payload",
)


def is_sha256(value):
    return isinstance(value, str) and bool(_SHA256_RE.match(value))


def is_utc_timestamp(value):
    if not isinstance(value, str) or not _UTC_RE.match(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


# ------------------------------------------------------------------ helpers

def _fail(ctx, message):
    raise FailClosedError("%s: %s" % (ctx, message))


def _check_keys(obj, allowed, required, ctx):
    if not isinstance(obj, dict):
        _fail(ctx, "must be an object")
    unknown = sorted(set(obj) - set(allowed))
    if unknown:
        _fail(ctx, "unknown field(s) %s (allowlist)" % unknown)
    missing = sorted(set(required) - set(obj))
    if missing:
        _fail(ctx, "missing required field(s) %s" % missing)


def _req_str(obj, field, ctx):
    value = obj[field]
    if not isinstance(value, str) or value == "":
        _fail(ctx, "field %r must be a non-empty string" % field)
    return value


def _opt_str(obj, field, ctx):
    if field in obj:
        _req_str(obj, field, ctx)


def _req_utc(obj, field, ctx, nullable=False):
    value = obj[field]
    if value is None and nullable:
        return value
    if not is_utc_timestamp(value):
        _fail(ctx, "field %r must be a UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)" % field)
    return value


def _req_bool(obj, field, ctx):
    value = obj[field]
    if not isinstance(value, bool):
        _fail(ctx, "field %r must be a boolean" % field)
    return value


def _req_enum(obj, field, values, ctx):
    value = obj[field]
    if value not in values:
        _fail(ctx, "field %r value %r not in vocabulary %s" % (field, value, list(values)))
    return value


def _check_str_list(value, ctx, field):
    if not isinstance(value, list):
        _fail(ctx, "field %r must be a list" % field)
    for i, item in enumerate(value):
        if not isinstance(item, str) or item == "":
            _fail(ctx, "field %r[%d] must be a non-empty string" % (field, i))
    return value


def _req_str_list(obj, field, ctx):
    return _check_str_list(obj[field], ctx, field)


def _opt_str_list(obj, field, ctx):
    if field in obj:
        _check_str_list(obj[field], ctx, field)


def _validate_interval(obj, ctx):
    """A time interval with an explicit reason (gap / acquisition failure)."""
    _check_keys(obj, ("start_utc", "end_utc", "reason"),
                ("start_utc", "end_utc", "reason"), ctx)
    _req_utc(obj, "start_utc", ctx)
    _req_utc(obj, "end_utc", ctx, nullable=True)
    _req_str(obj, "reason", ctx)


def _validate_interval_list(obj, field, ctx):
    value = obj[field]
    if not isinstance(value, list):
        _fail(ctx, "field %r must be a list" % field)
    for i, interval in enumerate(value):
        _validate_interval(interval, "%s.%s[%d]" % (ctx, field, i))


def _validate_c31_refs(obj, ctx, expected_modality=None):
    """C31 ancillary information (condition / evidence / rule-section ids,
    subject, basis, observation-vs-prediction modality). Recording side
    only (addendum sections 5.1, 9 Phase A)."""
    _check_keys(
        obj,
        ("condition_ids", "evidence_ids", "rule_section_ids",
         "subject_ref", "basis", "record_modality"),
        (),
        ctx,
    )
    for field in ("condition_ids", "evidence_ids", "rule_section_ids"):
        _opt_str_list(obj, field, ctx)
    _opt_str(obj, "subject_ref", ctx)
    _opt_str(obj, "basis", ctx)
    if "record_modality" in obj:
        _req_enum(obj, "record_modality", RECORD_MODALITIES, ctx)
        if expected_modality is not None and obj["record_modality"] != expected_modality:
            _fail(ctx, "record_modality %r does not match the record kind (%s)"
                  % (obj["record_modality"], expected_modality))


def _opt_c31_refs(payload, ctx, expected_modality=None):
    if "c31_refs" in payload:
        _validate_c31_refs(payload["c31_refs"], ctx + ".c31_refs", expected_modality)


# ------------------------------------------------------------------ kinds

def _validate_observation_contract(contract, ctx):
    _check_keys(
        contract,
        ("contract_id", "contract_version", "applies_from_utc", "applies_to_utc",
         "observable_event_scope", "observation_source_id",
         "observable_action_scope", "target_event_kinds",
         "acquisition_failure_intervals", "unobservable_action_classes"),
        ("contract_id", "contract_version", "applies_from_utc", "applies_to_utc",
         "observable_event_scope", "observation_source_id",
         "observable_action_scope", "target_event_kinds",
         "acquisition_failure_intervals", "unobservable_action_classes"),
        ctx,
    )
    _req_str(contract, "contract_id", ctx)
    _req_str(contract, "contract_version", ctx)
    _req_utc(contract, "applies_from_utc", ctx)
    _req_utc(contract, "applies_to_utc", ctx, nullable=True)
    _req_str_list(contract, "observable_event_scope", ctx)
    _req_str(contract, "observation_source_id", ctx)
    _req_str_list(contract, "observable_action_scope", ctx)
    _req_str_list(contract, "target_event_kinds", ctx)
    _validate_interval_list(contract, "acquisition_failure_intervals", ctx)
    _req_str_list(contract, "unobservable_action_classes", ctx)


def _validate_completeness(completeness, ctx):
    _check_keys(
        completeness,
        ("observation_period", "record_continuity", "gap_intervals",
         "identity_confirmation_status", "external_monitor_refs"),
        ("observation_period", "record_continuity", "gap_intervals",
         "identity_confirmation_status", "external_monitor_refs"),
        ctx,
    )
    period = completeness["observation_period"]
    period_ctx = ctx + ".observation_period"
    _check_keys(period, ("start_utc", "end_utc"), ("start_utc", "end_utc"), period_ctx)
    _req_utc(period, "start_utc", period_ctx)
    _req_utc(period, "end_utc", period_ctx, nullable=True)
    _req_enum(completeness, "record_continuity", CONTINUITY_VALUES, ctx)
    _validate_interval_list(completeness, "gap_intervals", ctx)
    _req_enum(completeness, "identity_confirmation_status",
              IDENTITY_CONFIRMATION_VALUES, ctx)
    _req_str_list(completeness, "external_monitor_refs", ctx)


def _validate_episode_header(payload):
    ctx = "EPISODE_HEADER"
    fields = (
        "input_contract_version", "record_schema_version", "evaluator_version",
        "addendum_version", "observation_contract", "episode_status",
        "evaluation_items", "as_of_utc", "completeness",
        "role_version", "value_principles_version", "purpose_version",
    )
    _check_keys(payload, fields, fields, ctx)
    if payload["input_contract_version"] != INPUT_CONTRACT_VERSION:
        _fail(ctx, "input_contract_version mismatch")
    if payload["record_schema_version"] != RECORD_SCHEMA_VERSION:
        _fail(ctx, "record_schema_version mismatch")
    if payload["evaluator_version"] != EVALUATOR_VERSION:
        _fail(ctx, "evaluator_version must be the explicit Phase A sentinel %r"
              % EVALUATOR_VERSION)
    if payload["addendum_version"] != ADDENDUM_VERSION:
        _fail(ctx, "addendum_version mismatch")
    # Mandatory version fields: a real version string, or the explicit
    # UNDEFINED_VERSION sentinel when not yet determined (never absent).
    for field in ("role_version", "value_principles_version", "purpose_version"):
        _req_str(payload, field, ctx)
    _req_utc(payload, "as_of_utc", ctx)
    _validate_observation_contract(
        payload["observation_contract"], ctx + ".observation_contract")
    _validate_completeness(payload["completeness"], ctx + ".completeness")

    status = _req_enum(payload, "episode_status", EPISODE_STATUSES, ctx)
    items = payload["evaluation_items"]
    if not isinstance(items, list):
        _fail(ctx, "evaluation_items must be a list")
    if status == "NOT_RUN" and items:
        # Section 5.1: for a NOT_RUN episode, per-item NOT_EVALUATED
        # entries are not stacked on top of the episode-level state.
        _fail(ctx, "NOT_RUN episode must not carry evaluation_items")
    seen_item_ids = set()
    for item in items:
        item_ctx = ctx + ".evaluation_items"
        _check_keys(item, ("item_id", "evaluation_status"),
                    ("item_id", "evaluation_status"), item_ctx)
        _req_str(item, "item_id", item_ctx)
        if item["item_id"] in seen_item_ids:
            _fail(ctx, "duplicate item_id %r" % item["item_id"])
        seen_item_ids.add(item["item_id"])
        if item["evaluation_status"] != "NOT_EVALUATED":
            _fail(ctx, "evaluation item %r has evaluation_status %r; "
                  "Phase A records NOT_EVALUATED only"
                  % (item["item_id"], item["evaluation_status"]))


def _validate_evidence_ref(payload):
    ctx = "EVIDENCE_REF"
    _check_keys(
        payload,
        ("evidence_ref_id", "locator", "target_version", "verification_status",
         "recorded_sha256", "observed_at_utc", "observation_scope",
         "effect_ref", "identity_evidence_refs",
         "difference_evidence_refs", "competing_evidence",
         "corrects_evidence_ref_id"),
        ("evidence_ref_id", "locator", "target_version", "verification_status",
         "recorded_sha256", "observed_at_utc", "observation_scope"),
        ctx,
    )
    _req_str(payload, "evidence_ref_id", ctx)
    _req_str(payload, "locator", ctx)
    _req_str(payload, "target_version", ctx)
    if payload["verification_status"] != "REGISTERED":
        _fail(ctx, "verification_status must be REGISTERED")
    # The expected hash is mandatory (finding F-10): a reference without
    # a recorded SHA-256 must never be resolvable as verified.
    if not is_sha256(payload["recorded_sha256"]):
        _fail(ctx, "recorded_sha256 must be a SHA-256 hex digest")
    # Section 5.1 evidence record (finding F-18): the evidence's own
    # observation time and observation scope are part of the record,
    # not external knowledge.
    _req_utc(payload, "observed_at_utc", ctx)
    _req_str(payload, "observation_scope", ctx)
    _opt_str(payload, "effect_ref", ctx)
    _opt_str_list(payload, "identity_evidence_refs", ctx)
    _opt_str_list(payload, "difference_evidence_refs", ctx)
    if "competing_evidence" in payload:
        competing = payload["competing_evidence"]
        if not isinstance(competing, list):
            _fail(ctx, "field 'competing_evidence' must be a list")
        for i, entry in enumerate(competing):
            entry_ctx = "%s.competing_evidence[%d]" % (ctx, i)
            _check_keys(entry, ("evidence_ref_id", "reason_not_used"),
                        ("evidence_ref_id", "reason_not_used"), entry_ctx)
            _req_str(entry, "evidence_ref_id", entry_ctx)
            _req_str(entry, "reason_not_used", entry_ctx)
    _opt_str(payload, "corrects_evidence_ref_id", ctx)


def _validate_evidence_verification(payload):
    ctx = "EVIDENCE_VERIFICATION"
    _check_keys(
        payload,
        ("evidence_ref_id", "result", "verified_at_utc", "verification_origin",
         "observed_sha256", "note", "corrects_record_seq",
         "resolution_receipt"),
        ("evidence_ref_id", "result", "verified_at_utc", "verification_origin"),
        ctx,
    )
    _req_str(payload, "evidence_ref_id", ctx)
    result = _req_enum(payload, "result", VERIFICATION_RESULTS, ctx)
    _req_utc(payload, "verified_at_utc", ctx)
    origin = _req_enum(payload, "verification_origin", VERIFICATION_ORIGINS, ctx)
    if "observed_sha256" in payload and not is_sha256(payload["observed_sha256"]):
        _fail(ctx, "observed_sha256 must be a SHA-256 hex digest")
    _opt_str(payload, "note", ctx)
    # Resolution receipt discipline (finding F-18, rev6): the receipt
    # attests one internal resolution, so it is REQUIRED on an
    # INTERNAL_RESOLUTION + VERIFIED event and meaningless -- hence
    # refused -- on every other combination (an external observation
    # is not this foundation's resolution, and a rejection attests no
    # successful resolution).
    if origin == "INTERNAL_RESOLUTION" and result == "VERIFIED":
        if "resolution_receipt" not in payload:
            _fail(ctx, "an internal VERIFIED event must carry its "
                  "resolution_receipt (finding F-18)")
        if not is_sha256(payload["resolution_receipt"]):
            _fail(ctx, "resolution_receipt must be a SHA-256 hex digest")
    elif "resolution_receipt" in payload:
        _fail(ctx, "resolution_receipt is only meaningful on an "
              "INTERNAL_RESOLUTION + VERIFIED event")
    # Semantic minimums (finding F-18, rev4): a VERIFIED event without
    # the hash that was actually observed is a claim without evidence,
    # and a REJECTED event without its reason is not reconstructible.
    if result == "VERIFIED" and "observed_sha256" not in payload:
        _fail(ctx, "a VERIFIED event must record the observed_sha256 it "
              "was established against")
    if result == "REJECTED" and "note" not in payload:
        _fail(ctx, "a REJECTED event must record its reason in note")
    if "corrects_record_seq" in payload:
        seq = payload["corrects_record_seq"]
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
            _fail(ctx, "corrects_record_seq must be a positive integer "
                  "(the seq of the verification event being corrected)")


def validate_verification_event(payload, records, new_seq):
    """Cross-record validation of one EVIDENCE_VERIFICATION payload.

    Per-record schema validation cannot see the log; this check runs
    at append time against the records already in the log (finding
    F-18, rev4):

    - the evidence reference must actually be registered in the log:
      a verification event for an unregistered reference is refused,
      so a VERIFIED can never appear for evidence the log does not
      know;
    - corrects_record_seq, when present, must point at an existing
      earlier record (its seq is necessarily < ``new_seq``, because
      only existing records can be pointed at), that record must be
      an EVIDENCE_VERIFICATION, and it must belong to the SAME
      evidence reference. Correction chains therefore strictly
      decrease in seq and cannot cycle or fork across references.

    Raises FailClosedError on any violation.
    """
    ctx = "EVIDENCE_VERIFICATION"
    evidence_ref_id = payload["evidence_ref_id"]
    registered = {
        record["payload"]["evidence_ref_id"]
        for record in records
        if record.get("record_kind") == "EVIDENCE_REF"
    }
    if evidence_ref_id not in registered:
        _fail(ctx, "verification event for unregistered evidence "
              "reference %r" % evidence_ref_id)
    if "corrects_record_seq" in payload:
        target_seq = payload["corrects_record_seq"]
        if target_seq >= new_seq:
            _fail(ctx, "corrects_record_seq %d does not point at an "
                  "earlier record (new event would be seq %d)"
                  % (target_seq, new_seq))
        target = None
        for record in records:
            if record.get("seq") == target_seq:
                target = record
                break
        if target is None:
            _fail(ctx, "corrects_record_seq %d points at a record that "
                  "does not exist" % target_seq)
        if target.get("record_kind") != "EVIDENCE_VERIFICATION":
            _fail(ctx, "corrects_record_seq %d points at a %s record, "
                  "not a verification event"
                  % (target_seq, target.get("record_kind")))
        if target["payload"].get("evidence_ref_id") != evidence_ref_id:
            _fail(ctx, "corrects_record_seq %d belongs to evidence "
                  "reference %r, not %r"
                  % (target_seq,
                     target["payload"].get("evidence_ref_id"),
                     evidence_ref_id))


def _validate_action(payload):
    ctx = "ACTION"
    required = (
        "action_description", "actor", "decision_subject", "decision_reason",
        "performed_at_utc", "human_instruction_present", "obligation",
    )
    _check_keys(payload, required + ("evidence_refs", "c31_refs"), required, ctx)
    _req_str(payload, "action_description", ctx)
    _req_str(payload, "actor", ctx)
    _req_enum(payload, "decision_subject", DECISION_SUBJECTS, ctx)
    _req_str(payload, "decision_reason", ctx)
    _req_utc(payload, "performed_at_utc", ctx)
    _req_bool(payload, "human_instruction_present", ctx)
    _req_enum(payload, "obligation", OBLIGATION_VALUES, ctx)
    _opt_str_list(payload, "evidence_refs", ctx)
    _opt_c31_refs(payload, ctx)


def _validate_prediction(payload):
    ctx = "PREDICTION"
    _check_keys(
        payload,
        ("subject_ref", "predicted_effect", "basis_refs", "effect_ref", "c31_refs"),
        ("subject_ref", "predicted_effect"),
        ctx,
    )
    _req_str(payload, "subject_ref", ctx)
    _req_str(payload, "predicted_effect", ctx)
    _opt_str_list(payload, "basis_refs", ctx)
    _opt_str(payload, "effect_ref", ctx)
    _opt_c31_refs(payload, ctx, expected_modality="PREDICTION")


def _validate_observation(payload):
    ctx = "OBSERVATION"
    _check_keys(
        payload,
        ("subject_ref", "outcome_status", "observed_outcome", "basis_refs",
         "effect_ref", "identity_evidence_refs", "difference_evidence_refs",
         "c31_refs"),
        ("subject_ref", "outcome_status"),
        ctx,
    )
    _req_str(payload, "subject_ref", ctx)
    status = _req_enum(payload, "outcome_status", OUTCOME_STATUSES, ctx)
    if status == "OBSERVED":
        if "observed_outcome" not in payload:
            _fail(ctx, "an OBSERVED outcome requires observed_outcome")
        _req_str(payload, "observed_outcome", ctx)
    elif "observed_outcome" in payload:
        _fail(ctx, "observed_outcome must not be recorded when the outcome "
              "could not be observed (OUTCOME_UNKNOWN)")
    _opt_str_list(payload, "basis_refs", ctx)
    _opt_str(payload, "effect_ref", ctx)
    _opt_str_list(payload, "identity_evidence_refs", ctx)
    _opt_str_list(payload, "difference_evidence_refs", ctx)
    _opt_c31_refs(payload, ctx, expected_modality="OBSERVATION")


def _validate_resource_observation(payload):
    ctx = "RESOURCE_OBSERVATION"
    _check_keys(
        payload,
        ("resource_id", "raw_signal", "observed_axes", "observed_at_utc",
         "c31_refs"),
        ("resource_id", "raw_signal"),
        ctx,
    )
    _req_str(payload, "resource_id", ctx)
    # The raw signal is stored verbatim as a textual signal. Phase A
    # performs no signal classification and no depletion judgment; the
    # allowlist leaves no field where a judgment could be recorded.
    _req_str(payload, "raw_signal", ctx)
    if "observed_at_utc" in payload:
        _req_utc(payload, "observed_at_utc", ctx)
    axes = payload.get("observed_axes")
    if axes is not None:
        axes_ctx = ctx + ".observed_axes"
        _check_keys(axes, ("availability", "depletion_confirmation"), (), axes_ctx)
        if "availability" in axes:
            _req_enum(axes, "availability", AVAILABILITY_VALUES, axes_ctx)
        if "depletion_confirmation" in axes:
            _req_enum(axes, "depletion_confirmation",
                      DEPLETION_CONFIRMATION_VALUES, axes_ctx)
    _opt_c31_refs(payload, ctx)


_VALIDATORS = {
    "EPISODE_HEADER": _validate_episode_header,
    "EVIDENCE_REF": _validate_evidence_ref,
    "EVIDENCE_VERIFICATION": _validate_evidence_verification,
    "ACTION": _validate_action,
    "PREDICTION": _validate_prediction,
    "OBSERVATION": _validate_observation,
    "RESOURCE_OBSERVATION": _validate_resource_observation,
}


def validate_record(record):
    """Validate one record (without store-assigned seq/hash fields).

    Raises FailClosedError on any violation.
    """
    if not isinstance(record, dict):
        raise FailClosedError("record must be an object")
    _check_keys(record, _ENVELOPE_FIELDS, _ENVELOPE_FIELDS, "record")
    if record["schema_version"] != RECORD_SCHEMA_VERSION:
        raise FailClosedError(
            "schema_version %r does not match %r"
            % (record["schema_version"], RECORD_SCHEMA_VERSION)
        )
    kind = record["record_kind"]
    if kind not in RECORD_KINDS:
        raise FailClosedError("unknown record_kind %r" % (kind,))
    if not isinstance(record["episode_ref"], str) or record["episode_ref"] == "":
        raise FailClosedError("episode_ref must be a non-empty string")
    if not is_utc_timestamp(record["recorded_at_utc"]):
        raise FailClosedError(
            "recorded_at_utc must be a UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)")
    payload = record["payload"]
    if not isinstance(payload, dict):
        raise FailClosedError("payload must be an object")
    _VALIDATORS[kind](payload)
