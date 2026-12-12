"""Value constraints (contract 6.4, R-24) and retention classification
(contract 5).

Three collation classes:
- Class A: identifiers resolvable inside the same segment (record seq,
  record_hash, evidence_ref_id). Resolution is an existence check
  against the segment's own records.
- Class B: format / constant checks (hash format, timestamp format,
  fixed-vocabulary membership as already enforced by Phase A, version
  constants and version forms).
- Class C: identifiers with NO registry in this implementation. Only
  the strict character format of R-24 is checked; a format pass never
  asserts that the identifier is semantically correct (contract 5.3,
  6.4 R-24, 14).

Classification (contract 5.2) is categorical: FOLD / EVENT / PINNED /
UNKNOWN. No numeric weights, sums or thresholds are computed anywhere.
"""
import re

from . import _phasea  # noqa: F401
from phase_a import schema as phase_a_schema  # noqa: E402
from .errors import FailClosedError  # noqa: E402

# ------------------------------------------------------------ class C
_CLASS_C_CHARS = re.compile(r"^[A-Za-z0-9\-_.]+$")
_CLASS_C_NS = re.compile(r"^[a-z0-9-]+$")
_CLASS_C_SYMBOLS = "-_."


def valid_class_c(value, allow_namespace: bool) -> bool:
    """R-24 strict format. ASCII alphanumerics plus '-_.'; must start
    with an alphanumeric; no consecutive symbols; no trailing symbol;
    at most 128 UTF-8 bytes; an optional single namespace prefix
    'ns:' ([a-z0-9-], at most 32 bytes) where the field's rule allows
    it. No Unicode normalisation is performed."""
    if not isinstance(value, str) or not value:
        return False
    body = value
    if ":" in value:
        if not allow_namespace or value.count(":") != 1:
            return False
        ns, body = value.split(":")
        if len(ns.encode("utf-8")) > 32 or not _CLASS_C_NS.match(ns):
            return False
        if not body:
            return False
    if len(body.encode("utf-8")) > 128:
        return False
    if not _CLASS_C_CHARS.match(body):
        return False
    if not body[0].isalnum() or not body[-1].isalnum():
        return False
    prev_symbol = False
    for ch in body:
        is_symbol = ch in _CLASS_C_SYMBOLS
        if is_symbol and prev_symbol:
            return False
        prev_symbol = is_symbol
    return True


# ------------------------------------------------------- version forms
_NUMERIC_VERSION = re.compile(r"^[0-9][0-9a-z.\-]*$")

_VERSION_CONSTANTS = {
    "record_schema_version": phase_a_schema.RECORD_SCHEMA_VERSION,
    "input_contract_version": phase_a_schema.INPUT_CONTRACT_VERSION,
    "evaluator_version": phase_a_schema.EVALUATOR_VERSION,
    "addendum_version": phase_a_schema.ADDENDUM_VERSION,
}
_UNDEFINED_OK_FIELDS = ("role_version", "value_principles_version",
                        "purpose_version")


def valid_numeric_version(value) -> bool:
    return (isinstance(value, str)
            and len(value.encode("utf-8")) <= 64
            and bool(_NUMERIC_VERSION.match(value)))


def version_acceptance(field_name: str, value) -> bool:
    """Contract 6.4 (R-06/R-22 version acceptance forms):
    (a) constant-matched fields accept only the Phase A constant;
    (b) role / value_principles / purpose versions additionally accept
        the UNDEFINED sentinel;
    (c) all other version fields accept only the numeric version form.
    """
    if field_name in _VERSION_CONSTANTS:
        return value == _VERSION_CONSTANTS[field_name]
    if field_name in _UNDEFINED_OK_FIELDS:
        return value == phase_a_schema.UNDEFINED_VERSION or valid_numeric_version(value)
    return valid_numeric_version(value)


# ------------------------------------------------- classification keys
# (field path, check kind) per record kind, exactly the contract 6.4
# classification-key item table. Check kinds: vocab (fixed vocabulary,
# membership enforced by Phase A), vocab_none (absent axis/value counts
# as the string "NONE"), version_const / version_any (see
# version_acceptance), class_c_plain (R-24, no namespace),
# class_c_ns (R-24, namespace allowed), bool.
KEY_FIELDS = {
    "EPISODE_HEADER": [
        ("payload.episode_status", "vocab"),
        ("payload.input_contract_version", "version_any"),
        ("payload.record_schema_version", "version_any"),
        ("payload.evaluator_version", "version_any"),
        ("payload.addendum_version", "version_any"),
        ("payload.role_version", "version_any"),
        ("payload.value_principles_version", "version_any"),
        ("payload.purpose_version", "version_any"),
        ("payload.observation_contract.contract_id", "class_c_ns"),
        ("payload.observation_contract.contract_version", "version_any"),
        ("payload.observation_contract.observation_source_id", "class_c_ns"),
        ("payload.completeness.record_continuity", "vocab"),
        ("payload.completeness.identity_confirmation_status", "vocab"),
    ],
    "EVIDENCE_REF": [
        ("payload.target_version", "version_any"),
        ("payload.verification_status", "vocab"),
    ],
    "EVIDENCE_VERIFICATION": [
        ("payload.result", "vocab"),
        ("payload.verification_origin", "vocab"),
    ],
    "ACTION": [
        ("payload.actor", "class_c_plain"),
        ("payload.decision_subject", "vocab"),
        ("payload.obligation", "vocab"),
        ("payload.human_instruction_present", "bool"),
    ],
    "PREDICTION": [
        ("payload.subject_ref", "class_c_ns"),
        ("payload.c31_refs.record_modality", "vocab_none"),
    ],
    "OBSERVATION": [
        ("payload.subject_ref", "class_c_ns"),
        ("payload.outcome_status", "vocab"),
        ("payload.c31_refs.record_modality", "vocab_none"),
    ],
    "RESOURCE_OBSERVATION": [
        ("payload.resource_id", "class_c_ns"),
        ("payload.observed_axes.availability", "vocab_none"),
        ("payload.observed_axes.depletion_confirmation", "vocab_none"),
    ],
}

_MISSING = object()


def _lookup(record, path):
    cur = record
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


def _check_value(field_path, check, value):
    """Returns None when the value satisfies its constraint, else a
    failure reason string."""
    leaf = field_path.split(".")[-1]
    if check == "vocab":
        if not isinstance(value, str):
            return f"{field_path}: not a string"
        return None
    if check == "vocab_none":
        if value is _MISSING:
            return None
        if not isinstance(value, str):
            return f"{field_path}: not a string"
        return None
    if check == "bool":
        if not isinstance(value, bool):
            return f"{field_path}: not a boolean"
        return None
    if check in ("version_const", "version_any"):
        if not version_acceptance(leaf, value):
            return f"{field_path}: version form not accepted"
        return None
    if check == "class_c_plain":
        if not valid_class_c(value, allow_namespace=False):
            return f"{field_path}: class C format violation"
        return None
    if check == "class_c_ns":
        if not valid_class_c(value, allow_namespace=True):
            return f"{field_path}: class C format violation"
        return None
    return f"{field_path}: unknown check {check}"


def classification_key(record):
    """Build the classification key of a record per contract 6.4.

    Returns (key_dict, None) on success or (None, reason) when any key
    item is missing or violates its value constraint (the record then
    classifies as UNKNOWN, contract 5.2). Absent vocab_none items are
    represented by the string "NONE" (R-17)."""
    kind = record.get("record_kind")
    spec = KEY_FIELDS.get(kind)
    if spec is None:
        return None, f"unknown record_kind {kind!r}"
    key = {}
    for path, check in spec:
        value = _lookup(record, path)
        if value is _MISSING and check != "vocab_none":
            return None, f"{path}: missing"
        failure = _check_value(path, check, value)
        if failure is not None:
            return None, failure
        key[path] = "NONE" if value is _MISSING else value
    return key, None


def key_fingerprint(key_dict) -> str:
    from .util import canonical_json
    return canonical_json(key_dict)


# ------------------------------------------------------- classification
def classify_record(record, *, history_keys, history_complete,
                    pinned: bool, signal_attachment):
    """Classify one record (contract 5.2). Returns a dict with:
    classes (sorted list drawn from EVENT/PINNED/UNKNOWN, or ["FOLD"]),
    key (key dict or None), key_failure (reason or None), reasons.

    EVENT criteria fixed by the contract: first appearance (categorical:
    the key never appeared in the retained history), depletion
    confirmation, gap presence, an accepted pleasure/displeasure signal
    attached by the signal side, and state change. State change is
    carried by EVIDENCE_VERIFICATION records, which are the records of
    verification-status transitions (REGISTERED -> VERIFIED/REJECTED)
    in the Phase A record model; this mapping is an implementation
    design decision recorded in the report.

    A record whose key cannot be determined because the retained
    history is itself summarised (a prior segment at Stage >= 2) is
    UNKNOWN, held at EVENT granularity, never folded (contract 5.2).
    """
    key, failure = classification_key(record)
    reasons = []
    classes = set()
    if pinned:
        classes.add("PINNED")
        reasons.append("PINNED_BY_CONFIRMED_DERIVATION")
    event = False
    kind = record.get("record_kind")
    payload = record.get("payload") or {}
    if kind == "EVIDENCE_VERIFICATION":
        event = True
        reasons.append("STATE_CHANGE")
    if kind == "RESOURCE_OBSERVATION":
        axes = payload.get("observed_axes") or {}
        if axes.get("depletion_confirmation") == "DEPLETION_CONFIRMED":
            event = True
            reasons.append("DEPLETION_CONFIRMED")
    if kind == "EPISODE_HEADER":
        completeness = payload.get("completeness") or {}
        if completeness.get("gap_intervals"):
            event = True
            reasons.append("GAP_PRESENT")
    if signal_attachment is not None and signal_attachment.get("acceptance") == "ACCEPTED":
        event = True
        reasons.append("ACCEPTED_SIGNAL_ATTACHED")
    if failure is not None:
        classes.add("UNKNOWN")
        reasons.append("VALUE_CONSTRAINT_FAILURE: " + failure)
    elif key_fingerprint(key) not in history_keys:
        if history_complete:
            event = True
            reasons.append("FIRST_APPEARANCE")
        else:
            classes.add("UNKNOWN")
            reasons.append("FIRST_APPEARANCE_UNCONFIRMABLE_HISTORY_SUMMARISED")
    if event:
        classes.add("EVENT")
    if not classes:
        classes = {"FOLD"}
    return {"classes": sorted(classes), "key": key,
            "key_failure": failure, "reasons": reasons}


# ------------------------------------------------- summary event items
def event_item(record, classification, *, protected: bool,
               signal_attachment, segment_evidence_ids):
    """The structured item kept for an EVENT-granularity record in a
    summary: only the fields the contract 6.4 table allows for that
    record kind. Free text, locators, reasons, raw payloads and scopes
    are never copied (contract 6.4 prohibitions)."""
    item = {
        "seq": record["seq"],
        "record_hash": record["record_hash"],
        "record_kind": record["record_kind"],
        "recorded_at_utc": record["recorded_at_utc"],
        "retention_classes": classification["classes"],
        "classification_key": classification["key"],
        "event_reasons": classification["reasons"],
    }
    kind = record["record_kind"]
    payload = record.get("payload") or {}
    if kind == "EVIDENCE_VERIFICATION":
        item["evidence_ref_id"] = payload["evidence_ref_id"]
        item["result"] = payload["result"]
        item["verification_origin"] = payload["verification_origin"]
        item["verified_at_utc"] = payload["verified_at_utc"]
        if payload.get("observed_sha256") is not None:
            item["observed_sha256"] = payload["observed_sha256"]
        if payload.get("corrects_record_seq") is not None:
            item["corrects_record_seq"] = payload["corrects_record_seq"]
    elif kind == "RESOURCE_OBSERVATION":
        item["resource_id"] = payload["resource_id"]
        axes = payload.get("observed_axes") or {}
        kept = {k: axes[k] for k in ("availability", "depletion_confirmation")
                if k in axes}
        item["observed_axes"] = kept
        item["observed_at_utc"] = payload["observed_at_utc"]
    elif kind == "EPISODE_HEADER":
        completeness = payload.get("completeness") or {}
        item["gap_intervals"] = [
            {"start_utc": iv["start_utc"], "end_utc": iv["end_utc"]}
            for iv in completeness.get("gap_intervals", [])
        ]
    if signal_attachment is not None:
        item["valence_signal"] = {
            "acceptance": signal_attachment["acceptance"],
            "kind": signal_attachment["kind"],
        }
    if protected:
        item["backpropagation_protected"] = True
    return item


# ------------------------------------------------------ backpropagation
def validate_granularity_protection(protection, *, derivations_by_id,
                                    signal_attachments_by_ref):
    """Contract 11.1/11.6: a granularity protection is valid only when
    its basis is (a) a confirmed derivation produced by an approved
    derivation rule (interest derivation), whose evidence references
    include the protected record itself, or (b) an ACCEPTED
    pleasure/displeasure signal attached to the protected record
    itself. REJECTED / UNKNOWN signals, emotion-derivation results and
    signals attached to other records are refused."""
    basis = protection.get("basis") or {}
    btype = basis.get("type")
    ref = (protection["segment_id"], protection["record_seq"],
           protection["record_hash"])
    if btype == "INTEREST_DERIVATION":
        derivation = derivations_by_id.get(basis.get("derivation_id"))
        if derivation is None:
            raise FailClosedError("protection basis derivation not found")
        if derivation.get("status") != "CONFIRMED":
            raise FailClosedError("protection basis derivation not confirmed")
        if derivation.get("rule_approved") is not True:
            raise FailClosedError("protection basis rule not approved")
        refs = {(r["segment_id"], r["seq"], r["record_hash"])
                for r in derivation.get("evidence_record_refs", [])}
        if ref not in refs:
            raise FailClosedError(
                "derivation evidence does not include the protected record")
        return {"type": "INTEREST_DERIVATION",
                "derivation_id": derivation["derivation_id"],
                "rule_version": derivation["rule_version"]}
    if btype == "ACCEPTED_SIGNAL":
        attachment = signal_attachments_by_ref.get(ref)
        if attachment is None:
            raise FailClosedError(
                "no signal attachment on the protected record itself")
        if attachment.get("acceptance") != "ACCEPTED":
            raise FailClosedError(
                "signal basis is not ACCEPTED (REJECTED/UNKNOWN cannot protect)")
        return {"type": "ACCEPTED_SIGNAL",
                "acceptance": "ACCEPTED", "kind": attachment["kind"]}
    raise FailClosedError(
        f"protection basis type not permitted: {btype!r} "
        "(emotion derivations and other bases are prohibited, contract 11.6)")


def validate_delay_basis(basis, *, derivations_by_id,
                         segment_signal_attachments):
    """Contract 11.1: a transition delay rests on the same permitted
    bases as a granularity protection, at period scope."""
    btype = (basis or {}).get("type")
    if btype == "INTEREST_DERIVATION":
        derivation = derivations_by_id.get(basis.get("derivation_id"))
        if derivation is None or derivation.get("status") != "CONFIRMED" \
                or derivation.get("rule_approved") is not True:
            raise FailClosedError("delay basis derivation not usable")
        return {"type": "INTEREST_DERIVATION",
                "derivation_id": derivation["derivation_id"],
                "rule_version": derivation["rule_version"]}
    if btype == "ACCEPTED_SIGNAL":
        if not any(a.get("acceptance") == "ACCEPTED"
                   for a in segment_signal_attachments):
            raise FailClosedError("no ACCEPTED signal in the period")
        return {"type": "ACCEPTED_SIGNAL", "acceptance": "ACCEPTED"}
    raise FailClosedError(
        f"delay basis type not permitted: {btype!r} (contract 11.6)")
