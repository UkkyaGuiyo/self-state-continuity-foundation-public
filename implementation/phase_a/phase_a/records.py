"""Record builders.

Each builder returns a plain record dict (envelope + payload) ready for
AppendOnlyLog.append. Builders only assemble records; all discipline
is enforced by schema.validate_record at append time (allowlist +
strict types, rev2).

Field notes (addendum section 5.1; audit findings F-10, F-12, F-18):

- episode headers always carry role / value-principles / purpose
  versions; when a version is not yet determined the builder records
  the explicit UNDEFINED_VERSION sentinel rather than omitting the
  field.
- evidence references always carry the expected SHA-256 of their
  target; registration without one is refused by validation.
- evidence references also record the evidence's own observation
  time and observation scope, any competing evidence that was not
  used (with the reason for each), and -- for a corrected
  registration -- the id of the registration it corrects (F-18).
- verification outcomes are recorded as EVIDENCE_VERIFICATION
  records (a separate append), so the verification history of a
  reference is part of the log itself (F-18).
- PREDICTION and OBSERVATION records may carry an effect_ref and
  C31 ancillary references; OBSERVATION records may additionally carry
  identity / difference evidence references (the D7 recording forms).
"""

from .schema import (
    ADDENDUM_VERSION,
    EVALUATOR_VERSION,
    INPUT_CONTRACT_VERSION,
    RECORD_SCHEMA_VERSION,
    UNDEFINED_VERSION,
)


def _envelope(record_kind, episode_ref, recorded_at_utc, payload):
    return {
        "record_kind": record_kind,
        "schema_version": RECORD_SCHEMA_VERSION,
        "episode_ref": episode_ref,
        "recorded_at_utc": recorded_at_utc,
        "payload": payload,
    }


def episode_header(
    episode_ref,
    recorded_at_utc,
    observation_contract,
    as_of_utc,
    completeness,
    episode_status="STARTED",
    evaluation_items=None,
    role_version=UNDEFINED_VERSION,
    value_principles_version=UNDEFINED_VERSION,
    purpose_version=UNDEFINED_VERSION,
):
    """Header record for one episode (one evaluation round).

    Carries every version and identification field the addendum
    requires (section 5.1): input contract, record schema, evaluator
    (explicit Phase A sentinel), addendum, role / value-principles /
    purpose versions (explicit UNDEFINED sentinel when not yet
    determined), the evaluation point in time (as_of_utc), the
    completeness block (observation period, record continuity, gap
    intervals, identity confirmation status, external monitor
    references), and the observation contract (id, version, application
    period, observable event scope, observation source, observable
    action scope, target event kinds, acquisition failure intervals,
    unobservable action classes). Evaluation items, if any, are
    recorded with NOT_EVALUATED by the caller and enforced by
    validation.
    """
    payload = {
        "input_contract_version": INPUT_CONTRACT_VERSION,
        "record_schema_version": RECORD_SCHEMA_VERSION,
        "evaluator_version": EVALUATOR_VERSION,
        "addendum_version": ADDENDUM_VERSION,
        "role_version": role_version,
        "value_principles_version": value_principles_version,
        "purpose_version": purpose_version,
        "as_of_utc": as_of_utc,
        "completeness": completeness,
        "observation_contract": observation_contract,
        "episode_status": episode_status,
        "evaluation_items": evaluation_items if evaluation_items is not None else [],
    }
    return _envelope("EPISODE_HEADER", episode_ref, recorded_at_utc, payload)


def evidence_ref(
    episode_ref,
    recorded_at_utc,
    evidence_ref_id,
    locator,
    target_version,
    recorded_sha256,
    *,
    observed_at_utc,
    observation_scope,
    effect_ref=None,
    identity_evidence_refs=None,
    difference_evidence_refs=None,
    competing_evidence=None,
    corrects_evidence_ref_id=None,
):
    """Register an evidence reference (addendum section 5.1).

    The expected SHA-256 of the target is mandatory (finding F-10).
    The evidence's own observation time (observed_at_utc) and
    observation scope are mandatory parts of the section 5.1 evidence
    record (finding F-18). competing_evidence, when given, is a list
    of {"evidence_ref_id": ..., "reason_not_used": ...} entries for
    competing evidence that was considered and not used.
    corrects_evidence_ref_id links a corrected registration back to
    the registration it corrects; the original registration is never
    rewritten (corrections are appends, C30/C32).
    """
    payload = {
        "evidence_ref_id": evidence_ref_id,
        "locator": locator,
        "target_version": target_version,
        "verification_status": "REGISTERED",
        "recorded_sha256": recorded_sha256,
        "observed_at_utc": observed_at_utc,
        "observation_scope": observation_scope,
    }
    if effect_ref is not None:
        payload["effect_ref"] = effect_ref
    if identity_evidence_refs is not None:
        payload["identity_evidence_refs"] = identity_evidence_refs
    if difference_evidence_refs is not None:
        payload["difference_evidence_refs"] = difference_evidence_refs
    if competing_evidence is not None:
        payload["competing_evidence"] = competing_evidence
    if corrects_evidence_ref_id is not None:
        payload["corrects_evidence_ref_id"] = corrects_evidence_ref_id
    return _envelope("EVIDENCE_REF", episode_ref, recorded_at_utc, payload)


def evidence_verification(
    episode_ref,
    recorded_at_utc,
    evidence_ref_id,
    result,
    verified_at_utc,
    *,
    verification_origin,
    observed_sha256=None,
    note=None,
    corrects_record_seq=None,
    resolution_receipt=None,
):
    """Record one evidence verification event (finding F-18).

    Verification outcomes are persisted as their own append-only
    records so that, afterwards, the log alone shows when a reference
    was verified, what hash was actually observed, and what the
    outcome was. result is VERIFIED or REJECTED; a REJECTED event
    carries the refusal reason in note. verification_origin is
    mandatory (rev4): INTERNAL_RESOLUTION for events produced by this
    foundation's own resolution path, EXTERNAL_OBSERVATION for a
    verification performed and reported from outside -- the two are
    recorded distinctly and never conflated. A VERIFIED event must
    carry the observed_sha256 it was established against, and a
    REJECTED event must carry its reason; both are enforced by
    validation. corrects_record_seq, when given, is the seq of an
    earlier EVIDENCE_VERIFICATION record that this event corrects or
    supersedes (re-verification); the earlier event itself is never
    modified, and the link's validity (existence, kind, same
    reference) is checked against the log at append time.

    Note (finding F-18, rev6): this builder only ASSEMBLES a record.
    A record claiming verification_origin INTERNAL_RESOLUTION with
    result VERIFIED must carry a resolution_receipt (see
    schema.resolution_receipt) that recomputes against the log state
    it is appended to, and AppendOnlyLog.append additionally
    re-measures the evidence target at append time; building such a
    record here and appending it directly does not mint an internal
    verification unless the verification it claims is actually true
    of the actual target at that moment.
    """
    payload = {
        "evidence_ref_id": evidence_ref_id,
        "result": result,
        "verified_at_utc": verified_at_utc,
        "verification_origin": verification_origin,
    }
    if observed_sha256 is not None:
        payload["observed_sha256"] = observed_sha256
    if note is not None:
        payload["note"] = note
    if corrects_record_seq is not None:
        payload["corrects_record_seq"] = corrects_record_seq
    if resolution_receipt is not None:
        payload["resolution_receipt"] = resolution_receipt
    return _envelope("EVIDENCE_VERIFICATION", episode_ref, recorded_at_utc, payload)


def action(
    episode_ref,
    recorded_at_utc,
    action_description,
    actor,
    decision_subject,
    decision_reason,
    performed_at_utc,
    human_instruction_present,
    obligation,
    evidence_refs=None,
    c31_refs=None,
):
    """Record of an action (or inaction) actually taken (section 5.1).

    Kept separate from circuit output; in Phase A the circuit produces
    no output, so this records only what the acting subject did.
    """
    payload = {
        "action_description": action_description,
        "actor": actor,
        "decision_subject": decision_subject,
        "decision_reason": decision_reason,
        "performed_at_utc": performed_at_utc,
        "human_instruction_present": human_instruction_present,
        "obligation": obligation,
    }
    if evidence_refs is not None:
        payload["evidence_refs"] = evidence_refs
    if c31_refs is not None:
        payload["c31_refs"] = c31_refs
    return _envelope("ACTION", episode_ref, recorded_at_utc, payload)


def prediction(
    episode_ref,
    recorded_at_utc,
    subject_ref,
    predicted_effect,
    basis_refs=None,
    effect_ref=None,
    c31_refs=None,
):
    """A predicted effect, recorded separately from observation (C31/C32)."""
    payload = {"subject_ref": subject_ref, "predicted_effect": predicted_effect}
    if basis_refs is not None:
        payload["basis_refs"] = basis_refs
    if effect_ref is not None:
        payload["effect_ref"] = effect_ref
    if c31_refs is not None:
        payload["c31_refs"] = c31_refs
    return _envelope("PREDICTION", episode_ref, recorded_at_utc, payload)


def observation(
    episode_ref,
    recorded_at_utc,
    subject_ref,
    outcome_status,
    observed_outcome=None,
    basis_refs=None,
    effect_ref=None,
    identity_evidence_refs=None,
    difference_evidence_refs=None,
    c31_refs=None,
):
    """An observed outcome. Never overwrites a PREDICTION record.

    outcome_status is OBSERVED (with observed_outcome) or
    OUTCOME_UNKNOWN when the outcome could not be observed (addendum
    section 5.1); outcomes are never inferred into success/failure.
    effect_ref, identity_evidence_refs and difference_evidence_refs
    are the D7 recording forms tying the observation to the effect it
    concerns and to the evidence about identity / difference.
    """
    payload = {"subject_ref": subject_ref, "outcome_status": outcome_status}
    if observed_outcome is not None:
        payload["observed_outcome"] = observed_outcome
    if basis_refs is not None:
        payload["basis_refs"] = basis_refs
    if effect_ref is not None:
        payload["effect_ref"] = effect_ref
    if identity_evidence_refs is not None:
        payload["identity_evidence_refs"] = identity_evidence_refs
    if difference_evidence_refs is not None:
        payload["difference_evidence_refs"] = difference_evidence_refs
    if c31_refs is not None:
        payload["c31_refs"] = c31_refs
    return _envelope("OBSERVATION", episode_ref, recorded_at_utc, payload)


def resource_observation(
    episode_ref,
    recorded_at_utc,
    resource_id,
    raw_signal,
    observed_axes=None,
    observed_at_utc=None,
    c31_refs=None,
):
    """A raw resource observation (addendum section 3).

    raw_signal is stored verbatim. observed_axes, when present, holds
    observer-supplied two-axis values (section 3.2.3) as inputs; Phase A
    performs no signal classification and no depletion judgment.
    """
    payload = {"resource_id": resource_id, "raw_signal": raw_signal}
    if observed_axes is not None:
        payload["observed_axes"] = observed_axes
    if observed_at_utc is not None:
        payload["observed_at_utc"] = observed_at_utc
    if c31_refs is not None:
        payload["c31_refs"] = c31_refs
    return _envelope("RESOURCE_OBSERVATION", episode_ref, recorded_at_utc, payload)
