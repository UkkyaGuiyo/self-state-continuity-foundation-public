"""Synthetic fixtures for the retention layer tests.

All data is synthetic. Records are built with the Phase A builders so
they pass Phase A validation exactly as production-shaped records
would. Marker strings (MARKER-*) are planted in fields the retention
contract prohibits in summaries (locators, notes, reasons, raw
signals, free text) so tests can prove they never leak into a summary.

Scenario:
- Segment 2026-09 (month A): a full record mix, one depletion, one
  repeated ACTION key (the second occurrence is not a first
  appearance), one PINNED record (prediction, via derivation D-001),
  one ACCEPTED signal attachment.
- Segment 2026-10 (month B): a gap header, an ACTION whose key already
  appeared in month A (FOLD), a protected FOLD record (via derivation
  D-002), an ACTION with a class-C-invalid actor (UNKNOWN class), a
  REJECTED signal attachment (cannot protect, cannot make EVENT).
"""
import json
import os
from pathlib import Path

from retention import _phasea  # noqa: F401
from phase_a import records as pa  # noqa: E402

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"

SHA_A = "a" * 64
SHA_B = "b" * 64


def _contract(contract_id="contract-alpha", gap=False, failures=()):
    return {
        "contract_id": contract_id,
        "contract_version": "1.0",
        "applies_from_utc": "2026-07-01T00:00:00Z",
        "applies_to_utc": None,
        "observable_event_scope": ["MARKER-EVENT-SCOPE"],
        "observation_source_id": "source-main",
        "observable_action_scope": ["MARKER-ACTION-SCOPE"],
        "target_event_kinds": ["ACTION"],
        "acquisition_failure_intervals": [
            {"start_utc": s, "end_utc": e, "reason": "MARKER-FAIL-REASON"}
            for s, e in failures],
        "unobservable_action_classes": ["MARKER-UNOBSERVABLE"],
    }


def _completeness(gaps=()):
    return {
        "observation_period": {"start_utc": "2026-07-01T00:00:00Z",
                               "end_utc": None},
        "record_continuity": "CONFIRMED_CONTINUOUS",
        "gap_intervals": [{"start_utc": s, "end_utc": e,
                           "reason": "MARKER-GAP-REASON"} for s, e in gaps],
        "identity_confirmation_status": "CONFIRMED",
        "external_monitor_refs": [],
    }


def header(ep, at, gaps=(), failures=()):
    return pa.episode_header(
        ep, at, _contract(failures=failures), at, _completeness(gaps),
        episode_status="STARTED")


def evidence_ref(ep, at, ref_id="ev-1"):
    return pa.evidence_ref(
        ep, at, ref_id, "MARKER-LOCATOR-" + ref_id, "1.0", SHA_A,
        observed_at_utc=at, observation_scope="MARKER-SCOPE")


def verification(ep, at, ref_id="ev-1", result="VERIFIED"):
    return pa.evidence_verification(
        ep, at, ref_id, result, at,
        verification_origin="EXTERNAL_OBSERVATION",
        observed_sha256=SHA_A if result == "VERIFIED" else None,
        note="MARKER-NOTE" if result == "REJECTED" else None)


def action(ep, at, actor="retention-clerk"):
    return pa.action(
        ep, at, "MARKER-ACTION-TEXT", actor, "NORMAL_POLICY",
        "MARKER-REASON", at, False, "DUTY")


def prediction(ep, at, subject="subject-1"):
    return pa.prediction(
        ep, at, subject, "MARKER-EFFECT",
        c31_refs={"record_modality": "PREDICTION"})


def observation(ep, at, subject="subject-1"):
    return pa.observation(
        ep, at, subject, "OBSERVED", observed_outcome="MARKER-OUTCOME",
        c31_refs={"record_modality": "OBSERVATION"})


def resource_obs(ep, at, axes, raw="MARKER-RAW"):
    return pa.resource_observation(
        ep, at, "res-main", raw, observed_axes=axes, observed_at_utc=at)


def month_a_records():
    ep = "ep-a"
    return [
        header(ep, "2026-09-02T01:00:00Z",
               failures=[("2026-09-01T00:00:00Z", "2026-09-01T01:00:00Z")]),
        evidence_ref(ep, "2026-09-02T01:01:00Z"),
        verification(ep, "2026-09-02T01:02:00Z"),
        action(ep, "2026-09-02T01:03:00Z"),
        prediction(ep, "2026-09-02T01:04:00Z"),
        observation(ep, "2026-09-02T01:05:00Z"),
        resource_obs(ep, "2026-09-02T01:06:00Z",
                     {"availability": "AVAILABLE",
                      "depletion_confirmation": "UNKNOWN"}),
        resource_obs(ep, "2026-09-02T01:07:00Z",
                     {"availability": "UNAVAILABLE",
                      "depletion_confirmation": "DEPLETION_CONFIRMED"}),
        action(ep, "2026-09-02T01:08:00Z"),  # same key as seq 4
    ]


def month_b_records():
    ep = "ep-b"
    return [
        header(ep, "2026-10-02T01:00:00Z",
               gaps=[("2026-10-01T00:00:00Z", "2026-10-01T02:00:00Z")]),
        action(ep, "2026-10-02T01:01:00Z"),          # key seen in A: FOLD
        action(ep, "2026-10-02T01:02:00Z"),          # FOLD, protected
        prediction(ep, "2026-10-02T01:03:00Z", subject="subject-2"),
        action(ep, "2026-10-02T01:04:00Z", actor="bad actor!"),  # UNKNOWN
        observation(ep, "2026-10-02T01:05:00Z"),      # key seen in A: FOLD
    ]


def build_inputs(stored_a, stored_b):
    """Derivations / signals / protections referencing the stored
    records by (segment_id, seq, record_hash). Written to JSON files
    under fixtures/ by the test runner so they ship in the evidence."""
    def ref(seg, rec):
        return {"segment_id": seg, "seq": rec["seq"],
                "record_hash": rec["record_hash"]}

    derivations = [
        {"derivation_id": "D-001", "rule_id": "R-INTEREST",
         "rule_version": "1.0", "rule_approved": True,
         "status": "CONFIRMED", "outcome": "INTEREST_ESTABLISHED",
         "evidence_record_refs": [ref("2026-09", stored_a[4])],
         "grounding_record_refs": [ref("2026-09", stored_a[4])],
         "input_identifiers": ["input-x"]},
        {"derivation_id": "D-002", "rule_id": "R-INTEREST",
         "rule_version": "1.0", "rule_approved": True,
         "status": "CONFIRMED", "outcome": "INTEREST_ESTABLISHED",
         "evidence_record_refs": [ref("2026-10", stored_b[2])],
         "grounding_record_refs": [],
         "input_identifiers": ["input-y"]},
    ]
    signals = [
        {"segment_id": "2026-09", "record_seq": stored_a[7]["seq"],
         "record_hash": stored_a[7]["record_hash"],
         "acceptance": "ACCEPTED", "kind": "DISPLEASURE"},
        {"segment_id": "2026-10", "record_seq": stored_b[3]["seq"],
         "record_hash": stored_b[3]["record_hash"],
         "acceptance": "REJECTED", "kind": "PLEASURE"},
    ]
    protections = [
        {"segment_id": "2026-10", "record_seq": stored_b[2]["seq"],
         "record_hash": stored_b[2]["record_hash"],
         "basis": {"type": "INTEREST_DERIVATION",
                   "derivation_id": "D-002"}},
    ]
    return {"derivations": derivations, "signals": signals,
            "protections": protections}


def write_input_files(inputs):
    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
    for name in ("derivations", "signals", "protections"):
        path = FIXTURE_DIR / f"{name}.json"
        path.write_text(json.dumps(inputs[name], ensure_ascii=False,
                                   indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
    return inputs
