"""Summary generation (contract 6).

A summary is a mechanical aggregation of the structured Phase A
records of one segment: counts, interval unions, transition sequences,
derivation outcomes and the structured items of EVENT/PINNED/UNKNOWN
records. No LLM is used, no free text is generated, and no field the
contract prohibits (locators, notes, reasons, raw payloads, scopes) is
copied (contract 6.4). Generation is a pure function of its inputs:
the same segment, history, derivations, signal attachments,
protections and policy always produce byte-identical output, which is
what the Stage 1->2 regeneration check (contract 9.2) relies on.
"""
import os

from . import _phasea  # noqa: F401
from phase_a import schema as phase_a_schema  # noqa: E402

from . import classify as classify_mod  # noqa: E402
from .errors import FailClosedError  # noqa: E402
from .util import (canonical_json, dual_time, durable_write_bytes,  # noqa: E402
                   parse_utc, read_bytes, sha256_hex)


def derivations_touching(derivations, segment_id):
    out = []
    for d in derivations:
        refs = d.get("evidence_record_refs", [])
        if any(r.get("segment_id") == segment_id for r in refs):
            out.append(d)
    return sorted(out, key=lambda d: d["derivation_id"])


def pinned_refs_by_record(derivations, segment_id):
    """{(seq, record_hash): [derivation, ...]} for CONFIRMED
    derivations only, keyed by their grounding references (contract
    5.2: only a record referenced as grounds of a confirmed
    derivation is PINNED; a record merely included in a derivation's
    evidence references is not, cf. contract 11.1(a))."""
    by_ref = {}
    for d in derivations:
        if d.get("status") != "CONFIRMED":
            continue
        for r in d.get("grounding_record_refs", []):
            if r.get("segment_id") == segment_id:
                by_ref.setdefault((r["seq"], r["record_hash"]), []).append(d)
    return by_ref


def generate_summary(*, segment_id, segment_kind, coverage_start_utc,
                     coverage_end_utc, records, policy,
                     summary_binding_id, history_keys, history_complete,
                     derivations, signal_attachments, protections):
    """Returns (summary_dict, classifications) where classifications is
    a per-record list aligned with `records`. `protections` maps
    record seq -> validated basis dict (contract 11); protected records
    keep their fixed class and are additionally kept at EVENT
    granularity."""
    tz = policy.timezone
    seg_derivations = derivations_touching(derivations, segment_id)
    pinned_map = pinned_refs_by_record(derivations, segment_id)
    attachments = {(a["record_seq"], a["record_hash"]): a
                   for a in signal_attachments}
    evidence_ids = {r["payload"]["evidence_ref_id"] for r in records
                    if r["record_kind"] == "EVIDENCE_REF"}
    # First appearance is judged against the retained history plus
    # the records already seen in this segment (contract 5.2).
    running_keys = set(history_keys)

    classifications = []
    counts_kind = {}
    counts_class = {"FOLD": 0, "EVENT": 0, "PINNED": 0, "UNKNOWN": 0}
    events = []
    transitions = []
    depletions = []
    gap_intervals = []
    stopped_intervals = []
    seen_gaps = set()
    seen_stopped = set()

    for record in records:
        kind = record["record_kind"]
        counts_kind[kind] = counts_kind.get(kind, 0) + 1
        ref = (record["seq"], record["record_hash"])
        attachment = attachments.get(ref)
        cls = classify_mod.classify_record(
            record, history_keys=running_keys,
            history_complete=history_complete,
            pinned=ref in pinned_map, signal_attachment=attachment)
        classifications.append(cls)
        if cls["key"] is not None:
            running_keys.add(classify_mod.key_fingerprint(cls["key"]))
        for c in cls["classes"]:
            counts_class[c] += 1
        protected = record["seq"] in protections
        if ("EVENT" in cls["classes"] or "PINNED" in cls["classes"]
                or "UNKNOWN" in cls["classes"] or protected):
            events.append(classify_mod.event_item(
                record, cls, protected=protected,
                signal_attachment=attachment,
                segment_evidence_ids=evidence_ids))
        if kind == "EVIDENCE_VERIFICATION":
            if record["payload"]["evidence_ref_id"] not in evidence_ids:
                raise FailClosedError(
                    "verification references evidence outside the segment "
                    f"(seq {record['seq']})")
            transitions.append({
                "evidence_ref_id": record["payload"]["evidence_ref_id"],
                "from_status": "REGISTERED",
                "to_status": record["payload"]["result"],
                "at_utc": record["payload"]["verified_at_utc"],
                "seq": record["seq"],
            })
        if kind == "RESOURCE_OBSERVATION":
            axes = record["payload"].get("observed_axes") or {}
            if axes.get("depletion_confirmation") == "DEPLETION_CONFIRMED":
                at = parse_utc(record["payload"]["observed_at_utc"])
                depletions.append({
                    "resource_id": record["payload"]["resource_id"],
                    "start": dual_time(at, tz),
                    "end": dual_time(at, tz),
                    "state": "DEPLETION_CONFIRMED",
                    "seq": record["seq"],
                })
        if kind == "EPISODE_HEADER":
            completeness = record["payload"].get("completeness") or {}
            for iv in completeness.get("gap_intervals", []):
                pair = (iv["start_utc"], iv["end_utc"])
                if pair not in seen_gaps:
                    seen_gaps.add(pair)
                    gap_intervals.append({
                        "start": dual_time(parse_utc(iv["start_utc"]), tz),
                        "end": dual_time(parse_utc(iv["end_utc"]), tz),
                    })
            contract = record["payload"].get("observation_contract") or {}
            for iv in contract.get("acquisition_failure_intervals", []):
                pair = (iv["start_utc"], iv["end_utc"])
                if pair not in seen_stopped:
                    seen_stopped.add(pair)
                    stopped_intervals.append({
                        "start": dual_time(parse_utc(iv["start_utc"]), tz),
                        "end": dual_time(parse_utc(iv["end_utc"]), tz),
                    })

    valence_counts = {}
    record_refs = {(r["seq"], r["record_hash"]) for r in records}
    for a in signal_attachments:
        if (a["record_seq"], a["record_hash"]) not in record_refs:
            continue  # attachments belong to the record they cite
        by_kind = valence_counts.setdefault(a["acceptance"], {})
        by_kind[a["kind"]] = by_kind.get(a["kind"], 0) + 1

    outcomes = {}
    for d in seg_derivations:
        outcomes[d["outcome"]] = outcomes.get(d["outcome"], 0) + 1

    correspondence = []
    pinned_records = []
    for ref in sorted(pinned_map):
        ds = pinned_map[ref]
        correspondence.extend(
            {"derivation_id": d["derivation_id"],
             "rule_version": d["rule_version"],
             "evidence": [{"seq": r["seq"], "record_hash": r["record_hash"]}
                          for r in d.get("grounding_record_refs", [])
                          if r["segment_id"] == segment_id]}
            for d in ds)
        pinned_records.append({
            "seq": ref[0],
            "record_hash": ref[1],
            "derivation_ids": sorted(d["derivation_id"] for d in ds),
            "rule_versions": sorted({d["rule_version"] for d in ds}),
            "input_identifiers": sorted(
                {i for d in ds for i in d.get("input_identifiers", [])}),
        })
    correspondence.sort(key=lambda e: e["derivation_id"])

    protections_list = []
    by_hash = {r["seq"]: r["record_hash"] for r in records}
    for seq in sorted(protections):
        protections_list.append({
            "seq": seq, "record_hash": by_hash[seq],
            "basis": protections[seq],
        })

    first = records[0] if records else None
    last = records[-1] if records else None
    summary = {
        "summary_schema_version": policy.summary_schema_version,
        "period_id": segment_id,
        "segment_kind": segment_kind,
        "coverage_start": dual_time(coverage_start_utc, tz),
        "coverage_end": dual_time(coverage_end_utc, tz),
        "first_record_at": dual_time(parse_utc(first["recorded_at_utc"]), tz) if first else "NONE",
        "last_record_at": dual_time(parse_utc(last["recorded_at_utc"]), tz) if last else "NONE",
        "original_record_count": len(records),
        "first_record_ref": {"seq": first["seq"], "record_hash": first["record_hash"]} if first else "NONE",
        "last_record_ref": {"seq": last["seq"], "record_hash": last["record_hash"]} if last else "NONE",
        "gap_intervals": gap_intervals if gap_intervals else "NONE",
        "stopped_intervals": stopped_intervals if stopped_intervals else "NONE",
        "source_schema_version": phase_a_schema.RECORD_SCHEMA_VERSION,
        "policy_version": policy.version,
        "program_version": policy.program_version,
        "summary_binding_id": summary_binding_id,
        "first_appearance_history_complete": history_complete,
        "counts_by_record_kind": counts_kind,
        "counts_by_retention_class": counts_class,
        "state_transitions": transitions,
        "depletion_intervals": depletions,
        "valence_signal_counts": valence_counts,
        "derivation_outcomes": outcomes,
        "evidence_correspondence": correspondence,
        "events": events,
        "pinned_records": pinned_records,
        "backpropagation_protections": protections_list,
    }
    return summary, classifications


def summary_bytes(summary: dict) -> bytes:
    return (canonical_json(summary) + "\n").encode("utf-8")


def write_summary_file(path, summary: dict) -> str:
    data = summary_bytes(summary)
    durable_write_bytes(path, data)
    return sha256_hex(data)


def read_summary_file(path):
    raw = read_bytes(path)
    import json
    return json.loads(raw.decode("utf-8")), sha256_hex(raw)


def keys_from_records(records):
    """Classification keys of raw records (Stage 0/1 history)."""
    keys = set()
    for record in records:
        key, failure = classify_mod.classification_key(record)
        if failure is None:
            keys.add(classify_mod.key_fingerprint(key))
    return keys


def keys_from_summary(summary: dict):
    """Keys recoverable from a Stage 2 summary: only the keys of the
    records kept at EVENT granularity. FOLD keys are not recoverable,
    which is exactly why history completeness ends at Stage 2."""
    keys = set()
    for item in summary.get("events", []):
        key = item.get("classification_key")
        if key is not None:
            keys.add(classify_mod.key_fingerprint(key))
    return keys
