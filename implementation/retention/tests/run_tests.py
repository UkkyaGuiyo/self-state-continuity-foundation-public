#!/usr/bin/env python3
"""Invariant tests for the retention layer (contract v14).

The tests assert the contract's invariants, not mere pass-through:
hash chains, the recovery resume windows, identifier/format rules,
transition order and approval gating, empty-period determination,
and that summaries are mechanical aggregations that never carry
prohibited fields. All data is synthetic; all stores live under
tests/_tmp/. Writes test_results.json next to this file and exits 0
only if every case passes.
"""
import json
import os
import shutil
import sys
import threading
import zlib
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE.parent))
TMP = BASE / "_tmp"
os.environ["PHASE_A_ALLOWED_ROOT"] = str(TMP)

if TMP.exists():
    shutil.rmtree(TMP)
TMP.mkdir(parents=True)

import fixtures  # noqa: E402
from retention import _phasea  # noqa: E402,F401
from phase_a.errors import FailClosedError as PAFailClosed  # noqa: E402
from phase_a.store import AppendOnlyLog  # noqa: E402

from retention import classify as C  # noqa: E402
from retention import summary as summary_mod  # noqa: E402
from retention import transitions as T  # noqa: E402
from retention.anchors import AnchorStore  # noqa: E402
from retention.chained_log import ChainedLog  # noqa: E402
from retention.errors import (ApprovalError, FailClosedError,  # noqa: E402
                              NotEligibleError, QuarantineError,
                              SimulatedCrash)
from retention.manager import SegmentManager, _bundle, _unbundle  # noqa: E402
from retention.policy import (RetentionPolicy, STANDARD_POLICY,  # noqa: E402
                              UNSET_POLICY)
from retention.recovery import RecoveryManager  # noqa: E402
from retention.util import (add_months, durable_delete,  # noqa: E402
                            durable_write_bytes, format_utc, parse_utc,
                            read_bytes, sha256_hex)

ANY_FAIL = (FailClosedError, PAFailClosed)
RESULTS = []
FAILURES = []


def check(name, cond, detail=""):
    RESULTS.append({"case": name, "pass": bool(cond), "detail": str(detail)})
    if not cond:
        FAILURES.append(name)
        print(f"FAIL: {name} :: {detail}")


def expect_raises(name, exc, fn):
    try:
        fn()
    except exc as e:
        check(name, True)
        return e
    except Exception as e:  # noqa: BLE001
        check(name, False, f"wrong exception {type(e).__name__}: {e}")
        return None
    check(name, False, "no exception raised")
    return None


# Test clock (audit 181-REPLY R-25): since rev3 the manager's time
# source defaults to the system clock, so the tests inject a clock
# explicitly. The injected clock returns the instant most recently
# built by now() in this module -- every transition entry point is
# invoked with a now(...) argument, whose evaluation precedes the
# call, so determination-point readings follow the synthetic
# timeline exactly as the pre-rev3 caller-instant fallback did.
_TEST_NOW = {"t": None}


def _test_clock():
    return _TEST_NOW["t"]


def now(s):
    t = parse_utc(s)
    _TEST_NOW["t"] = t
    return t


class TestManager(SegmentManager):
    """SegmentManager with the test clock injected by default."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("time_source", _test_clock)
        super().__init__(*args, **kwargs)


def root(name):
    p = TMP / name
    p.mkdir(parents=True, exist_ok=True)
    return p


FAST = RetentionPolicy(version="RETENTION-POLICY/TEST-FAST",
                       t01_months=0, t12_months=0, t23_months=0,
                       preapproval_ref_stage_0_to_1="PREAPPROVAL-TEST")

# The decided standard values with a test-only pre-approval reference
# (R-24: STANDARD_POLICY itself carries none, by design).
STANDARD_TEST = replace(
    STANDARD_POLICY, preapproval_ref_stage_0_to_1="PREAPPROVAL-TEST")


def build_ab(mgr, at_a="2026-09-02T02:00:00Z", at_b="2026-10-02T02:00:00Z"):
    stored_a = [mgr.append_record(r, now(at_a))
                for r in fixtures.month_a_records()]
    stored_b = [mgr.append_record(r, now(at_b))
                for r in fixtures.month_b_records()]
    return stored_a, stored_b


# ============================================================ G1 units
def g1():
    d = root("g1")
    log = ChainedLog(d / "x.jsonl")
    r1 = log.append({"record_kind": "NOTE", "n": 1})
    r2 = log.append({"record_kind": "NOTE", "n": 2})
    recs, tip = log.verify()
    check("G1 chain append/verify", len(recs) == 2 and tip == r2["record_hash"])
    # tamper a middle record
    raw = read_bytes(d / "x.jsonl").decode()
    tampered = raw.replace('"n":1', '"n":9')
    durable_write_bytes(d / "x.jsonl", tampered.encode())
    expect_raises("G1 tampered record detected", FailClosedError, log.verify)
    # checkpoint mismatch
    log2 = ChainedLog(d / "y.jsonl")
    log2.append({"record_kind": "NOTE", "n": 1})
    cp = {"format": "PHASE-A-RETENTION-CHECKPOINT/1", "record_count": 5,
          "tip_hash": "0" * 64}
    durable_write_bytes(d / "y.jsonl.checkpoint.json",
                        (json.dumps(cp) + "\n").encode())
    expect_raises("G1 checkpoint mismatch detected", FailClosedError,
                  log2.verify)
    os.unlink(d / "y.jsonl.checkpoint.json")
    expect_raises("G1 missing checkpoint fails closed", FailClosedError,
                  log2.verify)

    cc = C.valid_class_c
    cases = [("abc", False, True), ("a-b_c.d", False, True),
             ("-abc", False, False), ("abc-", False, False),
             ("a--b", False, False), ("a b", False, False),
             ("あbc", False, False), ("ns:abc", True, True),
             ("ns:abc", False, False), ("a:b:c", True, False),
             ("NS:abc", True, False), ("x" * 129, False, False),
             ("a..b", False, False), ("", False, False)]
    check("G1 class C format table",
          all(cc(v, ns) == want for v, ns, want in cases),
          str([(v, ns, cc(v, ns), w) for v, ns, w in cases
               if cc(v, ns) != w]))
    va = C.version_acceptance
    from phase_a import schema as pas
    vcases = [("record_schema_version", pas.RECORD_SCHEMA_VERSION, True),
              ("input_contract_version", pas.INPUT_CONTRACT_VERSION, True),
              ("evaluator_version", pas.EVALUATOR_VERSION, True),
              ("role_version", "UNDEFINED", True),
              ("target_version", "UNDEFINED", False),
              ("target_version", "1.0", True),
              ("contract_version", "v1", False),
              ("contract_version", "1.0-rc", True),
              ("role_version", "2.1", True),
              ("addendum_version", "0.5.0-draft", True),
              ("addendum_version", "9.9", False)]
    check("G1 version acceptance forms",
          all(va(f, v) == w for f, v, w in vcases),
          str([(f, v, va(f, v), w) for f, v, w in vcases if va(f, v) != w]))
    # REJECTED signal never makes an event; ACCEPTED does.
    rec = {"record_kind": "OBSERVATION", "seq": 1, "record_hash": "f" * 64,
           "recorded_at_utc": "2026-09-02T01:00:00Z",
           "payload": {"subject_ref": "subject-1",
                       "outcome_status": "OBSERVED",
                       "c31_refs": {"record_modality": "OBSERVATION"}}}
    key, fail = C.classification_key(rec)
    hist = {C.key_fingerprint(key)}
    out = C.classify_record(rec, history_keys=hist, history_complete=True,
                            pinned=False,
                            signal_attachment={"acceptance": "REJECTED",
                                               "kind": "PLEASURE"})
    check("G1 REJECTED signal does not create EVENT",
          out["classes"] == ["FOLD"], str(out))
    out = C.classify_record(rec, history_keys=hist, history_complete=True,
                            pinned=False,
                            signal_attachment={"acceptance": "ACCEPTED",
                                               "kind": "PLEASURE"})
    check("G1 ACCEPTED signal creates EVENT", "EVENT" in out["classes"])
    expect_raises("G1 REJECTED signal cannot protect", FailClosedError,
                  lambda: C.validate_granularity_protection(
                      {"segment_id": "2026-09", "record_seq": 1,
                       "record_hash": "f" * 64,
                       "basis": {"type": "ACCEPTED_SIGNAL"}},
                      derivations_by_id={},
                      signal_attachments_by_ref={
                          ("2026-09", 1, "f" * 64):
                          {"acceptance": "REJECTED", "kind": "PLEASURE"}}))
    expect_raises("G1 emotion basis cannot protect", FailClosedError,
                  lambda: C.validate_granularity_protection(
                      {"segment_id": "2026-09", "record_seq": 1,
                       "record_hash": "f" * 64,
                       "basis": {"type": "EMOTION_DERIVATION"}},
                      derivations_by_id={}, signal_attachments_by_ref={}))


# ===================================================== G2 manager flow
def g2():
    d = root("basic")
    mgr = TestManager(d, FAST)
    stored_a, stored_b = build_ab(mgr)
    reg_kinds = [r["record_kind"] for r in mgr._registry_state()["records"]]
    check("G2 creation order request->creating->created",
          reg_kinds[:3] == ["REGISTRATION_REQUEST", "SEGMENT_CREATING",
                            "SEGMENT_CREATED"], str(reg_kinds[:4]))
    check("G2 creating B closed A",
          any(r["record_kind"] == "SEGMENT_CLOSED"
              and r["segment_id"] == "2026-09"
              for r in mgr._registry_state()["records"]))
    check("G2 segment A records roundtrip",
          mgr.segment_records("2026-09") == stored_a)
    expect_raises("G2 invalid record refused", ANY_FAIL,
                  lambda: mgr.append_record(
                      fixtures.action("ep-x", "2026-10-03T01:00:00Z"), 
                      now("2026-10-03T02:00:00Z")) if False else
                  mgr.append_record(_bad_action(), now("2026-10-03T02:00:00Z")))
    before = len(mgr._registry_state()["records"])
    expect_raises("G2 invalid record for new month refused", ANY_FAIL,
                  lambda: mgr.append_record(
                      _bad_action("2026-12-03T01:00:00Z"),
                      now("2026-12-03T02:00:00Z")))
    after = mgr._registry_state()
    check("G2 rejected record created no segment",
          "2026-12" not in after["segments"]
          and len(after["records"]) == before)
    expect_raises("G2 retroactive append refused", ANY_FAIL,
                  lambda: mgr.append_record(
                      fixtures.action("ep-a", "2026-09-05T01:00:00Z"),
                      now("2026-10-04T02:00:00Z")))
    mgr.close_segment("2026-10", now("2026-10-05T00:00:00Z"))

    inputs = fixtures.build_inputs(stored_a, stored_b)
    fixtures.write_input_files(inputs)
    mgr2 = TestManager(d, FAST, derivations=inputs["derivations"],
                          signal_attachments=inputs["signals"],
                          protections=inputs["protections"])
    out_a = T.transition_0_to_1(mgr2, "2026-09", now("2026-11-01T00:00:00Z"))
    check("G2 A reached stage 1", mgr2.period_stage("2026-09") == 1)
    summary_a, sha_a = summary_mod.read_summary_file(
        mgr2._summary_path("2026-09"))
    check("G2 A summary hash matches seal",
          sha_a == out_a["summary_sha256"])
    check("G2 A counts by kind",
          summary_a["counts_by_record_kind"] ==
          {"EPISODE_HEADER": 1, "EVIDENCE_REF": 1,
           "EVIDENCE_VERIFICATION": 1, "ACTION": 2, "PREDICTION": 1,
           "OBSERVATION": 1, "RESOURCE_OBSERVATION": 2},
          str(summary_a["counts_by_record_kind"]))
    check("G2 A counts by class",
          summary_a["counts_by_retention_class"] ==
          {"FOLD": 1, "EVENT": 8, "PINNED": 1, "UNKNOWN": 0},
          str(summary_a["counts_by_retention_class"]))
    check("G2 A state transitions",
          summary_a["state_transitions"] ==
          [{"evidence_ref_id": "ev-1", "from_status": "REGISTERED",
            "to_status": "VERIFIED", "at_utc": "2026-09-02T01:02:00Z",
            "seq": 3}], str(summary_a["state_transitions"]))
    check("G2 A depletion interval",
          len(summary_a["depletion_intervals"]) == 1
          and summary_a["depletion_intervals"][0]["resource_id"] == "res-main")
    check("G2 A gap none / stopped present",
          summary_a["gap_intervals"] == "NONE"
          and summary_a["stopped_intervals"] != "NONE")
    check("G2 A valence counts",
          summary_a["valence_signal_counts"] == {"ACCEPTED": {"DISPLEASURE": 1}},
          str(summary_a["valence_signal_counts"]))
    check("G2 A pinned record",
          summary_a["pinned_records"] ==
          [{"seq": 5, "record_hash": stored_a[4]["record_hash"],
            "derivation_ids": ["D-001"], "rule_versions": ["1.0"],
            "input_identifiers": ["input-x"]}],
          str(summary_a["pinned_records"]))
    text_a = json.dumps(summary_a, ensure_ascii=False)
    check("G2 A summary carries no prohibited marker",
          "MARKER" not in text_a)
    read_back = T.read_period(mgr2, "2026-09")
    check("G2 A stage1 read restores records",
          read_back["records"] == stored_a)
    check("G2 A raw segment file replaced",
          not os.path.exists(mgr2._seg_path("2026-09.jsonl"))
          and os.path.exists(mgr2._bundle_path("2026-09")))
    # reproducibility: regenerate from restored records
    meta = mgr2.segment_meta("2026-09")
    hist_keys, hist_complete = mgr2.history_for("2026-09")
    regen, _ = summary_mod.generate_summary(
        segment_id="2026-09", segment_kind="MONTHLY",
        coverage_start_utc=meta["coverage_start"],
        coverage_end_utc=meta["coverage_end"], records=stored_a,
        policy=FAST, summary_binding_id=summary_a["summary_binding_id"],
        history_keys=hist_keys, history_complete=hist_complete,
        derivations=inputs["derivations"],
        signal_attachments=inputs["signals"],
        protections={})
    check("G2 summary generation reproducible",
          sha256_hex(summary_mod.summary_bytes(regen)) == sha_a)

    out_b = T.transition_0_to_1(mgr2, "2026-10", now("2026-11-01T00:00:00Z"))
    summary_b, _ = summary_mod.read_summary_file(
        mgr2._summary_path("2026-10"))
    check("G2 B counts by class",
          summary_b["counts_by_retention_class"] ==
          {"FOLD": 3, "EVENT": 2, "PINNED": 0, "UNKNOWN": 1},
          str(summary_b["counts_by_retention_class"]))
    prot = [e for e in summary_b["events"]
            if e.get("backpropagation_protected")]
    check("G2 B protected FOLD kept at event granularity",
          len(prot) == 1 and prot[0]["seq"] == stored_b[2]["seq"]
          and prot[0]["retention_classes"] == ["FOLD"], str(prot))
    check("G2 B protection recorded",
          summary_b["backpropagation_protections"] ==
          [{"seq": stored_b[2]["seq"],
            "record_hash": stored_b[2]["record_hash"],
            "basis": {"type": "INTEREST_DERIVATION",
                      "derivation_id": "D-002", "rule_version": "1.0"}}],
          str(summary_b["backpropagation_protections"]))
    text_b = json.dumps(summary_b, ensure_ascii=False)
    check("G2 B summary carries no prohibited marker",
          "MARKER" not in text_b)
    check("G2 B gap interval kept (start/end only)",
          summary_b["gap_intervals"] != "NONE"
          and len(summary_b["gap_intervals"]) == 1)
    seal_a = T._seal(mgr2, "2026-09", 0)
    seal_b = T._seal(mgr2, "2026-10", 0)
    check("G2 seal chain: B anchor points at A anchor",
          seal_b["previous_anchor_hash"] == seal_a["record_hash"]
          and seal_a["previous_anchor_hash"] == "NONE"
          and seal_a["previous_seal_hash"] == "NONE")
    check("G2 binding consistent summary<->seal",
          summary_a["summary_binding_id"] == seal_a["summary_binding_id"]
          == out_a["summary_binding_id"])


def _bad_action(at="2026-10-03T01:00:00Z"):
    rec = fixtures.action("ep-x", at)
    rec["payload"]["obligation"] = "NOT_A_VALUE"
    return rec


# ============================================== G2b empty months/bases
def g2b():
    d = root("gap")
    mgr = TestManager(d, FAST)
    mgr.append_record(fixtures.action("ep-a", "2026-09-02T01:00:00Z"),
                      now("2026-09-02T02:00:00Z"))
    mgr.append_record(fixtures.action("ep-d", "2026-12-02T01:00:00Z"),
                      now("2026-12-02T02:00:00Z"))
    state = mgr._registry_state()
    closes = {m: r for m, r in state["closed_months"].items()}
    req = next(r for r in state["records"]
               if r["record_kind"] == "REGISTRATION_REQUEST"
               and r["target_month"] == "2026-12")
    check("G2b gap months closed on basis (a)",
          set(closes) == {"2026-10", "2026-11"}
          and all(c["basis_event_ref"] == req["registration_request_id"]
                  for c in closes.values()), str(closes))
    check("G2b basis record persisted before closes",
          all(req["seq"] < c["seq"] for c in closes.values()))
    check("G2b empty months determinable",
          mgr.empty_month_determinable("2026-10")
          and mgr.empty_month_determinable("2026-11"))
    check("G2b month with segment not empty-determinable",
          not mgr.empty_month_determinable("2026-09"))
    check("G2b month without close not determinable",
          not mgr.empty_month_determinable("2027-05"))
    expect_raises("G2b retroactive registration refused", ANY_FAIL,
                  lambda: mgr.append_record(
                      fixtures.action("ep-x", "2026-10-05T01:00:00Z"),
                      now("2026-12-03T02:00:00Z")))
    # bogus basis
    d2 = root("bogus")
    mgr2 = TestManager(d2, FAST)
    mgr2.registry.append({"record_kind": "REGISTRATION_CLOSE",
                          "month": "2026-10",
                          "basis_event_ref": "RR-999999",
                          "closed_at_utc": "2026-12-01T00:00:00Z"})
    check("G2b close with nonexistent basis is not determinable",
          not mgr2.empty_month_determinable("2026-10"))


# ============================================ G3 lifecycle & approvals
def _life_root(name, policy=FAST, inputs=None):
    d = root(name)
    mgr = TestManager(d, policy, **(inputs or {}))
    stored_a = [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
                for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    return mgr, stored_a


def _approval(seg, frm, at, ref=None):
    return {"segment_id": seg, "from_stage": frm, "to_stage": frm + 1,
            "approval_ref": ref or f"APPROVAL-{seg}-{frm}",
            "approved_at_utc": at}


def g3():
    # Unset policy: never eligible.
    mgr_u, _ = _life_root("life-unset", policy=UNSET_POLICY)
    expect_raises("G3 unset T never eligible", NotEligibleError,
                  lambda: T.transition_0_to_1(mgr_u, "2026-09",
                                              now("2030-01-01T00:00:00Z")))
    # Decided standard policy: values and eligibility timing.
    check("G3 standard policy carries decided values",
          (STANDARD_POLICY.t01_months, STANDARD_POLICY.t12_months,
           STANDARD_POLICY.t23_months) == (3, 12, 24)
          and STANDARD_POLICY.elapsed_values_ref
          == "retention_period_values_decision_2026-12-07")
    mgr_s, _ = _life_root("life-standard", policy=STANDARD_TEST)
    expect_raises("G3 T01=3 months not yet elapsed", NotEligibleError,
                  lambda: T.transition_0_to_1(mgr_s, "2026-09",
                                              now("2026-12-15T00:00:00Z")))
    T.transition_0_to_1(mgr_s, "2026-09", now("2027-01-15T00:00:00Z"))
    check("G3 T01 elapsed -> stage 1", mgr_s.period_stage("2026-09") == 1)
    # R-24: STANDARD_POLICY as decided carries no pre-approval
    # reference (the N-01 value decision is not a pre-approval of the
    # policy as a whole), so Stage 0->1 under it is refused even at
    # an eligible instant.
    mgr_p, _ = _life_root("life-nopreapproval", policy=STANDARD_POLICY)
    expect_raises("G3 no pre-approval reference refuses 0->1 (R-24)",
                  ApprovalError,
                  lambda: T.transition_0_to_1(mgr_p, "2026-09",
                                              now("2027-01-15T00:00:00Z")))

    # Full lifecycle with FAST policy.
    d = root("life")
    inputs = {"approvals": [_approval("2026-09", 1, "2026-11-02T00:00:00Z"),
                            _approval("2026-09", 2, "2026-11-03T00:00:00Z")]}
    mgr = TestManager(d, FAST, **inputs)
    stored_a = [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
                for r in fixtures.month_a_records()]
    stored_b = [mgr.append_record(r, now("2026-10-02T02:00:00Z"))
                for r in fixtures.month_b_records()]
    mgr.close_segment("2026-10", now("2026-10-05T00:00:00Z"))
    expect_raises("G3 direct 0->2 jump refused", ANY_FAIL,
                  lambda: T.transition_1_to_2(mgr, "2026-09",
                                              now("2026-11-01T00:00:00Z")))
    T.transition_0_to_1(mgr, "2026-09", now("2026-11-01T00:00:00Z"))
    expect_raises("G3 direct 1->3 jump refused", ANY_FAIL,
                  lambda: T.transition_2_to_3(mgr, "2026-09",
                                              now("2026-11-01T00:00:00Z")))
    # approval for 1->2 was given 2026-11-02, after eligibility
    # (stage-1 completion 2026-11-01): valid.
    T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T01:00:00Z"))
    check("G3 stage 2 reached", mgr.period_stage("2026-09") == 2)
    read2 = T.read_period(mgr, "2026-09")
    check("G3 stage 2 read is summary only",
          read2["state"] == "SUMMARY_ONLY" and "summary" in read2)
    expect_raises("G3 raw records unavailable at stage 2", FailClosedError,
                  lambda: mgr.segment_records("2026-09"))
    expect_raises("G3 double 1->2 refused", ANY_FAIL,
                  lambda: T.transition_1_to_2(mgr, "2026-09",
                                              now("2026-11-02T02:00:00Z")))
    T.transition_2_to_3(mgr, "2026-09", now("2026-11-03T01:00:00Z"))
    check("G3 stage 3 reached", mgr.period_stage("2026-09") == 3)
    read3 = T.read_period(mgr, "2026-09")
    tomb = read3["tombstone"]
    check("G3 stage 3 read is tombstone only",
          read3["state"] == "TOMBSTONE_ONLY"
          and tomb["tombstone_state"] == "CONFIRMED"
          and tomb["deleted_at"] == "2026-11-03T01:00:00Z"
          and tomb["absence_verified_at"] == "NONE")
    check("G3 summary file deleted at stage 3",
          not os.path.exists(mgr._summary_path("2026-09")))
    seal0 = T._seal(mgr, "2026-09", 0)
    seal1 = T._seal(mgr, "2026-09", 1)
    seal2 = T._seal(mgr, "2026-09", 2)
    check("G3 in-period seal chain",
          seal1["previous_seal_hash"] == seal0["record_hash"]
          and seal2["previous_seal_hash"] == seal1["record_hash"]
          and seal2["previous_anchor_hash"] == seal0["previous_anchor_hash"])
    check("G3 feasibility at stage 3",
          T.derivation_feasibility(mgr, ["2026-09"], "G1")["result"]
          == "UNKNOWN"
          and T.derivation_feasibility(mgr, ["2026-09"], "G3")["result"]
          == "UNKNOWN")
    check("G3 cross-segment G3 is an implementation constraint",
          T.derivation_feasibility(mgr, ["2026-10"], "G3",
                                   cross_segment=True)["reason"]
          == "IMPLEMENTATION_CONSTRAINT_CROSS_SEGMENT_G3")
    check("G3 G1/G2 feasible at stage 0",
          T.derivation_feasibility(mgr, ["2026-10"], "G1")["result"] == "OK"
          and T.derivation_feasibility(mgr, ["2026-10"], "G2")["result"]
          == "OK")

    # Approval gating: missing approval and pre-eligibility approval.
    mgr2, _ = _life_root("life-noapproval")
    T.transition_0_to_1(mgr2, "2026-09", now("2026-11-01T00:00:00Z"))
    expect_raises("G3 1->2 without approval refused", ApprovalError,
                  lambda: T.transition_1_to_2(mgr2, "2026-09",
                                              now("2026-11-02T00:00:00Z")))
    d3 = root("life-earlyapproval")
    mgr3 = TestManager(d3, FAST, approvals=[
        _approval("2026-09", 1, "2026-10-01T00:00:00Z")])
    [mgr3.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr3.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    T.transition_0_to_1(mgr3, "2026-09", now("2026-11-01T00:00:00Z"))
    expect_raises("G3 approval before eligibility is invalid",
                  ApprovalError,
                  lambda: T.transition_1_to_2(mgr3, "2026-09",
                                              now("2026-11-02T00:00:00Z")))
    # Previous anchor missing stops the later period's first seal.
    d4 = root("chain-order")
    mgr4 = TestManager(d4, FAST)
    build_ab(mgr4)
    mgr4.close_segment("2026-10", now("2026-10-05T00:00:00Z"))
    expect_raises("G3 previous anchor missing stops seal", FailClosedError,
                  lambda: T.transition_0_to_1(mgr4, "2026-10",
                                              now("2026-11-01T00:00:00Z")))
    # Tampered summary blocks 1->2 (regeneration check).
    d5 = root("tampered-summary")
    mgr5 = TestManager(d5, FAST, approvals=[
        _approval("2026-09", 1, "2026-11-02T00:00:00Z")])
    [mgr5.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr5.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    T.transition_0_to_1(mgr5, "2026-09", now("2026-11-01T00:00:00Z"))
    p = mgr5._summary_path("2026-09")
    durable_write_bytes(p, read_bytes(p).replace(b'"FOLD"', b'"F0LD"', 1))
    expect_raises("G3 tampered summary blocks 1->2", FailClosedError,
                  lambda: T.transition_1_to_2(mgr5, "2026-09",
                                              now("2026-11-02T00:00:00Z")))


# ============================================ G4 transition crashes
def _to_stage1(name, extra_inputs=None):
    d = root(name)
    inputs = {"approvals": [_approval("2026-09", 1, "2026-11-02T00:00:00Z"),
                            _approval("2026-09", 2, "2026-11-03T00:00:00Z")]}
    inputs.update(extra_inputs or {})
    mgr = TestManager(d, FAST, **inputs)
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    T.transition_0_to_1(mgr, "2026-09", now("2026-11-01T00:00:00Z"))
    return mgr


def g4():
    # 0->1 crash after the seal: stage is 1, leftovers removable.
    d = root("crash01")
    mgr = TestManager(d, FAST)
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    expect_raises("G4 0->1 crash after seal simulates", SimulatedCrash,
                  lambda: T.transition_0_to_1(
                      mgr, "2026-09", now("2026-11-01T00:00:00Z"),
                      _crash_at="after_seal"))
    check("G4 after-seal crash still means stage 1",
          mgr.period_stage("2026-09") == 1
          and os.path.exists(mgr._seg_path("2026-09.jsonl")))
    out = T.cleanup_stage1_leftovers(mgr, "2026-09")
    check("G4 stage-1 leftovers cleaned after verification",
          out["removed"] and not os.path.exists(mgr._seg_path("2026-09.jsonl")))

    # 1->2 crash before deletion: judge + abort path (a).
    mgr = _to_stage1("crash12a")
    tid = None
    try:
        T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T01:00:00Z"),
                            _crash_at="after_start")
    except SimulatedCrash:
        pass
    tid = T._open_attempt(mgr, "2026-09", 1)["transition_id"]
    check("G4 judge: deletion not started",
          T.judge_1_to_2(mgr, "2026-09", tid) == "DELETION_NOT_STARTED")
    out = T.recover_1_to_2(mgr, "2026-09", tid, now("2026-11-02T02:00:00Z"))
    check("G4 recover path (a) aborts the attempt",
          out["action"] == "ABORTED" and mgr.period_stage("2026-09") == 1)
    T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T03:00:00Z"))
    check("G4 fresh attempt succeeds after abort",
          mgr.period_stage("2026-09") == 2)

    # 1->2 crash after deletion: judge + completion path (b).
    mgr = _to_stage1("crash12b")
    try:
        T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T01:00:00Z"),
                            _crash_at="after_delete")
    except SimulatedCrash:
        pass
    tid = T._open_attempt(mgr, "2026-09", 1)["transition_id"]
    check("G4 judge: deletion done, seal missing",
          T.judge_1_to_2(mgr, "2026-09", tid) == "IN_PROGRESS_DELETION_DONE")
    out = T.recover_1_to_2(mgr, "2026-09", tid, now("2026-11-02T02:00:00Z"))
    check("G4 recover path (b) completes",
          out["action"] == "COMPLETED" and mgr.period_stage("2026-09") == 2)

    # 1->2 crash after seal: judge + confirm only.
    mgr = _to_stage1("crash12c")
    try:
        T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T01:00:00Z"),
                            _crash_at="after_seal")
    except SimulatedCrash:
        pass
    tid = next(r["transition_id"] for r in mgr._period_ledger("2026-09")
               if r.get("record_kind") == "SEAL" and r.get("from_stage") == 1)
    check("G4 judge: seal persisted, confirmation outstanding",
          T.judge_1_to_2(mgr, "2026-09", tid) == "SEAL_PERSISTED_RECOVERABLE")
    out = T.recover_1_to_2(mgr, "2026-09", tid, now("2026-11-02T02:00:00Z"))
    check("G4 recover appends only the confirmation",
          out["action"] == "CONFIRMED" and mgr.period_stage("2026-09") == 2)

    # 2->3 crash after deletion: deleted_at stays NONE, absence noted.
    mgr = _to_stage1("crash23a")
    T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T01:00:00Z"))
    try:
        T.transition_2_to_3(mgr, "2026-09", now("2026-11-03T01:00:00Z"),
                            _crash_at="after_delete")
    except SimulatedCrash:
        pass
    tid = T._open_attempt(mgr, "2026-09", 2)["transition_id"]
    check("G4 judge 2->3: deletion done, seal missing",
          T.judge_2_to_3(mgr, "2026-09", tid) == "IN_PROGRESS_DELETION_DONE")
    T.recover_2_to_3(mgr, "2026-09", tid, now("2026-11-04T00:00:00Z"))
    tomb = T.read_period(mgr, "2026-09")["tombstone"]
    check("G4 recovered tombstone: deleted_at NONE + absence verified",
          mgr.period_stage("2026-09") == 3
          and tomb["deleted_at"] == "NONE"
          and tomb["absence_verified_at"] == "2026-11-04T00:00:00Z",
          str(tomb))
    # 2->3 crash after PREPARED only: inconsistent, quarantined.
    mgr = _to_stage1("crash23b")
    T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T01:00:00Z"))
    try:
        T.transition_2_to_3(mgr, "2026-09", now("2026-11-03T01:00:00Z"),
                            _crash_at="after_prepared")
    except SimulatedCrash:
        pass
    tid = next(r["transition_id"] for r in mgr._period_ledger("2026-09")
               if r.get("record_kind") == "TOMBSTONE")
    check("G4 judge 2->3: prepared without start is inconsistent",
          T.judge_2_to_3(mgr, "2026-09", tid)
          == "INCONSISTENT_PREPARED_WITHOUT_START")
    expect_raises("G4 inconsistent 2->3 attempt quarantined",
                  QuarantineError,
                  lambda: T.recover_2_to_3(mgr, "2026-09", tid,
                                           now("2026-11-04T00:00:00Z")))


# ============================================ G5 recovery mechanism
def _make_rm(name, anchor=False):
    d = root(name)
    log = ChainedLog(d / "log.jsonl")
    book = ChainedLog(d / "logbook.jsonl")
    store = AnchorStore(d / "anchors" / "anchor.jsonl") if anchor else None
    rm = RecoveryManager(log, book, d / "evidence", anchor_store=store,
                         time_source=lambda: parse_utc(
                             "2026-12-01T00:00:00Z"))
    return rm, log, book, store, d


def _set_cp(path, count, tip):
    doc = {"format": "PHASE-A-RETENTION-CHECKPOINT/1",
           "record_count": count, "tip_hash": tip}
    durable_write_bytes(path, (json.dumps(doc) + "\n").encode())


def g5():
    # Path 1: checkpoint behind.
    rm, log, book, _s, d = _make_rm("rec-p1")
    log.append({"record_kind": "NOTE", "n": 1})
    r2 = log.append({"record_kind": "NOTE", "n": 2})
    log.append({"record_kind": "NOTE", "n": 3})
    _set_cp(log.checkpoint_path, 2, r2["record_hash"])
    det = rm.detect()
    check("G5 path 1 detected", det["path"] == 1
          and det["classification"] == "RECOVERY")
    out = rm.recover()
    check("G5 path 1 recovered", out["status"] == "RECOVERED"
          and rm.count_unfinished() == 0)
    log.verify()
    check("G5 recover is idempotent", rm.recover()["status"] == "OK")

    # Path 1 with crash windows inside stage 4.
    rm, log, book, _s, d = _make_rm("rec-p1-crash")
    log.append({"record_kind": "NOTE", "n": 1})
    r2 = log.append({"record_kind": "NOTE", "n": 2})
    log.append({"record_kind": "NOTE", "n": 3})
    _set_cp(log.checkpoint_path, 2, r2["record_hash"])
    expect_raises("G5 crash after stage-4 INTENT", SimulatedCrash,
                  lambda: rm.recover(_crash_at="stage4_after_intent"))
    check("G5 one unfinished event in the window",
          rm.count_unfinished() == 1)
    # Condition (b): another event may not regenerate the checkpoint.
    fake = {"recovery_id": "REC-999999", "detection_state":
            {"record_count": 3, "tip_hash": "0" * 64}, "path": 1,
            "intents": {}, "stage_completed": {}, "stage_done": {},
            "operations": [], "cp_pre_state": {"status": "PRESENT",
                                               "record_count": 2,
                                               "tip_hash": r2["record_hash"]}}
    expect_raises("G5 condition (b) blocks a foreign event",
                  QuarantineError,
                  lambda: rm._stage4_regenerate_cp(fake, rm.detect()))
    out = rm.recover()
    check("G5 resume after INTENT completes",
          out["status"] == "RESUMED_AND_COMPLETED"
          and rm.count_unfinished() == 0)
    log.verify()
    # Crash after the checkpoint write, before COMPLETED.
    rm, log, book, _s, d = _make_rm("rec-p1-crash2")
    log.append({"record_kind": "NOTE", "n": 1})
    r2 = log.append({"record_kind": "NOTE", "n": 2})
    log.append({"record_kind": "NOTE", "n": 3})
    _set_cp(log.checkpoint_path, 2, r2["record_hash"])
    expect_raises("G5 crash after checkpoint write", SimulatedCrash,
                  lambda: rm.recover(_crash_at="stage4_after_cp"))
    out = rm.recover()
    check("G5 resume detects target state and closes INTENT",
          out["status"] == "RESUMED_AND_COMPLETED")
    log.verify()

    # Path 4: incomplete tail fragment.
    rm, log, book, _s, d = _make_rm("rec-p4")
    log.append({"record_kind": "NOTE", "n": 1})
    log.append({"record_kind": "NOTE", "n": 2})
    frag = b'{"record_kind":"NOTE","n":3,"payl'
    with open(log.path, "ab") as fh:
        fh.write(frag)
    det = rm.detect()
    check("G5 path 4 detected", det["path"] == 4)
    expect_raises("G5 crash after stage-3 INTENT", SimulatedCrash,
                  lambda: rm.recover(_crash_at="stage3_after_intent"))
    out = rm.recover()
    recs, _tip = log.verify()
    ev = Path(rm.evidence_dir) / (out["recovery_id"] + ".fragment.bin")
    check("G5 path 4 recovered with fragment preserved",
          out["status"] == "RESUMED_AND_COMPLETED" and len(recs) == 3
          and recs[-1]["record_kind"] == "RECOVERY"
          and ev.exists() and read_bytes(ev) == frag)
    # Checkpoint pointing into the fragment: Fail Closed.
    rm, log, book, _s, d = _make_rm("rec-p4-bad")
    log.append({"record_kind": "NOTE", "n": 1})
    with open(log.path, "ab") as fh:
        fh.write(b'{"record_kind":"NOTE","n":2')
    _set_cp(log.checkpoint_path, 2, "0" * 64)
    expect_raises("G5 checkpoint into fragment is Fail Closed",
                  QuarantineError, rm.recover)

    # Path 2: checkpoint missing, anchor matches.
    rm, log, book, store, d = _make_rm("rec-p2", anchor=True)
    log.append({"record_kind": "NOTE", "n": 1})
    log.append({"record_kind": "NOTE", "n": 2})
    recs, tip = log.verify()
    insp = log.inspect()
    store.send(ledger_record_count=2, ledger_tip_hash=tip,
               checkpoint_sha256=insp.checkpoint_sha256,
               sent_at_utc=now("2026-11-01T00:00:00Z"))
    log.append({"record_kind": "NOTE", "n": 3})
    os.unlink(log.checkpoint_path)
    det = rm.detect()
    check("G5 path 2 detected", det["path"] == 2)
    out = rm.recover()
    check("G5 path 2 recovered", out["status"] == "RECOVERED")
    log.verify()
    # Anchor mismatch: Fail Closed.
    rm, log, book, store, d = _make_rm("rec-p2-bad", anchor=True)
    log.append({"record_kind": "NOTE", "n": 1})
    store.send(ledger_record_count=1, ledger_tip_hash="e" * 64,
               checkpoint_sha256="f" * 64,
               sent_at_utc=now("2026-11-01T00:00:00Z"))
    os.unlink(log.checkpoint_path)
    expect_raises("G5 anchor mismatch is Fail Closed", QuarantineError,
                  rm.recover)

    # Path 3: no anchor; approval required. The approval reference
    # is fingerprint material (R-27): the same detected state under
    # the same approval reference recurs as the same fingerprint;
    # under a different reference it is a different detection state.
    rm, log, book, _s, d = _make_rm("rec-p3")
    log.append({"record_kind": "NOTE", "n": 1})
    log.append({"record_kind": "NOTE", "n": 2})
    saved_log = read_bytes(log.path)
    os.unlink(log.checkpoint_path)
    expect_raises("G5 path 3 without approval refused", QuarantineError,
                  rm.recover)
    fp1 = rm.detect(approval_ref="HUMAN-DECISION-1")["fingerprint"]
    fp2 = rm.detect(approval_ref="HUMAN-DECISION-2")["fingerprint"]
    check("G5 path 3 fingerprint includes the approval reference",
          fp1 != fp2
          and fp1 == rm.detect(
              approval_ref="HUMAN-DECISION-1")["fingerprint"])
    out = rm.recover(approval_ref="HUMAN-DECISION-1")
    rid1 = out["recovery_id"]
    stage5 = next(r for r in log.read_all()
                  if r.get("record_kind") == "RECOVERY")
    check("G5 path 3 recovered with limitation recorded",
          out["status"] == "RECOVERED"
          and stage5["limitations"] != "NONE")
    # The same detected state recurs under the SAME approval
    # reference (log restored to the saved bytes, checkpoint lost
    # again): a NEW recovery_id is issued and the prior event is
    # referenced through the shared fingerprint (contract 7.5).
    durable_write_bytes(log.path, saved_log)
    os.unlink(log.checkpoint_path)
    out = rm.recover(approval_ref="HUMAN-DECISION-1")
    start = next(r for r in book.read_all()
                 if r.get("record_kind") == "RECOVERY_STARTED"
                 and r["recovery_id"] == out["recovery_id"])
    check("G5 recurrence under the same approval ref gets a new "
          "recovery_id referencing the prior",
          out["recovery_id"] != rid1
          and start["prior_recovery_id"] == rid1
          and start["detection_fingerprint"] == fp1, str(start))
    # Recurrence under a DIFFERENT approval reference: the
    # fingerprint differs, so the new event references no prior.
    durable_write_bytes(log.path, saved_log)
    os.unlink(log.checkpoint_path)
    out = rm.recover(approval_ref="HUMAN-DECISION-2")
    start = next(r for r in book.read_all()
                 if r.get("record_kind") == "RECOVERY_STARTED"
                 and r["recovery_id"] == out["recovery_id"])
    check("G5 different approval ref is a different event",
          start["detection_fingerprint"] == fp2
          and start["prior_recovery_id"] == "NONE", str(start))

    # An unfinished path-3 event resumes only as itself. The same
    # approval reference resumes it through fingerprint reuse; a
    # different reference cannot start an event over it (the R-22-B
    # branch-5 handling completes the recorded event under its own
    # approval first, and no new event is started).
    rm, log, book, _s, d = _make_rm("rec-p3-resume")
    log.append({"record_kind": "NOTE", "n": 1})
    log.append({"record_kind": "NOTE", "n": 2})
    os.unlink(log.checkpoint_path)
    expect_raises("G5 path 3 crash after start (same ref)",
                  SimulatedCrash,
                  lambda: rm.recover(approval_ref="HUMAN-DECISION-1",
                                     _crash_at="after_start"))
    rid = rm.unfinished_events()[0]["recovery_id"]
    out = rm.recover(approval_ref="HUMAN-DECISION-1")
    check("G5 unfinished path 3 event resumes under the same "
          "approval ref",
          out["status"] == "RESUMED_AND_COMPLETED"
          and out["recovery_id"] == rid)
    rm, log, book, _s, d = _make_rm("rec-p3-foreign")
    log.append({"record_kind": "NOTE", "n": 1})
    log.append({"record_kind": "NOTE", "n": 2})
    os.unlink(log.checkpoint_path)
    expect_raises("G5 path 3 crash after start (foreign ref)",
                  SimulatedCrash,
                  lambda: rm.recover(approval_ref="HUMAN-DECISION-1",
                                     _crash_at="after_start"))
    rid = rm.unfinished_events()[0]["recovery_id"]
    out = rm.recover(approval_ref="HUMAN-DECISION-2")
    starts = [r for r in book.read_all()
              if r.get("record_kind") == "RECOVERY_STARTED"]
    check("G5 different approval ref cannot reuse an unfinished event",
          out["recovery_id"] == rid and len(starts) == 1
          and starts[0]["approval_ref"] == "HUMAN-DECISION-1",
          str(starts))

    # Branch 2: reuse conditions fail -> quarantine, no new event.
    rm, log, book, _s, d = _make_rm("rec-branch2")
    log.append({"record_kind": "NOTE", "n": 1})
    r2 = log.append({"record_kind": "NOTE", "n": 2})
    log.append({"record_kind": "NOTE", "n": 3})
    _set_cp(log.checkpoint_path, 2, r2["record_hash"])
    expect_raises("G5 staged unfinished event", SimulatedCrash,
                  lambda: rm.recover(_crash_at="after_start"))
    before = len(book.read_all())
    raw = read_bytes(log.path).decode()
    pos = raw.index('"record_hash":"') + len('"record_hash":"')
    raw = raw[:pos] + ("0" if raw[pos] != "0" else "1") + raw[pos + 1:]
    durable_write_bytes(log.path, raw.encode())
    expect_raises("G5 tampered prefix quarantines the recovery",
                  QuarantineError, rm.recover)
    check("G5 quarantine started no new recovery event",
          len(book.read_all()) == before)

    # R-23-B: entity complete but logbook not closed.
    rm, log, book, _s, d = _make_rm("rec-r23b")
    log.append({"record_kind": "NOTE", "n": 1})
    r2 = log.append({"record_kind": "NOTE", "n": 2})
    log.append({"record_kind": "NOTE", "n": 3})
    _set_cp(log.checkpoint_path, 2, r2["record_hash"])
    expect_raises("G5 crash after stage 5", SimulatedCrash,
                  lambda: rm.recover(_crash_at="after_stage5"))
    count_mid = len(log.read_all())
    out = rm.recover()
    check("G5 entity-complete event is closed without a duplicate record",
          out["status"] == "RESUMED_AND_COMPLETED"
          and len(log.read_all()) == count_mid
          and rm.count_unfinished() == 0)


# ============================================ G6 registry states
def g6():
    d = root("registry-states")
    mgr = TestManager(d, FAST)
    mgr.registry.append({"record_kind": "REGISTRATION_REQUEST",
                         "registration_request_id": "RR-000101",
                         "target_month": "2026-11",
                         "requested_at_utc": "2026-11-01T00:00:00Z"})
    mgr.registry.append({"record_kind": "SEGMENT_CREATING",
                         "segment_id": "2026-11", "segment_kind": "MONTHLY",
                         "file_name": "2026-11.jsonl",
                         "registration_request_id": "RR-000101",
                         "coverage_start_utc": "2026-10-31T15:00:00Z",
                         "coverage_end_utc": "2026-11-30T15:00:00Z",
                         "requested_at_utc": "2026-11-01T00:00:00Z"})
    mgr.registry.append({"record_kind": "REGISTRATION_REQUEST",
                         "registration_request_id": "RR-000102",
                         "target_month": "2026-12",
                         "requested_at_utc": "2026-11-01T00:00:00Z"})
    check("G6 CREATING leftover is pending",
          [s["segment_id"] for s in mgr.pending_creating()] == ["2026-11"])
    check("G6 incomplete request is pending",
          set(mgr.pending_requests()) == {"RR-000102"})
    expect_raises("G6 append into CREATING segment refused", ANY_FAIL,
                  lambda: mgr.append_record(
                      fixtures.action("ep-b", "2026-11-02T01:00:00Z"),
                      now("2026-11-02T02:00:00Z")))
    mgr.resolve_creating("2026-11", "discard", now("2026-11-03T00:00:00Z"))
    mgr.append_record(fixtures.action("ep-b", "2026-11-02T01:00:00Z"),
                      now("2026-11-03T01:00:00Z"))
    check("G6 after discard the month can be created afresh",
          mgr.segment_records("2026-11"))
    mgr.resolve_registration_request("RR-000102", "resume",
                                     now("2026-11-03T02:00:00Z"))
    state = mgr._registry_state()
    check("G6 resumed request created its segment",
          state["segments"]["2026-12"]["state"] == "CREATED"
          and state["requests"]["RR-000102"]["resolved"] == "RESUMED")
    # Unregistered segment file: quarantine at open and at verify.
    stray = Path(d) / "segments" / "stray.jsonl"
    stray.write_bytes(b"")
    expect_raises("G6 unregistered file quarantined at verify",
                  QuarantineError, mgr.verify_all)
    expect_raises("G6 unregistered file quarantined at open",
                  QuarantineError, lambda: TestManager(d, FAST))
    stray.unlink()
    # CREATING with a valid file resolves to complete.
    d2 = root("registry-creating2")
    mgr2 = TestManager(d2, FAST)
    AppendOnlyLog(Path(d2) / "segments" / "2027-01.jsonl")
    mgr2.registry.append({"record_kind": "SEGMENT_CREATING",
                          "segment_id": "2027-01", "segment_kind": "MONTHLY",
                          "file_name": "2027-01.jsonl",
                          "registration_request_id": None,
                          "coverage_start_utc": "2026-12-31T15:00:00Z",
                          "coverage_end_utc": "2027-01-31T15:00:00Z",
                          "requested_at_utc": "2027-01-01T00:00:00Z"})
    mgr2.resolve_creating("2027-01", "complete", now("2027-01-02T00:00:00Z"))
    check("G6 CREATING with valid file completes",
          mgr2._registry_state()["segments"]["2027-01"]["state"] == "CREATED")


# ============================================ G7 legacy & anchors
def g7():
    d = root("legacy")
    (Path(d) / "segments").mkdir(parents=True, exist_ok=True)
    log = AppendOnlyLog(Path(d) / "segments" / "LEGACY-0001.jsonl")
    log.append(fixtures.action("ep-l", "2026-08-15T01:00:00Z"))
    log.append(fixtures.action("ep-l", "2026-08-20T01:00:00Z"))
    mgr = TestManager(d, FAST)
    mgr.adopt_legacy_segment("LEGACY-0001", "LEGACY-0001.jsonl",
                             now("2026-08-21T00:00:00Z"))
    mgr.determine_legacy_set(now("2026-08-21T01:00:00Z"))
    expect_raises("G7 late legacy adoption refused", FailClosedError,
                  lambda: mgr.adopt_legacy_segment(
                      "LEGACY-0002", "LEGACY-0002.jsonl",
                      now("2026-08-21T02:00:00Z")))
    mgr.append_record(fixtures.action("ep-l", "2026-08-25T01:00:00Z"),
                      now("2026-08-25T02:00:00Z"))
    check("G7 appends route to the legacy segment",
          len(mgr.segment_records("LEGACY-0001")) == 3)
    expect_raises("G7 non-boundary handoff refused", FailClosedError,
                  lambda: mgr.perform_handoff(now("2026-08-31T16:00:00Z"),
                                              now("2026-09-01T00:00:00Z")))
    mgr.perform_handoff(now("2026-08-31T15:00:00Z"),
                        now("2026-09-01T00:00:00Z"))
    mgr.append_record(fixtures.action("ep-a", "2026-09-02T01:00:00Z"),
                      now("2026-09-02T02:00:00Z"))
    check("G7 after handoff appends route to monthly segments",
          "2026-09" in mgr._registry_state()["segments"])
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    T.transition_0_to_1(mgr, "LEGACY-0001", now("2026-11-01T00:00:00Z"))
    T.transition_0_to_1(mgr, "2026-09", now("2026-11-01T00:00:00Z"))
    seal_l = T._seal(mgr, "LEGACY-0001", 0)
    seal_m = T._seal(mgr, "2026-09", 0)
    check("G7 legacy anchor chains into the first monthly seal",
          seal_m["previous_anchor_hash"] == seal_l["record_hash"]
          and seal_l["segment_kind"] == "LEGACY")
    check("G7 total order is legacy first",
          mgr.total_order() == ["LEGACY-0001", "2026-09"])

    # Manager-level: a checkpoint-behind ledger is auto-recovered at
    # open (path 1) and the recovery lands in the transition history.
    d2 = root("auto-recover")
    mgr2 = TestManager(d2, FAST)
    mgr2.append_record(fixtures.action("ep-a", "2026-09-02T01:00:00Z"),
                       now("2026-09-02T02:00:00Z"))
    mgr2.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    T.transition_0_to_1(mgr2, "2026-09", now("2026-11-01T00:00:00Z"))
    recs = mgr2.ledger_records()
    _set_cp(mgr2.ledger.checkpoint_path, len(recs) - 1,
            recs[-2]["record_hash"])
    mgr3 = TestManager(d2, FAST)
    check("G7 ledger auto-recovered at open",
          any(r.get("record_kind") == "TRANSITION"
              and r.get("phase") == "復旧完了"
              for r in mgr3.ledger_records()))


# ============================================ G8 tick, delay, basis b
def g8():
    d = root("tick")
    mgr = TestManager(d, FAST)
    build_ab(mgr)
    mgr.close_segment("2026-10", now("2026-10-05T00:00:00Z"))
    out1 = T.run_tick(mgr, now("2026-11-01T00:00:00Z"))
    check("G8 tick processes exactly one period",
          out1["processed"]["segment_id"] == "2026-09"
          and mgr.period_stage("2026-10") == 0)
    out2 = T.run_tick(mgr, now("2026-11-01T01:00:00Z"))
    check("G8 next tick processes the next period",
          out2["processed"]["segment_id"] == "2026-10")

    # Delay directive (ACCEPTED signal basis) makes the tick skip.
    d2 = root("tick-delay")
    mgr_a = TestManager(d2, FAST)
    _sa, stored_b = build_ab(mgr_a)
    mgr_a.close_segment("2026-10", now("2026-10-05T00:00:00Z"))
    sig = [{"segment_id": "2026-10", "record_seq": stored_b[0]["seq"],
            "record_hash": stored_b[0]["record_hash"],
            "acceptance": "ACCEPTED", "kind": "DISPLEASURE"}]
    mgr_b = TestManager(d2, FAST, signal_attachments=sig,
                           delay_directives=[{
                               "segment_id": "2026-10",
                               "basis": {"type": "ACCEPTED_SIGNAL"}}])
    T.run_tick(mgr_b, now("2026-11-01T00:00:00Z"))  # processes 2026-09
    out = T.run_tick(mgr_b, now("2026-11-01T01:00:00Z"))
    check("G8 delayed period is skipped by the tick",
          out["processed"] is None
          and any(s["segment_id"] == "2026-10"
                  and s["reason"] == "DELAYED_BY_PROTECTION"
                  for s in out["skipped"]), str(out))
    expect_raises("G8 direct transition also refuses while delayed",
                  FailClosedError,
                  lambda: T.transition_0_to_1(mgr_b, "2026-10",
                                              now("2026-11-01T02:00:00Z")))

    # Basis (b): empty months closed at seal time on the transition id.
    d3 = root("basis-b")
    mgr3 = TestManager(d3, FAST)
    log = AppendOnlyLog(Path(d3) / "segments" / "LEGACY-0001.jsonl")
    log.append(fixtures.action("ep-l", "2026-08-15T01:00:00Z"))
    mgr3.adopt_legacy_segment("LEGACY-0001", "LEGACY-0001.jsonl",
                              now("2026-08-21T00:00:00Z"))
    mgr3.determine_legacy_set(now("2026-08-21T01:00:00Z"))
    mgr3.perform_handoff(now("2026-08-31T15:00:00Z"),
                         now("2026-09-01T00:00:00Z"))
    # A monthly segment for 2026-11 exists without registration closes
    # for 2026-09/2026-10 (created outside the lazy procedure).
    AppendOnlyLog(Path(d3) / "segments" / "2026-11.jsonl")
    mgr3.registry.append({"record_kind": "SEGMENT_CREATING",
                          "segment_id": "2026-11", "segment_kind": "MONTHLY",
                          "file_name": "2026-11.jsonl",
                          "registration_request_id": None,
                          "coverage_start_utc": "2026-10-31T15:00:00Z",
                          "coverage_end_utc": "2026-11-30T15:00:00Z",
                          "requested_at_utc": "2026-11-01T00:00:00Z"})
    mgr3.registry.append({"record_kind": "SEGMENT_CREATED",
                          "segment_id": "2026-11",
                          "file_name": "2026-11.jsonl",
                          "created_at_utc": "2026-11-01T00:00:00Z"})
    logn = AppendOnlyLog(Path(d3) / "segments" / "2026-11.jsonl")
    logn.append(fixtures.action("ep-n", "2026-11-02T01:00:00Z"))
    mgr3.close_segment("2026-11", now("2026-12-05T00:00:00Z"))
    T.transition_0_to_1(mgr3, "LEGACY-0001", now("2027-01-01T00:00:00Z"))
    out = T.transition_0_to_1(mgr3, "2026-11", now("2027-01-01T00:00:00Z"))
    seal = out["seal"]
    state = mgr3._registry_state()
    check("G8 basis (b) closes recorded on the transition id",
          seal["empty_period_ids"] == ["2026-09", "2026-10"]
          and all(state["closed_months"][m]["basis_event_ref"]
                  == out["transition_id"] for m in ("2026-09", "2026-10")),
          str(seal["empty_period_ids"]))


# ============================ G9 audit 179-REPLY (R-24..R-29) fixes
BND = RetentionPolicy(version="RETENTION-POLICY/TEST-BND",
                      t01_months=0, t12_months=1, t23_months=2,
                      preapproval_ref_stage_0_to_1="PREAPPROVAL-TEST")


def _bnd_mgr(name, stage1_at="2026-11-01T00:00:00Z"):
    d = root(name)
    mgr = TestManager(d, BND, approvals=[
        _approval("2026-09", 1, "2026-12-01T00:00:00Z"),
        _approval("2026-09", 2, "2027-02-01T00:00:00Z")])
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    T.transition_0_to_1(mgr, "2026-09", now(stage1_at))
    return mgr


def g9():
    # ---- add_months month-end clamping (contract v14, section 4.5)
    mcases = [("2026-01-31T00:00:00Z", 1, "2026-02-28T00:00:00Z"),
              ("2026-01-31T00:00:00Z", 3, "2026-04-30T00:00:00Z"),
              ("2026-03-31T00:00:00Z", 1, "2026-04-30T00:00:00Z"),
              ("2024-02-29T00:00:00Z", 12, "2025-02-28T00:00:00Z"),
              ("2024-02-29T00:00:00Z", 48, "2028-02-29T00:00:00Z"),
              ("2026-09-30T15:00:00Z", 3, "2026-12-31T15:00:00Z")]
    check("G9 add_months clamps to the target month's last day",
          all(format_utc(add_months(now(a), m, "Asia/Tokyo")) == b
              for a, m, b in mcases),
          str([(a, m, format_utc(add_months(now(a), m, "Asia/Tokyo")), b)
               for a, m, b in mcases
               if format_utc(add_months(now(a), m, "Asia/Tokyo")) != b]))

    # ---- eligibility boundaries: just before / at / just after
    # T01 = 3 months from the 2026-09 coverage end (2026-09-30T15:00Z)
    # -> eligible at 2026-12-31T15:00:00Z.
    mgr, _ = _life_root("bnd-t01-before", policy=STANDARD_TEST)
    expect_raises("G9 T01 just before eligibility refused",
                  NotEligibleError,
                  lambda: T.transition_0_to_1(
                      mgr, "2026-09", now("2026-12-31T14:59:59Z")))
    mgr, _ = _life_root("bnd-t01-at", policy=STANDARD_TEST)
    T.transition_0_to_1(mgr, "2026-09", now("2026-12-31T15:00:00Z"))
    check("G9 T01 at the eligibility instant succeeds",
          mgr.period_stage("2026-09") == 1)
    mgr, _ = _life_root("bnd-t01-after", policy=STANDARD_TEST)
    T.transition_0_to_1(mgr, "2026-09", now("2026-12-31T15:00:01Z"))
    check("G9 T01 just after eligibility succeeds",
          mgr.period_stage("2026-09") == 1)
    # T12 = 1 month from the Stage 1 completion (2026-11-01T00:00Z)
    # -> eligible at 2026-12-01T00:00:00Z.
    mgr = _bnd_mgr("bnd-t12-before")
    expect_raises("G9 T12 just before eligibility refused",
                  NotEligibleError,
                  lambda: T.transition_1_to_2(
                      mgr, "2026-09", now("2026-11-30T23:59:59Z")))
    mgr = _bnd_mgr("bnd-t12-at")
    T.transition_1_to_2(mgr, "2026-09", now("2026-12-01T00:00:00Z"))
    check("G9 T12 at the eligibility instant succeeds",
          mgr.period_stage("2026-09") == 2)
    mgr = _bnd_mgr("bnd-t12-after")
    T.transition_1_to_2(mgr, "2026-09", now("2026-12-01T00:00:01Z"))
    check("G9 T12 just after eligibility succeeds",
          mgr.period_stage("2026-09") == 2)
    # T23 = 2 months from the Stage 2 completion (2026-12-01T00:00Z)
    # -> eligible at 2027-02-01T00:00:00Z.
    mgr = _bnd_mgr("bnd-t23-before")
    T.transition_1_to_2(mgr, "2026-09", now("2026-12-01T00:00:00Z"))
    expect_raises("G9 T23 just before eligibility refused",
                  NotEligibleError,
                  lambda: T.transition_2_to_3(
                      mgr, "2026-09", now("2027-01-31T23:59:59Z")))
    mgr = _bnd_mgr("bnd-t23-at")
    T.transition_1_to_2(mgr, "2026-09", now("2026-12-01T00:00:00Z"))
    T.transition_2_to_3(mgr, "2026-09", now("2027-02-01T00:00:00Z"))
    check("G9 T23 at the eligibility instant succeeds",
          mgr.period_stage("2026-09") == 3)
    mgr = _bnd_mgr("bnd-t23-after")
    T.transition_1_to_2(mgr, "2026-09", now("2026-12-01T00:00:00Z"))
    T.transition_2_to_3(mgr, "2026-09", now("2027-02-01T00:00:01Z"))
    check("G9 T23 just after eligibility succeeds",
          mgr.period_stage("2026-09") == 3)

    # ---- R-25: time taken at the determination points
    d = root("time-progress")
    mgr = TestManager(d, FAST, approvals=[
        _approval("2026-09", 1, "2026-11-01T02:00:00Z"),
        _approval("2026-09", 2, "2026-11-02T03:00:00Z")])
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    mgr.time_source = lambda: now("2026-11-01T01:00:00Z")
    T.transition_0_to_1(mgr, "2026-09", now("2026-11-01T00:00:00Z"))
    start0 = next(r for r in mgr._period_ledger("2026-09")
                  if r.get("record_kind") == "TRANSITION"
                  and r.get("phase") == "開始" and r.get("from_stage") == 0)
    seal0 = T._seal(mgr, "2026-09", 0)
    check("G9 0->1 seal carries the determination-point time",
          start0["executed_at_utc"] == "2026-11-01T00:00:00Z"
          and seal0["executed_at_utc"] == "2026-11-01T01:00:00Z",
          str(seal0["executed_at_utc"]))
    mgr.time_source = lambda: now("2026-11-02T02:00:00Z")
    T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T00:00:00Z"))
    seal1 = T._seal(mgr, "2026-09", 1)
    confirm1 = next(r for r in mgr._period_ledger("2026-09")
                    if r.get("record_kind") == "TRANSITION"
                    and r.get("phase") == "確定"
                    and r["transition_id"] == seal1["transition_id"])
    check("G9 1->2 seal and confirmation carry the completion time",
          seal1["executed_at_utc"] == "2026-11-02T02:00:00Z"
          and confirm1["executed_at_utc"] == "2026-11-02T02:00:00Z")
    mgr.time_source = lambda: now("2026-11-03T03:00:00Z")
    T.transition_2_to_3(mgr, "2026-09", now("2026-11-03T00:00:00Z"))
    tomb = T.read_period(mgr, "2026-09")["tombstone"]
    check("G9 2->3 deleted_at is the post-confirmation time",
          tomb["prepared_at_utc"] == "2026-11-03T00:00:00Z"
          and tomb["deleted_at"] == "2026-11-03T03:00:00Z", str(tomb))

    # ---- R-26: reading verification against the seals
    mgr = _to_stage1("read-tamper-bundle")
    bp = mgr._bundle_path("2026-09")
    data = bytearray(read_bytes(bp))
    data[-1] ^= 0xFF
    durable_write_bytes(bp, bytes(data))
    expect_raises("G9 stage 1 tampered bundle refused at read",
                  FailClosedError, lambda: mgr.segment_records("2026-09"))
    mgr = _to_stage1("read-tamper-summary1")
    sp = mgr._summary_path("2026-09")
    durable_write_bytes(sp, read_bytes(sp).replace(b'"FOLD"', b'"F0LD"', 1))
    expect_raises("G9 stage 1 tampered summary refused at read",
                  FailClosedError, lambda: mgr.segment_records("2026-09"))
    mgr = _to_stage1("read-tamper-summary2")
    T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T01:00:00Z"))
    sp = mgr._summary_path("2026-09")
    durable_write_bytes(sp, read_bytes(sp).replace(b'"FOLD"', b'"F0LD"', 1))
    expect_raises("G9 stage 2 tampered summary refused at read",
                  FailClosedError, lambda: T.read_period(mgr, "2026-09"))

    # ---- R-28: path boundary enforcement
    d = root("path-safety")
    mgr = TestManager(d, FAST)
    expect_raises("G9 legacy adoption refuses a traversal name",
                  FailClosedError,
                  lambda: mgr.adopt_legacy_segment(
                      "LEGACY-0009", "../LEGACY-0009.jsonl",
                      now("2026-11-01T00:00:00Z")))
    expect_raises("G9 legacy adoption refuses an absolute name",
                  FailClosedError,
                  lambda: mgr.adopt_legacy_segment(
                      "LEGACY-0009", "/tmp/LEGACY-0009.jsonl",
                      now("2026-11-01T00:00:00Z")))
    expect_raises("G9 legacy adoption refuses a non-legacy name",
                  FailClosedError,
                  lambda: mgr.adopt_legacy_segment(
                      "LEGACY-0009", "2026-09.jsonl",
                      now("2026-11-01T00:00:00Z")))

    def _craft(entries):
        out = b""
        for name, size, data_ in entries:
            out += name.encode() + b"\n" + str(size).encode() + b"\n" + data_
        return zlib.compress(out, 9)

    expect_raises("G9 bundle traversal entry refused", FailClosedError,
                  lambda: _unbundle(_craft([("../evil.jsonl", 1, b"x")])))
    expect_raises("G9 bundle absolute entry refused", FailClosedError,
                  lambda: _unbundle(_craft([("/2026-09.jsonl", 1, b"x")])))
    expect_raises("G9 bundle duplicate entry refused", FailClosedError,
                  lambda: _unbundle(_craft([("2026-09.jsonl", 1, b"x"),
                                            ("2026-09.jsonl", 1, b"y")])))
    expect_raises("G9 bundle size mismatch refused", FailClosedError,
                  lambda: _unbundle(_craft([("2026-09.jsonl", 10, b"xyz")])))

    # ---- R-29: concrete zlib versions in policy and seals
    check("G9 policy records the concrete zlib versions",
          STANDARD_POLICY.compression_zlib_version == zlib.ZLIB_VERSION
          and STANDARD_POLICY.compression_zlib_runtime_version
          == zlib.ZLIB_RUNTIME_VERSION)
    mgr = _to_stage1("zlib-seals")
    seal0 = T._seal(mgr, "2026-09", 0)
    check("G9 stage 0->1 seal carries the compression versions",
          seal0["compression"]["zlib_version"] == zlib.ZLIB_VERSION
          and seal0["compression"]["zlib_runtime_version"]
          == zlib.ZLIB_RUNTIME_VERSION, str(seal0.get("compression")))
    T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T01:00:00Z"))
    T.transition_2_to_3(mgr, "2026-09", now("2026-11-03T01:00:00Z"))
    seal1 = T._seal(mgr, "2026-09", 1)
    seal2 = T._seal(mgr, "2026-09", 2)
    check("G9 later seals keep the compression record",
          seal1["compression"]["zlib_version"] == zlib.ZLIB_VERSION
          and seal2["compression"]["zlib_version"] == zlib.ZLIB_VERSION)


# ============================ G10 audit 181-REPLY (R-25/R-26/R-28)
class _AdvClock:
    """Advancing test clock: each reading is `step_seconds` later
    than the previous one, so successive determination points carry
    distinguishable instants."""

    def __init__(self, start, step_seconds=10):
        self._next = start
        self._step = timedelta(seconds=step_seconds)

    def __call__(self):
        t = self._next
        self._next = t + self._step
        return t


def g10():
    # ---- R-25 (1): a manager constructed without a time source
    # uses the system clock; the request instant is never recorded
    # as a completion instant.
    d = root("default-clock")
    mgr = SegmentManager(d, FAST)  # no time_source: production default
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    before = datetime.now(timezone.utc).replace(microsecond=0)
    T.transition_0_to_1(mgr, "2026-09", now("2026-11-01T00:00:00Z"))
    after = datetime.now(timezone.utc).replace(microsecond=0)
    seal0 = T._seal(mgr, "2026-09", 0)
    seal_t = parse_utc(seal0["executed_at_utc"])
    check("G10 default time source is the system clock, not the "
          "request instant",
          seal0["executed_at_utc"] != "2026-11-01T00:00:00Z"
          and before - timedelta(seconds=5) <= seal_t
          <= after + timedelta(seconds=5),
          seal0["executed_at_utc"])

    # ---- R-25 (2): the 1->2 seal and confirmation record take
    # separate readings. (rev4 / R-25-A: the T23 origin asserted
    # here was redefined -- it is no longer the confirmation
    # record's own executed_at, which precedes the completion of
    # its own append, but the commit-time record appended after it;
    # see g11 for the full R-25-A suite.)
    mgr = _bnd_mgr("split-times")
    mgr.time_source = _AdvClock(now("2026-12-01T00:00:10Z"))
    T.transition_1_to_2(mgr, "2026-09", now("2026-12-01T00:00:00Z"))
    seal1 = T._seal(mgr, "2026-09", 1)
    confirm1 = next(r for r in mgr._period_ledger("2026-09")
                    if r.get("record_kind") == "TRANSITION"
                    and r.get("phase") == "確定"
                    and r["transition_id"] == seal1["transition_id"])
    check("G10 1->2 seal and confirmation carry separate readings",
          seal1["executed_at_utc"] == "2026-12-01T00:00:10Z"
          and confirm1["executed_at_utc"] == "2026-12-01T00:00:20Z",
          f'{seal1["executed_at_utc"]} / {confirm1["executed_at_utc"]}')
    commit1 = T._commit_time_record(mgr, "2026-09",
                                    seal1["transition_id"])
    check("G10 1->2 commit-time record follows the confirmation",
          commit1 is not None
          and commit1["executed_at_utc"] == "2026-12-01T00:00:30Z"
          and commit1["target_record"]["record_hash"]
          == confirm1["record_hash"],
          str(commit1))
    ef, _reason = T._eligible_from(mgr, "2026-09", 2)
    check("G10 T23 runs from the commit-time record's instant",
          ef == now("2027-02-01T00:00:30Z"), str(ef))
    mgr.approvals.append(_approval("2026-09", 2, "2027-02-01T00:00:30Z"))
    expect_raises("G10 T23 just before the commit-time-based "
                  "eligibility refused", NotEligibleError,
                  lambda: T.transition_2_to_3(
                      mgr, "2026-09", now("2027-02-01T00:00:29Z")))
    T.transition_2_to_3(mgr, "2026-09", now("2027-02-01T00:00:30Z"))
    check("G10 T23 at the commit-time-based instant succeeds",
          mgr.period_stage("2026-09") == 3)

    # ---- R-26: G1 at Stage 2 verifies the summary against the seal
    mgr = _to_stage1("g1-stage2")
    T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T01:00:00Z"))
    check("G10 G1 at stage 2 is OK on the intact summary",
          T.derivation_feasibility(mgr, ["2026-09"], "G1")["result"]
          == "OK")
    sp = mgr._summary_path("2026-09")
    durable_write_bytes(sp, read_bytes(sp).replace(b'"FOLD"', b'"F0LD"', 1))
    expect_raises("G10 G1 at stage 2 refuses a tampered summary",
                  FailClosedError,
                  lambda: T.derivation_feasibility(mgr, ["2026-09"], "G1"))

    # ---- R-28: symbolic links inside the store are refused
    # (a) the audit reproduction: scratch/<segment_id> as a symlink
    mgr = _to_stage1("link-scratch")
    outside = root("link-scratch-target")
    seg_scratch = os.path.join(mgr.root, "scratch", "2026-09")
    if os.path.exists(seg_scratch):
        shutil.rmtree(seg_scratch)
    os.symlink(outside, seg_scratch)
    expect_raises("G10 scratch segment symlink refused at restore",
                  FailClosedError, lambda: mgr.segment_records("2026-09"))
    check("G10 nothing was written through the scratch symlink",
          os.listdir(outside) == [], str(os.listdir(outside)))
    # (b) the whole scratch directory as a symlink
    mgr = _to_stage1("link-scratch-root")
    scratch_root = os.path.join(mgr.root, "scratch")
    shutil.rmtree(scratch_root)
    os.symlink(root("link-scratch-root-target"), scratch_root)
    expect_raises("G10 scratch root symlink refused at restore",
                  FailClosedError, lambda: mgr.segment_records("2026-09"))
    # (c) the segments directory as a symlink: appends are refused
    d = root("link-segments")
    mgr = TestManager(d, FAST)
    segdir = os.path.join(mgr.root, "segments")
    os.rmdir(segdir)
    outside_c = root("link-segments-target")
    os.symlink(outside_c, segdir)
    expect_raises("G10 segments symlink refused at append",
                  FailClosedError,
                  lambda: mgr.append_record(
                      fixtures.month_a_records()[0],
                      now("2026-09-02T02:00:00Z")))
    check("G10 nothing was written through the segments symlink",
          os.listdir(outside_c) == [], str(os.listdir(outside_c)))
    # (d) construction itself refuses a symlinked store directory
    d = root("link-at-construction")
    os.symlink(root("link-at-construction-target"),
               os.path.join(d, "segments"))
    expect_raises("G10 construction refuses a symlinked segments dir",
                  FailClosedError, lambda: TestManager(d, FAST))

    # ---- recovery clock: logbook timestamps follow the injected
    # clock (reproducibility of the test evidence)
    rm, log, book, _s, d = _make_rm("clock-injected")
    log.append({"record_kind": "NOTE", "n": 1})
    os.unlink(log.checkpoint_path)
    rm.recover(approval_ref="HUMAN-DECISION-1")
    started = next(r for r in book.read_all()
                   if r.get("record_kind") == "RECOVERY_STARTED")
    check("G10 recovery records carry the injected clock",
          started["started_at_utc"] == "2026-12-01T00:00:00Z",
          started["started_at_utc"])


# ============================ G11 audit 182-REPLY (R-25-A/R-28-A)
def _bnd_stage0(name):
    d = root(name)
    mgr = TestManager(d, BND, approvals=[
        _approval("2026-09", 1, "2026-12-01T00:00:10Z"),
        _approval("2026-09", 2, "2027-02-01T00:00:00Z")])
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    return mgr


def g11():
    # ---- R-25-A: the 0->1 commit-time record and the T12 origin.
    # Advancing clock: the seal takes the first reading, the
    # commit-time record the next one, after the seal append has
    # completed (write, fsync, checkpoint, read-back).
    mgr = _bnd_stage0("ct-stage01")
    mgr.time_source = _AdvClock(now("2026-11-01T00:00:00Z"))
    T.transition_0_to_1(mgr, "2026-09", now("2026-11-01T00:00:00Z"))
    seal0 = T._seal(mgr, "2026-09", 0)
    ct0 = T._commit_time_record(mgr, "2026-09", seal0["transition_id"])
    check("G11 0->1 commit-time record certifies the seal",
          seal0["executed_at_utc"] == "2026-11-01T00:00:00Z"
          and ct0 is not None
          and ct0["executed_at_utc"] == "2026-11-01T00:00:10Z"
          and ct0["target_record"]["seq"] == seal0["seq"]
          and ct0["target_record"]["record_hash"] == seal0["record_hash"],
          str(ct0))
    ef, _r = T._eligible_from(mgr, "2026-09", 1)
    check("G11 T12 runs from the 0->1 commit-time record",
          ef == now("2026-12-01T00:00:10Z"), str(ef))
    expect_raises("G11 T12 just before the commit-time-based "
                  "eligibility refused", NotEligibleError,
                  lambda: T.transition_1_to_2(
                      mgr, "2026-09", now("2026-12-01T00:00:09Z")))
    T.transition_1_to_2(mgr, "2026-09", now("2026-12-01T00:00:10Z"))
    check("G11 T12 at the commit-time-based instant succeeds",
          mgr.period_stage("2026-09") == 2)

    # ---- R-25-A: a crash between the seal and its commit-time
    # record leaves the period at Stage 1 but not time-determined;
    # eligibility fails closed until the record is completed.
    mgr = _bnd_stage0("ct-missing01")
    expect_raises("G11 crash between seal and commit time simulates",
                  SimulatedCrash,
                  lambda: T.transition_0_to_1(
                      mgr, "2026-09", now("2026-11-01T00:00:00Z"),
                      _crash_at="after_seal"))
    check("G11 stage is 1 but the transition is not time-determined",
          mgr.period_stage("2026-09") == 1
          and T._eligible_from(mgr, "2026-09", 1)
          == (None, "STAGE1_COMMIT_TIME_MISSING"),
          str(T._eligible_from(mgr, "2026-09", 1)))
    expect_raises("G11 1->2 refused while the commit time is missing",
                  NotEligibleError,
                  lambda: T.transition_1_to_2(
                      mgr, "2026-09", now("2026-12-01T00:00:00Z")))
    ct = T.ensure_commit_time(mgr, "2026-09", 0)
    n_records = len(mgr.ledger_records())
    check("G11 ensure_commit_time completes the record",
          ct is not None
          and T._eligible_from(mgr, "2026-09", 1)[0] is not None)
    check("G11 ensure_commit_time is idempotent",
          T.ensure_commit_time(mgr, "2026-09", 0)["record_hash"]
          == ct["record_hash"]
          and len(mgr.ledger_records()) == n_records)

    # ---- R-25-A: a crash between the 1->2 confirmation and its
    # commit-time record; recovery completes the certification.
    mgr = _to_stage1("ct-missing12")
    expect_raises("G11 crash between confirmation and commit time "
                  "simulates", SimulatedCrash,
                  lambda: T.transition_1_to_2(
                      mgr, "2026-09", now("2026-11-02T01:00:00Z"),
                      _crash_at="after_confirm"))
    seal1 = T._seal(mgr, "2026-09", 1)
    tid = seal1["transition_id"]
    check("G11 judge sees the confirmed transition",
          T.judge_1_to_2(mgr, "2026-09", tid) == "STAGE_2_CONFIRMED")
    check("G11 T23 not determined while the commit time is missing",
          T._eligible_from(mgr, "2026-09", 2)
          == (None, "STAGE2_COMMIT_TIME_MISSING"),
          str(T._eligible_from(mgr, "2026-09", 2)))
    out = T.recover_1_to_2(mgr, "2026-09", tid,
                           now("2026-11-02T02:00:00Z"))
    ct = T._commit_time_record(mgr, "2026-09", tid)
    confirm1 = next(r for r in mgr._period_ledger("2026-09")
                    if r.get("record_kind") == "TRANSITION"
                    and r.get("phase") == "確定"
                    and r["transition_id"] == tid)
    check("G11 recovery records the missing commit time",
          out["action"] == "COMMIT_TIME_RECORDED"
          and ct is not None
          and ct["target_record"]["record_hash"]
          == confirm1["record_hash"]
          and T._eligible_from(mgr, "2026-09", 2)[0] is not None,
          str(out))

    # ---- R-25-A: the 2->3 confirmation is certified the same way.
    mgr = _to_stage1("ct-stage23")
    T.transition_1_to_2(mgr, "2026-09", now("2026-11-02T01:00:00Z"))
    mgr.time_source = _AdvClock(now("2026-11-03T00:00:00Z"))
    T.transition_2_to_3(mgr, "2026-09", now("2026-11-03T00:00:00Z"))
    seal2 = T._seal(mgr, "2026-09", 2)
    confirm2 = next(r for r in mgr._period_ledger("2026-09")
                    if r.get("record_kind") == "TRANSITION"
                    and r.get("phase") == "確定"
                    and r["transition_id"] == seal2["transition_id"])
    ct2 = T._commit_time_record(mgr, "2026-09", seal2["transition_id"])
    check("G11 2->3 commit-time record follows the confirmation",
          ct2 is not None
          and ct2["target_record"]["record_hash"]
          == confirm2["record_hash"]
          and ct2["executed_at_utc"] > confirm2["executed_at_utc"],
          f'{confirm2["executed_at_utc"]} / '
          f'{ct2 and ct2["executed_at_utc"]}')

    # ---- R-28-A: store directories swapped for symlinks after
    # construction are refused on the next operation (the chained
    # log re-verifies its boundary on every read and write).
    d = root("swap-registry")
    mgr = TestManager(d, FAST)
    outside = root("swap-registry-target")
    os.rename(os.path.join(d, "registry"),
              os.path.join(d, "registry.bak"))
    os.symlink(outside, os.path.join(d, "registry"))
    expect_raises("G11 registry symlink swap refused on write",
                  FailClosedError,
                  lambda: mgr.registry.append({"record_kind": "NOTE"}))
    expect_raises("G11 registry symlink swap refused on read",
                  FailClosedError, mgr.registry.read_all)
    check("G11 nothing written through the registry symlink",
          os.listdir(outside) == [], str(os.listdir(outside)))

    d = root("swap-ledger")
    mgr = TestManager(d, FAST)
    outside = root("swap-ledger-target")
    os.rename(os.path.join(d, "ledger"), os.path.join(d, "ledger.bak"))
    os.symlink(outside, os.path.join(d, "ledger"))
    expect_raises("G11 ledger symlink swap refused on write",
                  FailClosedError,
                  lambda: mgr.ledger.append({"record_kind": "NOTE"}))
    check("G11 nothing written through the ledger symlink",
          os.listdir(outside) == [], str(os.listdir(outside)))

    # A recovery logbook file swapped for a symlink after
    # construction is refused on its next read.
    d = root("swap-logbook")
    mgr = TestManager(d, FAST)
    book_path = mgr._registry_recovery.logbook.path
    outside_file = os.path.join(root("swap-logbook-target"),
                                "book.jsonl")
    os.rename(book_path, book_path + ".bak")
    os.symlink(outside_file, book_path)
    expect_raises("G11 logbook symlink swap refused on read",
                  FailClosedError,
                  mgr._registry_recovery.logbook.read_all)

    # The recovery evidence directory swapped for a symlink after
    # construction: fragment preservation is refused and nothing is
    # written through the link.
    d = root("swap-evidence")
    mgr = TestManager(d, FAST)
    with open(mgr.registry.path, "ab") as fh:
        fh.write(b'{"record_kind":"NOTE","frag')
    ev_dir = os.path.join(d, "registry", "recovery_evidence")
    outside = root("swap-evidence-target")
    os.rename(ev_dir, ev_dir + ".bak")
    os.symlink(outside, ev_dir)
    expect_raises("G11 evidence symlink swap refused at recovery",
                  FailClosedError, mgr._registry_recovery.recover)
    check("G11 nothing written through the evidence symlink",
          os.listdir(outside) == [], str(os.listdir(outside)))


# ============================ G12 audit 184-REPLY (R-25-B/R-28-B)
def _ct_crash_mgr(name):
    """A manager whose 0->1 transition crashed between the seal and
    its commit-time record: the seal exists, no commit-time record
    does, and the hash chain is fully valid."""
    mgr = _bnd_stage0(name)
    try:
        T.transition_0_to_1(mgr, "2026-09",
                            now("2026-11-01T00:00:00Z"),
                            _crash_at="after_seal")
    except SimulatedCrash:
        pass
    return mgr


def _ct_ref(target, **overrides):
    ref = {"record_kind": target["record_kind"],
           "phase": target.get("phase") or "NONE",
           "seq": target["seq"],
           "record_hash": target["record_hash"]}
    ref.update(overrides)
    return ref


def _ct_body(mgr, segment_id, target, target_record):
    """A commit-time record body for `target`, in the exact shape
    _append_commit_time writes, carrying the given target_record
    value (None omits the field). Appending it through the ledger
    keeps the hash chain itself valid, so any refusal in this group
    is a semantic refusal, not a chain failure."""
    body = {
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
        "executed_at_utc": "2026-11-01T00:00:00Z",
        "program_version": mgr.policy.program_version,
        "policy_version": mgr.policy.version,
        "approval_ref": target.get("approval_ref") or "NONE",
        "verification": {}, "deletion_targets": [],
        "backpropagation_basis": [], "result": "COMMITTED",
        "reason": None,
    }
    if target_record is not None:
        body["target_record"] = target_record
    return body


def _ct_refusal(name, make_ref):
    """Forge one chain-valid commit-time record whose target
    reference is wrong in the way `make_ref` specifies, and assert
    that both the eligibility judgement and ensure_commit_time
    refuse it -- and that ensure appends nothing over it (an invalid
    existing record is never repaired by a fresh append, R-25-B)."""
    mgr = _ct_crash_mgr(name)
    seal = T._seal(mgr, "2026-09", 0)
    mgr.ledger.append(_ct_body(mgr, "2026-09", seal, make_ref(seal)))
    try:
        mgr.ledger.verify()
        chain_ok = True
    except FailClosedError:
        chain_ok = False
    check(f"G12 {name}: forged record keeps the chain valid",
          chain_ok)
    expect_raises(f"G12 {name}: eligibility refuses the forged "
                  "commit-time record", FailClosedError,
                  lambda: T._eligible_from(mgr, "2026-09", 1))
    n = len(mgr.ledger_records())
    expect_raises(f"G12 {name}: ensure_commit_time refuses instead "
                  "of repairing", FailClosedError,
                  lambda: T.ensure_commit_time(mgr, "2026-09", 0))
    check(f"G12 {name}: nothing appended over the invalid record",
          len(mgr.ledger_records()) == n)


def g12():
    # ---- R-25-B positive control: a harness-built commit-time
    # record with the correct reference is accepted, so the
    # refusals below are attributable to the reference mismatch
    # itself, not to the forging harness.
    mgr = _ct_crash_mgr("ct-forge-valid")
    seal = T._seal(mgr, "2026-09", 0)
    mgr.ledger.append(_ct_body(mgr, "2026-09", seal, _ct_ref(seal)))
    check("G12 a correct commit-time reference is accepted",
          T._eligible_from(mgr, "2026-09", 1)[0] is not None)

    # ---- R-25-B refusals (the hash chain is valid in every case)
    _ct_refusal("ct-bad-seq",
                lambda s: _ct_ref(s, seq=s["seq"] + 100))
    _ct_refusal("ct-bad-hash",
                lambda s: _ct_ref(s, record_hash="f" * 64))
    _ct_refusal("ct-no-ref", lambda s: None)
    _ct_refusal("ct-bad-kind",
                lambda s: _ct_ref(s, record_kind="TRANSITION"))

    # A second, well-formed commit-time record for the same target
    # is a duplicate: refused, and not repaired over.
    mgr = _bnd_stage0("ct-duplicate")
    T.transition_0_to_1(mgr, "2026-09", now("2026-11-01T00:00:00Z"))
    seal = T._seal(mgr, "2026-09", 0)
    mgr.ledger.append(_ct_body(mgr, "2026-09", seal, _ct_ref(seal)))
    expect_raises("G12 duplicate commit-time record refused",
                  FailClosedError,
                  lambda: T._eligible_from(mgr, "2026-09", 1))
    n = len(mgr.ledger_records())
    expect_raises("G12 duplicate: ensure_commit_time refuses too",
                  FailClosedError,
                  lambda: T.ensure_commit_time(mgr, "2026-09", 0))
    check("G12 duplicate: nothing appended over it",
          len(mgr.ledger_records()) == n)

    # ---- R-28-B: a symbolic link pre-planted at the temp path of
    # the common durable write is refused, and the external target
    # is never written (zero external writes, not merely an error).
    def _victim(name):
        p = root(name) / "victim.bin"
        durable_write_bytes(p, b"VICTIM-ORIGINAL")
        return p

    # (a) checkpoint temp file, on a chained-log append
    d = root("tmp-checkpoint")
    log = ChainedLog(d / "x.jsonl")
    victim = _victim("tmp-checkpoint-target")
    link = d / ".tmp-x.jsonl.checkpoint.json"
    os.symlink(victim, link)
    expect_raises("G12 checkpoint temp symlink refused",
                  FailClosedError,
                  lambda: log.append({"record_kind": "NOTE"}))
    check("G12 checkpoint temp target unchanged",
          read_bytes(victim) == b"VICTIM-ORIGINAL"
          and os.path.islink(link))

    # (b) temp file of the log-initialisation write
    d = root("tmp-init")
    victim = _victim("tmp-init-target")
    os.symlink(victim, d / ".tmp-x.jsonl")
    expect_raises("G12 log-init temp symlink refused",
                  FailClosedError, lambda: ChainedLog(d / "x.jsonl"))
    check("G12 log-init temp target unchanged",
          read_bytes(victim) == b"VICTIM-ORIGINAL"
          and not os.path.exists(d / "x.jsonl"))

    # (c) recovery evidence temp file (fragment preservation). The
    # first recovery on a fresh logbook is REC-000001, and its
    # fragment is written through the temp path planted here.
    rm, log, book, _s, d = _make_rm("tmp-evidence")
    log.append({"record_kind": "NOTE", "n": 1})
    with open(log.path, "ab") as fh:
        fh.write(b'{"record_kind":"NOTE","n":2,"payl')
    victim = _victim("tmp-evidence-target")
    link = Path(rm.evidence_dir) / ".tmp-REC-000001.fragment.bin"
    os.symlink(victim, link)
    expect_raises("G12 evidence temp symlink refused",
                  FailClosedError, rm.recover)
    check("G12 evidence temp target unchanged",
          read_bytes(victim) == b"VICTIM-ORIGINAL"
          and os.path.islink(link))

    # (d) compressed bundle temp file, during Stage 0->1
    mgr = _bnd_stage0("tmp-bundle")
    bundle_path = mgr._bundle_path("2026-09")
    victim = _victim("tmp-bundle-target")
    link = os.path.join(os.path.dirname(bundle_path),
                        ".tmp-" + os.path.basename(bundle_path))
    os.symlink(victim, link)
    expect_raises("G12 bundle temp symlink refused",
                  FailClosedError,
                  lambda: T.transition_0_to_1(
                      mgr, "2026-09", now("2026-11-01T00:00:00Z")))
    check("G12 bundle temp target unchanged",
          read_bytes(victim) == b"VICTIM-ORIGINAL"
          and os.path.islink(link))

    # (e) the common function itself; and a regular leftover temp
    # file from an interrupted write of our own does not block the
    # write it belongs to.
    d = root("tmp-direct")
    victim = _victim("tmp-direct-target")
    os.symlink(victim, d / ".tmp-out.bin")
    expect_raises("G12 durable_write_bytes refuses a temp symlink",
                  FailClosedError,
                  lambda: durable_write_bytes(d / "out.bin", b"X"))
    check("G12 direct temp target unchanged",
          read_bytes(victim) == b"VICTIM-ORIGINAL")
    d = root("tmp-leftover")
    with open(d / ".tmp-out.bin", "wb") as fh:
        fh.write(b"stale")
    durable_write_bytes(d / "out.bin", b"NEW")
    check("G12 a regular leftover temp file does not block writes",
          read_bytes(d / "out.bin") == b"NEW")


# ============================ G13 audit 185-REPLY (R-25-B discovery)
def _ct_forge_wrong_tid(mgr, segment_id, target):
    """Append a chain-valid commit-time record that references
    `target` correctly (target_record exact) but carries a
    different transition_id -- the 185-REPLY reproduction. Under
    the rev5 candidate discovery, keyed on the transition_id alone,
    this record escaped detection entirely."""
    body = _ct_body(mgr, segment_id, target, _ct_ref(target))
    body["transition_id"] = "OTHER-TRANSITION-ID"
    return mgr.ledger.append(body)


def _ct_records_for(mgr, segment_id, target):
    """Raw count of commit-time records whose target_record
    references `target` (any transition_id)."""
    n = 0
    for rec in mgr._period_ledger(segment_id):
        ref = rec.get("target_record")
        if rec.get("record_kind") == "TRANSITION" \
                and rec.get("phase") == "確定時刻" \
                and isinstance(ref, dict) \
                and ref.get("seq") == target["seq"] \
                and ref.get("record_hash") == target["record_hash"]:
            n += 1
    return n


def g13():
    # (1)+(3)+(4): a commit-time record with the correct
    # target_record but a wrong transition_id is discovered as a
    # candidate and refused on every path; ensure appends nothing
    # over it, so the target keeps exactly one (invalid) record.
    # The hash chain itself stays valid throughout.
    mgr = _ct_crash_mgr("ct-wrong-tid")
    seal = T._seal(mgr, "2026-09", 0)
    _ct_forge_wrong_tid(mgr, "2026-09", seal)
    try:
        mgr.ledger.verify()
        chain_ok = True
    except FailClosedError:
        chain_ok = False
    check("G13 wrong transition_id: forged record keeps the chain "
          "valid", chain_ok)
    expect_raises("G13 correct target_record + wrong transition_id: "
                  "verified lookup refuses", FailClosedError,
                  lambda: T._verified_commit_time_record(
                      mgr, "2026-09", seal))
    expect_raises("G13 correct target_record + wrong transition_id: "
                  "eligibility refuses", FailClosedError,
                  lambda: T._eligible_from(mgr, "2026-09", 1))
    n = len(mgr.ledger_records())
    expect_raises("G13 wrong transition_id only: ensure refuses "
                  "instead of appending", FailClosedError,
                  lambda: T.ensure_commit_time(mgr, "2026-09", 0))
    check("G13 wrong transition_id only: ensure appended nothing",
          len(mgr.ledger_records()) == n
          and _ct_records_for(mgr, "2026-09", seal) == 1)

    # (6): run_tick skips the period whose only commit-time record
    # carries a wrong transition_id.
    report = T.run_tick(mgr, now("2027-01-01T00:00:00Z"))
    check("G13 wrong transition_id only: run_tick skips the period",
          report["processed"] is None
          and any(s["segment_id"] == "2026-09"
                  and s["reason"].startswith("COMMIT_TIME_INVALID")
                  for s in report["skipped"]),
          str(report))

    # (2): a correct record and a wrong-transition_id record for
    # the same target coexist -- a duplicate across transition_id
    # values, refused on both the eligibility and the ensure path.
    mgr = _ct_crash_mgr("ct-dup-across-tid")
    seal = T._seal(mgr, "2026-09", 0)
    mgr.ledger.append(_ct_body(mgr, "2026-09", seal, _ct_ref(seal)))
    check("G13 duplicate setup: the correct record alone is "
          "accepted",
          T._eligible_from(mgr, "2026-09", 1)[0] is not None)
    _ct_forge_wrong_tid(mgr, "2026-09", seal)
    expect_raises("G13 duplicate across transition_id: eligibility "
                  "refuses", FailClosedError,
                  lambda: T._eligible_from(mgr, "2026-09", 1))
    n = len(mgr.ledger_records())
    expect_raises("G13 duplicate across transition_id: ensure "
                  "refuses too", FailClosedError,
                  lambda: T.ensure_commit_time(mgr, "2026-09", 0))
    check("G13 duplicate across transition_id: nothing appended",
          len(mgr.ledger_records()) == n)

    # (5): the same forgery against the 1->2 confirmation record:
    # recovery refuses instead of completing a certification over
    # it, and appends nothing.
    mgr = _to_stage1("ct-wrong-tid-recovery")
    expect_raises("G13 recovery setup: crash after confirmation "
                  "simulates", SimulatedCrash,
                  lambda: T.transition_1_to_2(
                      mgr, "2026-09", now("2026-11-02T01:00:00Z"),
                      _crash_at="after_confirm"))
    seal1 = T._seal(mgr, "2026-09", 1)
    tid = seal1["transition_id"]
    confirm = next(r for r in mgr._period_ledger("2026-09")
                   if r.get("record_kind") == "TRANSITION"
                   and r.get("phase") == "確定"
                   and r["transition_id"] == tid)
    _ct_forge_wrong_tid(mgr, "2026-09", confirm)
    expect_raises("G13 wrong transition_id on 1->2: recovery "
                  "refuses", FailClosedError,
                  lambda: T.recover_1_to_2(
                      mgr, "2026-09", tid,
                      now("2026-11-02T02:00:00Z")))
    check("G13 wrong transition_id on 1->2: recovery appended "
          "nothing",
          _ct_records_for(mgr, "2026-09", confirm) == 1)


# ============================ G14 audit 186-REPLY (R-25-C)
def _ct_forge_form(mgr, segment_id, target, *, phase=None,
                   record_kind=None, wrong_tid=False):
    """Append a chain-valid record that references `target`
    correctly (target_record exact) but falsifies a form field --
    the phase, the record_kind, the transition_id, or a
    combination -- the 186-REPLY reproduction. Under the rev6
    candidate discovery, which pre-filtered on record_kind ==
    TRANSITION and phase == 確定時刻 before consulting either
    discovery key, every one of these escaped detection and
    ensure_commit_time() appended a fresh certification over it."""
    body = _ct_body(mgr, segment_id, target, _ct_ref(target))
    if phase is not None:
        body["phase"] = phase
    if record_kind is not None:
        body["record_kind"] = record_kind
    if wrong_tid:
        body["transition_id"] = "OTHER-TRANSITION-ID"
    return mgr.ledger.append(body)


def _ct_refs_count_any_form(mgr, segment_id, target):
    """Raw count of records whose target_record references
    `target`, whatever their record_kind, phase or transition_id
    (the R-25-C discovery view: form fields are not consulted)."""
    n = 0
    for rec in mgr._period_ledger(segment_id):
        ref = rec.get("target_record")
        if isinstance(ref, dict) \
                and ref.get("seq") == target["seq"] \
                and ref.get("record_hash") == target["record_hash"]:
            n += 1
    return n


def _ct_chain_ok(mgr):
    try:
        mgr.ledger.verify()
        return True
    except FailClosedError:
        return False


def _ct_form_refusal_01(name, **mutation):
    """Stage 0->1 (target: the seal), in the crash state between
    the seal and its commit-time record: a form-falsified record
    referencing the seal is discovered and refused on every path,
    and ensure appends nothing over it."""
    mgr = _ct_crash_mgr(name)
    seal = T._seal(mgr, "2026-09", 0)
    _ct_forge_form(mgr, "2026-09", seal, **mutation)
    check(f"G14 {name}: forged record keeps the chain valid",
          _ct_chain_ok(mgr))
    expect_raises(f"G14 {name}: verified lookup refuses",
                  FailClosedError,
                  lambda: T._verified_commit_time_record(
                      mgr, "2026-09", seal))
    expect_raises(f"G14 {name}: eligibility refuses",
                  FailClosedError,
                  lambda: T._eligible_from(mgr, "2026-09", 1))
    n = len(mgr.ledger_records())
    expect_raises(f"G14 {name}: ensure refuses instead of "
                  "appending", FailClosedError,
                  lambda: T.ensure_commit_time(mgr, "2026-09", 0))
    check(f"G14 {name}: ensure appended nothing",
          len(mgr.ledger_records()) == n
          and _ct_refs_count_any_form(mgr, "2026-09", seal) == 1)
    report = T.run_tick(mgr, now("2027-01-01T00:00:00Z"))
    check(f"G14 {name}: run_tick skips the period",
          report["processed"] is None
          and any(s["segment_id"] == "2026-09"
                  and s["reason"].startswith("COMMIT_TIME_INVALID")
                  for s in report["skipped"]),
          str(report))


def _ct_form_refusal_12(name, **mutation):
    """Stage 1->2 (target: the phase=確定 record), in the crash
    state between the confirmation and its commit-time record:
    the same refusals, on the recovery path as well."""
    mgr = _to_stage1(name)
    expect_raises(f"G14 {name} setup: crash after confirmation "
                  "simulates", SimulatedCrash,
                  lambda: T.transition_1_to_2(
                      mgr, "2026-09", now("2026-11-02T01:00:00Z"),
                      _crash_at="after_confirm"))
    seal1 = T._seal(mgr, "2026-09", 1)
    tid = seal1["transition_id"]
    confirm = next(r for r in mgr._period_ledger("2026-09")
                   if r.get("record_kind") == "TRANSITION"
                   and r.get("phase") == "確定"
                   and r["transition_id"] == tid)
    _ct_forge_form(mgr, "2026-09", confirm, **mutation)
    check(f"G14 {name}: forged record keeps the chain valid",
          _ct_chain_ok(mgr))
    expect_raises(f"G14 {name}: verified lookup refuses",
                  FailClosedError,
                  lambda: T._verified_commit_time_record(
                      mgr, "2026-09", confirm))
    expect_raises(f"G14 {name}: eligibility refuses",
                  FailClosedError,
                  lambda: T._eligible_from(mgr, "2026-09", 2))
    n = len(mgr.ledger_records())
    expect_raises(f"G14 {name}: ensure refuses instead of "
                  "appending", FailClosedError,
                  lambda: T.ensure_commit_time(mgr, "2026-09", 1))
    check(f"G14 {name}: ensure appended nothing",
          len(mgr.ledger_records()) == n
          and _ct_refs_count_any_form(mgr, "2026-09", confirm) == 1)
    expect_raises(f"G14 {name}: recovery refuses", FailClosedError,
                  lambda: T.recover_1_to_2(
                      mgr, "2026-09", tid,
                      now("2026-11-02T02:00:00Z")))
    check(f"G14 {name}: recovery appended nothing",
          len(mgr.ledger_records()) == n
          and _ct_refs_count_any_form(mgr, "2026-09", confirm) == 1)
    report = T.run_tick(mgr, now("2027-01-01T00:00:00Z"))
    check(f"G14 {name}: run_tick skips the period",
          report["processed"] is None
          and any(s["segment_id"] == "2026-09"
                  and s["reason"].startswith("COMMIT_TIME_INVALID")
                  for s in report["skipped"]),
          str(report))


def g14():
    # 186-REPLY 修正3: a correct target_record under a falsified
    # phase or record_kind, with the transition_id normal and with
    # it falsified, at both determination points. The hash chain
    # itself is valid in every case, so each refusal is a semantic
    # refusal at the verification stage, not a chain failure.
    for label, mutation in (
            ("bad-phase", {"phase": "FORGED-PHASE"}),
            ("bad-phase-bad-tid", {"phase": "FORGED-PHASE",
                                   "wrong_tid": True}),
            ("bad-kind", {"record_kind": "FORGED-KIND"}),
            ("bad-kind-bad-tid", {"record_kind": "FORGED-KIND",
                                  "wrong_tid": True})):
        _ct_form_refusal_01(f"ct-form-01-{label}", **mutation)
        _ct_form_refusal_12(f"ct-form-12-{label}", **mutation)


# ============================ G15 audit 187-REPLY (R-25-C residual)
def _ct_forge_explicit_null(mgr, segment_id, target):
    """Append a chain-valid record whose target_record field is
    present but explicitly null (JSON null), with a falsified
    phase and record_kind and the target's own transition_id --
    the 187-REPLY reproduction. The body is built directly here,
    not through a helper parameter, because _ct_body omits the
    field when handed None: the explicit null must survive into
    the stored record, or the case is not being tested at all."""
    body = _ct_body(mgr, segment_id, target, None)
    body["target_record"] = None
    body["phase"] = "FORGED-PHASE"
    body["record_kind"] = "FORGED-KIND"
    return mgr.ledger.append(body)


def _ct_null_refusal_01(name):
    """Stage 0->1 (target: the seal), in the crash state between
    the seal and its commit-time record: the explicit-null record
    is discovered as a candidate and refused on every path, and
    nothing is appended over it."""
    mgr = _ct_crash_mgr(name)
    seal = T._seal(mgr, "2026-09", 0)
    _ct_forge_explicit_null(mgr, "2026-09", seal)
    check(f"G15 {name}: forged record keeps the chain valid",
          _ct_chain_ok(mgr))
    check(f"G15 {name}: candidate discovery finds the "
          "explicit-null record",
          len(T._commit_time_candidates(mgr, "2026-09", seal)) == 1)
    expect_raises(f"G15 {name}: verified lookup refuses",
                  FailClosedError,
                  lambda: T._verified_commit_time_record(
                      mgr, "2026-09", seal))
    expect_raises(f"G15 {name}: eligibility refuses",
                  FailClosedError,
                  lambda: T._eligible_from(mgr, "2026-09", 1))
    n = len(mgr.ledger_records())
    expect_raises(f"G15 {name}: ensure refuses instead of "
                  "appending", FailClosedError,
                  lambda: T.ensure_commit_time(mgr, "2026-09", 0))
    check(f"G15 {name}: ensure appended nothing",
          len(mgr.ledger_records()) == n)
    report = T.run_tick(mgr, now("2027-01-01T00:00:00Z"))
    check(f"G15 {name}: run_tick skips the period",
          report["processed"] is None
          and any(s["segment_id"] == "2026-09"
                  and s["reason"].startswith("COMMIT_TIME_INVALID")
                  for s in report["skipped"]),
          str(report))


def _ct_null_refusal_12(name):
    """Stage 1->2 (target: the phase=確定 record), in the crash
    state between the confirmation and its commit-time record:
    the same refusals, on the recovery path and in run_tick as
    well (187-REPLY measured both appending a fresh record)."""
    mgr = _to_stage1(name)
    expect_raises(f"G15 {name} setup: crash after confirmation "
                  "simulates", SimulatedCrash,
                  lambda: T.transition_1_to_2(
                      mgr, "2026-09", now("2026-11-02T01:00:00Z"),
                      _crash_at="after_confirm"))
    seal1 = T._seal(mgr, "2026-09", 1)
    tid = seal1["transition_id"]
    confirm = next(r for r in mgr._period_ledger("2026-09")
                   if r.get("record_kind") == "TRANSITION"
                   and r.get("phase") == "確定"
                   and r["transition_id"] == tid)
    _ct_forge_explicit_null(mgr, "2026-09", confirm)
    check(f"G15 {name}: forged record keeps the chain valid",
          _ct_chain_ok(mgr))
    check(f"G15 {name}: candidate discovery finds the "
          "explicit-null record",
          len(T._commit_time_candidates(mgr, "2026-09", confirm)) == 1)
    expect_raises(f"G15 {name}: verified lookup refuses",
                  FailClosedError,
                  lambda: T._verified_commit_time_record(
                      mgr, "2026-09", confirm))
    expect_raises(f"G15 {name}: eligibility refuses",
                  FailClosedError,
                  lambda: T._eligible_from(mgr, "2026-09", 2))
    n = len(mgr.ledger_records())
    expect_raises(f"G15 {name}: ensure refuses instead of "
                  "appending", FailClosedError,
                  lambda: T.ensure_commit_time(mgr, "2026-09", 1))
    check(f"G15 {name}: ensure appended nothing",
          len(mgr.ledger_records()) == n)
    expect_raises(f"G15 {name}: recovery refuses", FailClosedError,
                  lambda: T.recover_1_to_2(
                      mgr, "2026-09", tid,
                      now("2026-11-02T02:00:00Z")))
    check(f"G15 {name}: recovery appended nothing",
          len(mgr.ledger_records()) == n)
    report = T.run_tick(mgr, now("2027-01-01T00:00:00Z"))
    check(f"G15 {name}: run_tick skips the period",
          report["processed"] is None
          and any(s["segment_id"] == "2026-09"
                  and s["reason"].startswith("COMMIT_TIME_INVALID")
                  for s in report["skipped"]),
          str(report))


def g15():
    # 187-REPLY: an explicitly null target_record -- the field
    # present, its value null -- under a falsified phase and
    # record_kind, with the transition_id matching the target.
    # Under the rev7 discovery, which judged "bears the field" by
    # `ref is not None`, this record was no candidate at all and
    # ensure / run_tick / recovery each appended a fresh
    # certification over it. The hash chain itself is valid in
    # both cases, so each refusal is a semantic refusal at the
    # verification stage, not a chain failure.
    _ct_null_refusal_01("ct-null-01")
    _ct_null_refusal_12("ct-null-12")


# ============================ G16 audit 190-REPLY (R-190-A)
def _seg_log_path(mgr, segment_id):
    seg = mgr._registry_state()["segments"][segment_id]
    return mgr._seg_path(seg["file_name"])


def _break_chain_in_bytes(raw):
    """Tamper with one record inside raw segment-log bytes,
    keeping every line valid JSON with its schema version intact:
    the log still reads (read_all), but its hash chain no longer
    verifies. This is exactly the R-190-A gap: readable, yet
    unverified."""
    broken = raw.replace(b"MARKER-ACTION-TEXT", b"MARKER-ACTION-TEXU", 1)
    assert broken != raw, "tamper target string not found in log bytes"
    return broken


def _tamper_record(mgr, segment_id):
    path = _seg_log_path(mgr, segment_id)
    durable_write_bytes(path, _break_chain_in_bytes(read_bytes(path)))


def _tamper_checkpoint(mgr, segment_id):
    path = _seg_log_path(mgr, segment_id) + ".checkpoint.json"
    doc = json.loads(read_bytes(path).decode("utf-8"))
    doc["record_count"] = doc["record_count"] + 5
    durable_write_bytes(
        path, (json.dumps(doc, sort_keys=True) + "\n").encode("utf-8"))


def _g16_stage0_broken(name, tamper):
    """A Stage 0 segment whose log still reads as JSON but fails
    verification (broken chain, or a checkpoint that no longer
    matches): the 0->1 transition must not start, the refusal must
    surface on every reading / verification path, and run_tick
    must record the reason instead of proceeding."""
    d = root(name)
    mgr = TestManager(d, FAST)
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    tamper(mgr, "2026-09")
    path = _seg_log_path(mgr, "2026-09")
    records = AppendOnlyLog(path).read_all()
    check(f"G16 {name}: tampered log still reads as JSON",
          len(records) == 9, str(len(records)))
    expect_raises(f"G16 {name}: the store's own verify detects it",
                  PAFailClosed, lambda: AppendOnlyLog(path).verify())
    expect_raises(f"G16 {name}: segment_records refuses", ANY_FAIL,
                  lambda: mgr.segment_records("2026-09"))
    expect_raises(f"G16 {name}: verify_segment refuses", ANY_FAIL,
                  lambda: mgr.verify_segment("2026-09"))
    n = len(mgr.ledger_records())
    expect_raises(f"G16 {name}: 0->1 transition refuses", ANY_FAIL,
                  lambda: T.transition_0_to_1(
                      mgr, "2026-09", now("2026-11-01T00:00:00Z")))
    check(f"G16 {name}: transition appended nothing, stage stays 0",
          len(mgr.ledger_records()) == n
          and mgr.period_stage("2026-09") == 0)
    report = T.run_tick(mgr, now("2026-11-01T00:00:00Z"))
    check(f"G16 {name}: run_tick records the refusal, processes "
          "nothing",
          report["processed"] is None
          and any(s["segment_id"] == "2026-09"
                  and s["reason"].startswith("TRANSITION_FAILED")
                  for s in report["skipped"]),
          str(report))


def _g16_stage1_broken_restored():
    """A Stage 1 segment whose bundle matches its seal byte for
    byte and whose summary matches its seal, but whose restored
    log's own chain is broken: the bundle-hash and summary checks
    pass, so only the restored log's verify() (R-190-A) can refuse
    the read. The state is built by hand -- seal appended over a
    bundle that already carries the broken log -- because a real
    0->1 transition can no longer produce it."""
    name = "stage1-broken-restored"
    d = root(name)
    mgr = TestManager(d, FAST)
    stored = [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
              for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    seg_path = _seg_log_path(mgr, "2026-09")
    file_name = mgr._registry_state()["segments"]["2026-09"]["file_name"]
    meta = mgr.segment_meta("2026-09")
    summary, _cls = summary_mod.generate_summary(
        segment_id="2026-09", segment_kind="MONTHLY",
        coverage_start_utc=meta["coverage_start"],
        coverage_end_utc=meta["coverage_end"], records=stored,
        policy=FAST, summary_binding_id="SB-G16",
        history_keys=set(), history_complete=True,
        derivations=mgr.derivations, signal_attachments=[],
        protections={})
    summary_sha = summary_mod.write_summary_file(
        mgr._summary_path("2026-09"), summary)
    files = {file_name: _break_chain_in_bytes(read_bytes(seg_path)),
             file_name + ".checkpoint.json":
                 read_bytes(seg_path + ".checkpoint.json")}
    bundle = _bundle(files, FAST.compression_level)
    durable_write_bytes(mgr._bundle_path("2026-09"), bundle)
    tid = "TR-G16"
    T._transition_start(
        mgr, segment_id="2026-09", seg_kind="MONTHLY", from_stage=0,
        to_stage=1, transition_id=tid, seal_id="SEAL-" + tid,
        binding="SB-G16", approval_ref="PREAPPROVAL-TEST",
        now=now("2026-11-01T00:00:00Z"),
        verification={"segment_verification": "PASSED",
                      "record_count": len(stored),
                      "tip_hash": stored[-1]["record_hash"]},
        deletion_targets=[file_name, file_name + ".checkpoint.json"])
    facts = T._period_facts(mgr, "2026-09", meta, stored, summary)
    mgr.ledger.append(T._seal_body(
        mgr, segment_id="2026-09", seg_kind="MONTHLY",
        binding="SB-G16", seal_id="SEAL-" + tid, transition_id=tid,
        from_stage=0, to_stage=1, now=now("2026-11-01T00:00:00Z"),
        approval_ref="PREAPPROVAL-TEST",
        verification={"segment_verification": "PASSED"},
        period_facts=facts,
        summary_ref=os.path.basename(mgr._summary_path("2026-09")),
        summary_sha256=summary_sha,
        compressed_field=sha256_hex(bundle),
        previous_seal_hash="NONE", previous_anchor_hash="NONE",
        empty_period_ids=[]))
    durable_delete(seg_path)
    durable_delete(seg_path + ".checkpoint.json")
    check("G16 stage1-broken setup: period is at stage 1",
          mgr.period_stage("2026-09") == 1)
    exc = expect_raises(
        "G16 stage1: segment_records refuses the broken restored log",
        ANY_FAIL, lambda: mgr.segment_records("2026-09"))
    check("G16 stage1: the refusal is the restored chain check",
          exc is not None and "record_hash mismatch" in str(exc),
          str(exc))
    expect_raises("G16 stage1: verify_segment refuses", ANY_FAIL,
                  lambda: mgr.verify_segment("2026-09"))
    expect_raises("G16 stage1: read_period refuses", ANY_FAIL,
                  lambda: T.read_period(mgr, "2026-09"))


def _g16_healthy():
    """Healthy logs: the new verification gates pass, the 0->1
    transition proceeds exactly as before, and the watcher entry
    points report per-segment results."""
    d = root("verify-healthy")
    mgr = TestManager(d, FAST)
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    out0 = mgr.verify_segment("2026-09")
    check("G16 healthy stage 0: verify_segment passes",
          out0["log_verification"] == "PASSED" and out0["stage"] == 0,
          str(out0))
    T.transition_0_to_1(mgr, "2026-09", now("2026-11-01T00:00:00Z"))
    check("G16 healthy log: 0->1 transition proceeds as before",
          mgr.period_stage("2026-09") == 1)
    out1 = mgr.verify_segment("2026-09")
    check("G16 healthy stage 1: verify_segment passes",
          out1["log_verification"] == "PASSED" and out1["stage"] == 1,
          str(out1))
    [mgr.append_record(r, now("2026-10-02T02:00:00Z"))
     for r in fixtures.month_b_records()]
    mgr.close_segment("2026-10", now("2026-10-06T00:00:00Z"))
    _tamper_record(mgr, "2026-10")
    all_out = mgr.verify_all_segments()
    check("G16 verify_all_segments: healthy passes, broken FAILED",
          all_out["2026-09"]["log_verification"] == "PASSED"
          and all_out["2026-10"]["log_verification"] == "FAILED",
          str(all_out))


def g16():
    # 190-REPLY R-190-A: segment_records() read the Stage 0 log
    # through AppendOnlyLog.read_all() -- JSON parsing plus the
    # schema-version check -- and never called verify(), so a log
    # whose hash chain was broken (but still readable) proceeded
    # into the Stage 0->1 transition, which recorded
    # "segment_verification: PASSED" over it. At Stage 1 the
    # bundle hash and the summary were checked against the seal,
    # but the restored log itself was likewise only read, never
    # verified. Rev9 verifies the original log before the 0->1
    # transition, verifies the restored log on the Stage 1 read
    # path, and exposes per-segment verification for the watcher.
    _g16_stage0_broken("stage0-broken-chain", _tamper_record)
    _g16_stage0_broken("stage0-broken-checkpoint", _tamper_checkpoint)
    _g16_stage1_broken_restored()
    _g16_healthy()


# ============================ G17 audit 194-REPLY (R9-01..R9-04)
def _g17_stage0_race():
    """R9-01: rev9 verified the Stage 0 log and then read it again
    as two calls; the audit replaced the log between them and
    received the replaced records from the "verified" read. The
    atomic verify_and_read() has no such gap. The race is simulated
    with a byte source whose consecutive reads diverge: the first
    read is the genuine log (which verifies), the second returns a
    chain-broken log. The verified read must refuse outright rather
    than return either record set."""
    d = root("g17-stage0-race")
    mgr = TestManager(d, FAST)
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    path = _seg_log_path(mgr, "2026-09")
    genuine = read_bytes(path)
    tampered = _break_chain_in_bytes(genuine)
    calls = {"n": 0}
    orig = AppendOnlyLog._read_log_bytes

    def racing_read(self):
        calls["n"] += 1
        return genuine if calls["n"] == 1 else tampered

    AppendOnlyLog._read_log_bytes = racing_read
    try:
        expect_raises(
            "G17 stage0 race: verified read refuses when the log "
            "changes mid-read", ANY_FAIL,
            lambda: mgr.segment_records("2026-09"))
    finally:
        AppendOnlyLog._read_log_bytes = orig
    check("G17 stage0 race: the genuine log still reads afterwards",
          len(mgr.segment_records("2026-09")) == 9)


def _g17_stage1_race():
    """R9-02: rev9 hash-checked the bundle, verified the summary,
    and then let the restore re-read the bundle from disk; the
    audit swapped the bundle in that gap -- a different bundle
    carrying its own valid chain and checkpoint -- and received the
    swapped records. The restore now runs over the hash-checked
    bytes themselves, and the bundle on disk is re-checked against
    the seal before the records are returned. The race is simulated
    with a byte source that serves the genuine bundle first and the
    swapped bundle afterwards."""
    d = root("g17-stage1-race")
    mgr = TestManager(d, FAST)
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    T.transition_0_to_1(mgr, "2026-09", now("2026-11-01T00:00:00Z"))
    check("G17 stage1 race setup: period is at stage 1",
          mgr.period_stage("2026-09") == 1)
    bundle_path = str(mgr._bundle_path("2026-09"))
    genuine_bundle = read_bytes(bundle_path)
    # The swapped bundle: a different, internally valid log (its own
    # chain and checkpoint verify) under the same file names.
    donor_dir = root("g17-stage1-race-donor") / "segments"
    donor_dir.mkdir(parents=True, exist_ok=True)
    donor_log = AppendOnlyLog(donor_dir / "2026-09.jsonl")
    for r in fixtures.month_b_records():
        donor_log.append(r)
    swapped_bundle = _bundle(
        {"2026-09.jsonl": read_bytes(donor_dir / "2026-09.jsonl"),
         "2026-09.jsonl.checkpoint.json":
             read_bytes(donor_dir / "2026-09.jsonl.checkpoint.json")},
        FAST.compression_level)
    check("G17 stage1 race setup: the swapped bundle differs",
          sha256_hex(swapped_bundle) != sha256_hex(genuine_bundle))
    from retention import manager as manager_mod
    orig_read = manager_mod.read_bytes
    calls = {"n": 0}

    def racing_read(path):
        if str(path) == bundle_path:
            calls["n"] += 1
            return genuine_bundle if calls["n"] == 1 else swapped_bundle
        return orig_read(path)

    manager_mod.read_bytes = racing_read
    try:
        expect_raises(
            "G17 stage1 race: segment_records refuses when the "
            "bundle changes mid-read", ANY_FAIL,
            lambda: mgr.segment_records("2026-09"))
    finally:
        manager_mod.read_bytes = orig_read
    check("G17 stage1 race: the sealed bundle still reads afterwards",
          len(mgr.segment_records("2026-09")) == 9)


def _g17_adopt_broken():
    """R9-03: adopt_legacy_segment() recorded "verification":
    "PASSED" over a log it had only read. With a chain-broken
    legacy log the adoption must refuse, and no PASSED adoption may
    be recorded."""
    d = root("g17-adopt-broken")
    (Path(d) / "segments").mkdir(parents=True, exist_ok=True)
    log = AppendOnlyLog(Path(d) / "segments" / "LEGACY-0001.jsonl")
    log.append(fixtures.action("ep-l", "2026-08-15T01:00:00Z"))
    log.append(fixtures.action("ep-l", "2026-08-20T01:00:00Z"))
    mgr = TestManager(d, FAST)
    path = Path(d) / "segments" / "LEGACY-0001.jsonl"
    durable_write_bytes(str(path),
                        _break_chain_in_bytes(read_bytes(str(path))))
    n = len(mgr._registry_state()["records"])
    expect_raises("G17 adopt: chain-broken legacy log is refused",
                  ANY_FAIL,
                  lambda: mgr.adopt_legacy_segment(
                      "LEGACY-0001", "LEGACY-0001.jsonl",
                      now("2026-08-21T00:00:00Z")))
    state = mgr._registry_state()
    check("G17 adopt: no PASSED adoption was recorded",
          len(state["records"]) == n
          and "LEGACY-0001" not in state["segments"]
          and not any(r.get("record_kind")
                      == "LEGACY_SEGMENT_REGISTERED"
                      for r in state["records"]))


def _g17_close_broken():
    """R9-03: _close_segment() recorded "verification": "PASSED"
    (with the record count and first/last/tip references) over a
    log it had only read. With a chain-broken log the close must
    refuse, and no PASSED close may be recorded."""
    d = root("g17-close-broken")
    mgr = TestManager(d, FAST)
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    _tamper_record(mgr, "2026-09")
    expect_raises("G17 close: chain-broken segment refuses to close",
                  ANY_FAIL,
                  lambda: mgr.close_segment(
                      "2026-09", now("2026-10-05T00:00:00Z")))
    state = mgr._registry_state()
    check("G17 close: no PASSED close recorded, segment stays CREATED",
          state["segments"]["2026-09"]["state"] == "CREATED"
          and not any(r.get("record_kind") == "SEGMENT_CLOSED"
                      for r in state["records"]))


def _g17_handoff_broken():
    """R9-03: perform_handoff() -- the third path the rev9 report
    had missed -- read the legacy log and formed its boundary
    judgement (the last record's instant against the handoff
    instant) over the unverified records. With a chain-broken
    legacy log the handoff must refuse before any boundary
    judgement, and the segment must not be closed."""
    d = root("g17-handoff-broken")
    (Path(d) / "segments").mkdir(parents=True, exist_ok=True)
    log = AppendOnlyLog(Path(d) / "segments" / "LEGACY-0001.jsonl")
    log.append(fixtures.action("ep-l", "2026-08-15T01:00:00Z"))
    log.append(fixtures.action("ep-l", "2026-08-20T01:00:00Z"))
    mgr = TestManager(d, FAST)
    mgr.adopt_legacy_segment("LEGACY-0001", "LEGACY-0001.jsonl",
                             now("2026-08-21T00:00:00Z"))
    path = Path(d) / "segments" / "LEGACY-0001.jsonl"
    durable_write_bytes(str(path),
                        _break_chain_in_bytes(read_bytes(str(path))))
    expect_raises("G17 handoff: chain-broken legacy log refuses the "
                  "boundary judgement", ANY_FAIL,
                  lambda: mgr.perform_handoff(
                      now("2026-08-31T15:00:00Z"),
                      now("2026-09-01T00:00:00Z")))
    state = mgr._registry_state()
    check("G17 handoff: legacy segment was not closed",
          state["segments"]["LEGACY-0001"]["state"] == "CREATED"
          and not any(r.get("record_kind") == "SEGMENT_CLOSED"
                      for r in state["records"]))


def _g17_invalid_json():
    """R9-04: a Stage 0 log carrying a line that is not JSON at
    all. read_all() used to let the bare JSONDecodeError escape,
    and run_tick() does not catch that class, so the failure never
    reached the operations record -- the tick raised instead of
    reporting. The parse failure is now the store's own
    FailClosedError, and the tick records TRANSITION_FAILED and
    leaves the period at Stage 0."""
    d = root("g17-invalid-json")
    mgr = TestManager(d, FAST)
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    path = _seg_log_path(mgr, "2026-09")
    durable_write_bytes(path, read_bytes(path) + b"this is not json\n")
    expect_raises("G17 invalid JSON: read_all refuses as "
                  "FailClosedError", PAFailClosed,
                  lambda: AppendOnlyLog(path).read_all())
    expect_raises("G17 invalid JSON: segment_records refuses",
                  ANY_FAIL, lambda: mgr.segment_records("2026-09"))
    report = T.run_tick(mgr, now("2026-11-01T00:00:00Z"))
    check("G17 invalid JSON: run_tick records the failure, "
          "stage stays 0",
          report["processed"] is None
          and mgr.period_stage("2026-09") == 0
          and any(s["segment_id"] == "2026-09"
                  and s["reason"].startswith("TRANSITION_FAILED")
                  for s in report["skipped"]),
          str(report))


def g17():
    # 194-REPLY: rev9 closed the static R-190-A gap (a readable but
    # chain-broken log is now verified before use), but the audit
    # independently reproduced two races and two residual paths:
    # (R9-01) verify() and read_all() were separate calls, so the
    # log could be replaced between them; (R9-02) the Stage 1
    # restore re-read the bundle, so the hash-checked bytes and the
    # restored bytes could differ; (R9-03) adopt / handoff / close
    # recorded "verification": "PASSED" over merely-read logs;
    # (R9-04) a JSON parse failure escaped run_tick() as a bare
    # JSONDecodeError and never reached the operations record.
    # Rev10 answers with the store's atomic verify_and_read(), a
    # restore that consumes the hash-checked bytes, verified reads
    # on the three registry paths, and FailClosedError
    # normalization of parse failures.
    _g17_stage0_race()
    _g17_stage1_race()
    _g17_adopt_broken()
    _g17_close_broken()
    _g17_handoff_broken()
    _g17_invalid_json()


# ============================ G18 audit 200-REPLY (R10-01/R10-02)
def _g18_stage1_scratch():
    """R10-01: rev10 verified the Stage 1 SCRATCH restore, so the
    audit appended a valid record to the scratch log after the
    restore and segment_records() returned a record the seal never
    covered (sealed 9, returned 10). The verified object was the
    scratch files, not the sealed bundle. The records are now
    verified over the bundle bytes themselves (verify_snapshot),
    so no state of the scratch copy -- log swapped, checkpoint
    swapped, the pair swapped, or a valid record appended through
    the normal API -- can put an unsealed record into the result:
    every case must return exactly the sealed records.

    R207-B (207-REPLY): the rev11 form of this test tampered with
    the scratch copy BEFORE calling segment_records(), and that
    function's own restore overwrote the tamper before the read
    path was reached -- the tampered scratch never entered the
    read, and the test would have passed against the rev10
    implementation it exists to catch. The tamper is therefore
    injected INSIDE the segment_records() call, after its restore
    has completed and before it returns, by wrapping the
    manager's restore for the duration of the read: the original
    restore runs first, the tamper lands on the freshly restored
    scratch, and only then does the read continue. This is the
    audit's own injection order (restore, then a normal-API
    append that takes the scratch to 10 records, then the return
    must still be the sealed 9)."""
    d = root("g18-stage1-scratch")
    mgr = TestManager(d, FAST)
    [mgr.append_record(r, now("2026-09-02T02:00:00Z"))
     for r in fixtures.month_a_records()]
    mgr.close_segment("2026-09", now("2026-10-05T00:00:00Z"))
    T.transition_0_to_1(mgr, "2026-09", now("2026-11-01T00:00:00Z"))
    check("G18 stage1 scratch setup: period is at stage 1",
          mgr.period_stage("2026-09") == 1)
    sealed = mgr.segment_records("2026-09")
    check("G18 stage1 scratch setup: the sealed records read back",
          len(sealed) == 9, str(len(sealed)))
    file_name = mgr._registry_state()["segments"]["2026-09"]["file_name"]
    scratch_log = os.path.join(mgr.root, "scratch", "2026-09", file_name)
    scratch_cp = scratch_log + ".checkpoint.json"
    # A donor log: internally valid (its own chain and checkpoint
    # verify), different records, under the same file name.
    donor_dir = root("g18-stage1-donor") / "segments"
    donor_dir.mkdir(parents=True, exist_ok=True)
    donor = AppendOnlyLog(donor_dir / file_name)
    for r in fixtures.month_b_records():
        donor.append(r)
    donor_log_bytes = read_bytes(donor_dir / file_name)
    donor_cp_bytes = read_bytes(
        str(donor_dir / file_name) + ".checkpoint.json")
    sealed_hashes = [r["record_hash"] for r in sealed]

    def returned_hashes():
        return [r["record_hash"] for r in mgr.segment_records("2026-09")]

    orig_restore = mgr._restore_bundle

    def with_tamper(tamper, fn):
        """Run fn() (a segment_records() read) with the manager's
        restore wrapped so tamper() lands on the scratch copy the
        moment the read's own restore has completed -- inside the
        read, before anything is returned."""
        def restore(segment_id, bundle_bytes=None):
            log = orig_restore(segment_id, bundle_bytes=bundle_bytes)
            tamper()
            return log
        mgr._restore_bundle = restore
        try:
            return fn()
        finally:
            mgr._restore_bundle = orig_restore

    # Case 1: only the scratch log is swapped for the donor's,
    # after the restore inside the read.
    def swap_log():
        durable_write_bytes(scratch_log, donor_log_bytes)
    check("G18 stage1 scratch: log-only swap returns the sealed "
          "records",
          with_tamper(swap_log, returned_hashes) == sealed_hashes)
    # Case 2: only the scratch checkpoint is swapped, after the
    # restore inside the read.
    def swap_cp():
        durable_write_bytes(scratch_cp, donor_cp_bytes)
    check("G18 stage1 scratch: checkpoint-only swap returns the "
          "sealed records",
          with_tamper(swap_cp, returned_hashes) == sealed_hashes)
    # Case 3: the scratch log and checkpoint are swapped as a pair
    # (the donor pair verifies in its own right), after the
    # restore inside the read.
    def swap_pair():
        durable_write_bytes(scratch_log, donor_log_bytes)
        durable_write_bytes(scratch_cp, donor_cp_bytes)
    check("G18 stage1 scratch: pair swap returns the sealed "
          "records",
          with_tamper(swap_pair, returned_hashes) == sealed_hashes)
    # Case 4: the audit's own reproduction -- a valid record
    # appended to the scratch log through the normal append API
    # after the restore inside the read, taking the scratch log
    # to 10 records while the sealed bundle holds 9.
    def append_to_scratch():
        AppendOnlyLog(scratch_log).append(
            fixtures.action("ep-a", "2026-09-03T01:00:00Z"))
    appended_return = with_tamper(append_to_scratch, returned_hashes)
    check("G18 stage1 scratch setup: the scratch log really holds "
          "the appended record",
          len(AppendOnlyLog(scratch_log).read_all()) == 10)
    check("G18 stage1 scratch: appended scratch record is not "
          "returned", appended_return == sealed_hashes)


def _g18_handoff_append_race():
    """R10-02: rev10's handoff judged the boundary over one
    verified read and closed over a second one; the audit inserted
    a perfectly normal append() between the two -- a record past
    the handoff boundary -- and the segment closed with
    verification PASSED. The judgement and the close now run
    under the log's lock over the one judged snapshot, and the
    close refuses if the log has moved since the judgement. The
    insertion is simulated exactly where the audit put it: inside
    _close_segment, after the judgement, before the close."""
    d = root("g18-handoff-race")
    (Path(d) / "segments").mkdir(parents=True, exist_ok=True)
    log = AppendOnlyLog(Path(d) / "segments" / "LEGACY-0001.jsonl")
    log.append(fixtures.action("ep-l", "2026-08-15T01:00:00Z"))
    log.append(fixtures.action("ep-l", "2026-08-20T01:00:00Z"))
    mgr = TestManager(d, FAST)
    mgr.adopt_legacy_segment("LEGACY-0001", "LEGACY-0001.jsonl",
                             now("2026-08-21T00:00:00Z"))
    orig_close = SegmentManager._close_segment

    def racing_close(self, segment_id, now_arg, handoff_at=None,
                     expected_records=None):
        # The audit's insertion: a normal append, landing after
        # the boundary judgement, carrying an instant past the
        # handoff boundary (2026-08-31T15:00:00Z).
        AppendOnlyLog(self._seg_path("LEGACY-0001.jsonl")).append(
            fixtures.action("ep-l", "2026-08-31T16:00:00Z"))
        return orig_close(self, segment_id, now_arg,
                          handoff_at=handoff_at,
                          expected_records=expected_records)

    SegmentManager._close_segment = racing_close
    try:
        expect_raises(
            "G18 handoff race: an append between judgement and "
            "close refuses the handoff", ANY_FAIL,
            lambda: mgr.perform_handoff(
                now("2026-08-31T15:00:00Z"),
                now("2026-09-01T00:00:00Z")))
    finally:
        SegmentManager._close_segment = orig_close
    check("G18 handoff race setup: the inserted append really "
          "landed",
          len(AppendOnlyLog(
              mgr._seg_path("LEGACY-0001.jsonl")).read_all()) == 3)
    state = mgr._registry_state()
    check("G18 handoff race: the segment was not closed",
          state["segments"]["LEGACY-0001"]["state"] == "CREATED"
          and not any(r.get("record_kind") == "SEGMENT_CLOSED"
                      for r in state["records"]))
    # With the inserted record in place, a fresh handoff attempt
    # refuses at the boundary judgement itself (its last record is
    # past the boundary) and still closes nothing.
    expect_raises(
        "G18 handoff race: a later attempt refuses at the "
        "boundary judgement", ANY_FAIL,
        lambda: mgr.perform_handoff(
            now("2026-08-31T15:00:00Z"), now("2026-09-01T00:00:00Z")))
    check("G18 handoff race: still not closed after the later "
          "attempt",
          mgr._registry_state()["segments"]["LEGACY-0001"]["state"]
          == "CREATED")


def _g18_handoff_clean():
    """R10-02 control: with no insertion, the handoff under the
    lock closes the legacy segment exactly as before, and the
    SEGMENT_CLOSED record covers the judged records."""
    d = root("g18-handoff-clean")
    (Path(d) / "segments").mkdir(parents=True, exist_ok=True)
    log = AppendOnlyLog(Path(d) / "segments" / "LEGACY-0001.jsonl")
    stored = [log.append(fixtures.action("ep-l", at)) for at in
              ("2026-08-15T01:00:00Z", "2026-08-20T01:00:00Z")]
    mgr = TestManager(d, FAST)
    mgr.adopt_legacy_segment("LEGACY-0001", "LEGACY-0001.jsonl",
                             now("2026-08-21T00:00:00Z"))
    mgr.perform_handoff(now("2026-08-31T15:00:00Z"),
                        now("2026-09-01T00:00:00Z"))
    state = mgr._registry_state()
    closed = [r for r in state["records"]
              if r.get("record_kind") == "SEGMENT_CLOSED"]
    check("G18 handoff clean: the handoff closes over the judged "
          "records",
          state["segments"]["LEGACY-0001"]["state"] == "CLOSED"
          and len(closed) == 1
          and closed[0]["record_count"] == 2
          and closed[0]["tip_hash"] == stored[-1]["record_hash"]
          and closed[0]["verification"] == "PASSED",
          str(closed))


def g18():
    # 200-REPLY: R9-01, R9-03 and R9-04 passed, but two races
    # remained, both of the same root: a verified object and the
    # object actually used were still two different things.
    # (R10-01 / FINDING-200-A) the Stage 1 read verified the
    # scratch restore, and a valid record appended to the scratch
    # log after the restore was returned as if sealed; (R10-02 /
    # FINDING-200-B) the handoff judged its boundary over one
    # verified snapshot and closed over another, and a normal
    # append() between them crossed the boundary into a verified
    # close. Rev11 binds both to the judged object itself: Stage 1
    # records are verified over the sealed bundle bytes
    # (verify_snapshot), and the handoff judges and closes under
    # the log's lock over the one judged snapshot, refusing if the
    # log moved in between.
    _g18_stage1_scratch()
    _g18_handoff_append_race()
    _g18_handoff_clean()


# ============================ G19 audit 207-REPLY (R207-A)
def _g19_setup(name):
    d = root(name)
    (Path(d) / "segments").mkdir(parents=True, exist_ok=True)
    log = AppendOnlyLog(Path(d) / "segments" / "LEGACY-0001.jsonl")
    stored = [log.append(fixtures.action("ep-l", at)) for at in
              ("2026-08-15T01:00:00Z", "2026-08-20T01:00:00Z")]
    mgr = TestManager(d, FAST)
    mgr.adopt_legacy_segment("LEGACY-0001", "LEGACY-0001.jsonl",
                             now("2026-08-21T00:00:00Z"))
    return mgr, stored


def _g19_closed_records(mgr):
    return [r for r in mgr._registry_state()["records"]
            if r.get("record_kind") == "SEGMENT_CLOSED"]


def _g19_writer_first(record_at, name):
    """Shared driver for the writer-first cases. The writer is
    parked inside its critical section -- the candidate segment's
    lock held, the routing re-check done, the append not yet
    landed -- while the handoff is attempted from another thread.
    The store lock is a real flock across threads, so the handoff
    genuinely waits; it is released only after that wait has been
    observed. All instants are evaluated in the main thread before
    the threads start, so the shared test clock is never written
    concurrently."""
    mgr, stored = _g19_setup(name)
    in_critical = threading.Event()
    release = threading.Event()
    orig_prevalidate = mgr._prevalidate

    def gated_prevalidate(record, existing):
        orig_prevalidate(record, existing)
        in_critical.set()
        release.wait(30)

    mgr._prevalidate = gated_prevalidate
    record = fixtures.action("ep-l", record_at)
    append_now = now("2026-09-01T00:30:00Z")
    handoff_at = now("2026-08-31T15:00:00Z")
    close_now = now("2026-09-01T00:00:00Z")
    outcome = {}

    def writer():
        try:
            outcome["stored"] = mgr.append_record(record, append_now)
        except Exception as exc:  # noqa: BLE001
            outcome["error"] = exc

    def handoff():
        try:
            mgr.perform_handoff(handoff_at, close_now)
            outcome["handoff"] = "closed"
        except Exception as exc:  # noqa: BLE001
            outcome["handoff_error"] = exc

    wt = threading.Thread(target=writer)
    wt.start()
    reached = in_critical.wait(30)
    ht = threading.Thread(target=handoff)
    ht.start()
    ht.join(1.0)
    waits = ht.is_alive() and \
        mgr._registry_state()["segments"]["LEGACY-0001"]["state"] \
        == "CREATED"
    release.set()
    wt.join(30)
    ht.join(30)
    done = not wt.is_alive() and not ht.is_alive()
    return mgr, stored, outcome, reached, waits, done


def _g19_writer_first_included():
    """R207-A, the audit's second case: the writer takes the lock
    first and the handoff waits; when the writer's append lands,
    the handoff judges a log that already contains the record and
    closes over it -- count and tip cover the writer's record."""
    mgr, stored, outcome, reached, waits, done = _g19_writer_first(
        "2026-08-25T01:00:00Z", "g19-writer-first")
    check("G19 writer-first setup: the writer reached its "
          "critical section", reached)
    check("G19 writer-first: the handoff waits while the writer "
          "holds the lock", waits)
    check("G19 writer-first: the append and the handoff both "
          "complete", done and "error" not in outcome
          and outcome.get("handoff") == "closed", str(outcome))
    closed = _g19_closed_records(mgr)
    check("G19 writer-first: the handoff closes over the "
          "writer's record",
          len(closed) == 1 and closed[0]["record_count"] == 3
          and closed[0]["tip_hash"]
          == outcome["stored"]["record_hash"]
          and closed[0]["verification"] == "PASSED",
          str(closed))
    records = AppendOnlyLog(
        mgr._seg_path("LEGACY-0001.jsonl")).read_all()
    check("G19 writer-first: the closed log and SEGMENT_CLOSED "
          "agree",
          len(records) == closed[0]["record_count"]
          and records[-1]["record_hash"] == closed[0]["tip_hash"])


def _g19_writer_first_crossing():
    """R207-A, writer first with a record past the handoff
    boundary: the handoff waits for the writer, then judges a log
    whose last record crosses the boundary and refuses. The
    writer's record is inside the judgement, not appended behind
    a completed close."""
    mgr, stored, outcome, reached, waits, done = _g19_writer_first(
        "2026-08-31T16:00:00Z", "g19-writer-crossing")
    check("G19 crossing setup: the writer reached its critical "
          "section", reached)
    check("G19 crossing: the handoff waits while the writer "
          "holds the lock", waits)
    check("G19 crossing: the handoff refuses at the boundary "
          "judgement once the writer's record is in",
          done and "error" not in outcome
          and "handoff_error" in outcome, str(outcome))
    records = AppendOnlyLog(
        mgr._seg_path("LEGACY-0001.jsonl")).read_all()
    state = mgr._registry_state()
    check("G19 crossing: the segment stays open with the "
          "writer's record",
          state["segments"]["LEGACY-0001"]["state"] == "CREATED"
          and not _g19_closed_records(mgr)
          and len(records) == 3
          and records[-1]["record_hash"]
          == outcome["stored"]["record_hash"])


def _g19_handoff_first_reroutes():
    """R207-A, the audit's reproduction (its first and third
    cases): the writer reads the registry, selects the open
    legacy segment, and is paused before it takes the segment's
    lock; the handoff runs first and closes the segment; the
    writer then resumes. Through rev11 the resumed writer's
    append landed in the closed segment -- SEGMENT_CLOSED counted
    2, the log held 3, the extra record past the boundary. The
    resumed writer must instead re-route over the fresh state:
    the record lands in its monthly segment (2026-09 in the
    retention timezone) and the closed segment is untouched, its
    log and its SEGMENT_CLOSED in agreement."""
    mgr, stored = _g19_setup("g19-handoff-first")
    at_lock = threading.Event()
    release = threading.Event()
    orig_locked = AppendOnlyLog.locked
    writer_ref = {}
    record = fixtures.action("ep-l", "2026-08-31T16:00:00Z")
    append_now = now("2026-09-01T00:30:00Z")
    handoff_at = now("2026-08-31T15:00:00Z")
    close_now = now("2026-09-01T00:00:00Z")

    def gated_locked(self):
        if threading.current_thread() is writer_ref.get("t"):
            at_lock.set()
            release.wait(30)
        return orig_locked(self)

    AppendOnlyLog.locked = gated_locked
    outcome = {}

    def writer():
        try:
            outcome["stored"] = mgr.append_record(record, append_now)
        except Exception as exc:  # noqa: BLE001
            outcome["error"] = exc

    wt = threading.Thread(target=writer)
    writer_ref["t"] = wt
    wt.start()
    try:
        reached = at_lock.wait(30)
        # The writer has selected LEGACY-0001 from the registry
        # state it read, but holds no lock yet. The handoff now
        # runs first, to completion.
        mgr.perform_handoff(handoff_at, close_now)
        closed = _g19_closed_records(mgr)
        check("G19 handoff-first setup: the writer reached the "
              "lock with its stale routing", reached)
        check("G19 handoff-first: the handoff closes the legacy "
              "segment first",
              len(closed) == 1 and closed[0]["record_count"] == 2
              and closed[0]["tip_hash"] == stored[-1]["record_hash"],
              str(closed))
    finally:
        release.set()
        AppendOnlyLog.locked = orig_locked
    wt.join(30)
    records = AppendOnlyLog(
        mgr._seg_path("LEGACY-0001.jsonl")).read_all()
    check("G19 handoff-first: the resumed writer did not append "
          "to the closed segment",
          not wt.is_alive() and "error" not in outcome
          and len(records) == 2, str(outcome))
    monthly = mgr.segment_records("2026-09")
    check("G19 handoff-first: the record re-routed to the "
          "monthly segment",
          [r["record_hash"] for r in monthly]
          == [outcome["stored"]["record_hash"]])
    closed = _g19_closed_records(mgr)
    check("G19 handoff-first: the closed log and SEGMENT_CLOSED "
          "agree",
          len(records) == closed[0]["record_count"]
          and records[-1]["record_hash"] == closed[0]["tip_hash"])


def g19():
    # 207-REPLY: R10-01's implementation passed, but R10-02 did
    # not. The rev11 lock covered the log alone; the routing
    # decision that chose the log was made before the lock, from
    # a registry state the handoff could invalidate while the
    # writer waited to append (FINDING-207-A: closed over 2, the
    # log then held 3, the third past the boundary). And the G18
    # scratch tests injected their tamper before the read's own
    # restore overwrote it, so they never exercised the window
    # (FINDING-207-B; fixed in G18 above). Rev12 makes the
    # routing and the append one unit -- selection re-made under
    # the candidate segment's lock, the registry re-read there,
    # the append only while the segment is still CREATED -- and
    # puts the close under the same lock. The cases below are the
    # audit's three, run with real threads against the real
    # flock: writer first (the handoff waits, then judges the
    # writer's record in), writer first with a boundary-crossing
    # record (the handoff waits, then refuses), and handoff first
    # (the resumed writer re-routes instead of appending to the
    # closed segment).
    _g19_writer_first_included()
    _g19_writer_first_crossing()
    _g19_handoff_first_reroutes()


def main():
    g1()
    g2()
    g2b()
    g3()
    g4()
    g5()
    g6()
    g7()
    g8()
    g9()
    g10()
    g11()
    g12()
    g13()
    g14()
    g15()
    g16()
    g17()
    g18()
    g19()
    out = {"total": len(RESULTS), "passed": len(RESULTS) - len(FAILURES),
           "failed": FAILURES, "cases": RESULTS}
    (BASE / "test_results.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    print(f"{out['passed']}/{out['total']} passed")
    return 0 if not FAILURES else 1


if __name__ == "__main__":
    sys.exit(main())
