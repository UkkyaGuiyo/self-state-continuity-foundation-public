"""Phase A record foundation tests (rev8).

Synthetic fixtures only; no real data. Run:

    python3 tests/run_tests.py

Prints one line per test and a PASS/FAIL summary. Exit code 0 iff all
tests pass. Scratch logs are created under tests/_tmp/ and removed at
the start of each run; nothing outside implementation/phase_a/ is
written (the F-17 test additionally creates, and removes, one scratch
file under /tmp to prove the store never writes through a symlink to
it).

The rev1 tests (14) are retained, adapted to the rev2/rev3 schema.
The rev2 regression tests encode, one by one, the additional
adversarial tests from the E.L.I.S. audit EVP/1-20261205-108-REPLY
that failed against rev1: tail truncation and append-to-tampered-log
(F-09), evidence resolution without an expected hash and duplicate
evidence ids (F-10), judgment keys slipping past the denylist (F-11),
missing section 5.1 record fields (F-12), lax type validation (F-13),
and write paths outside the isolation root (F-14).

The rev3 regression tests encode the additional tests from the
follow-up audit EVP/1-20261205-111-REPLY: a checkpoint update that
fails after the atomic replace must roll back BOTH files, and an
unrecoverable rollback must quarantine the log (F-15); evidence
resolution must require the source log and a registry bound to it
(F-16); temporary files must not follow symlinks out of the root and
the store's own paths must not collide (F-17); and the section 5.1
evidence record must be complete, with verification outcomes
persisted as records (F-18).

The rev4 regression tests encode the additional tests from the
audit EVP/1-20261206-114-REPLY, whose common cause was state verified
at construction time being trusted at use time: registry mutation
after build (F-16); parent-directory symlink swap and hardlink
collision, checked at use time (F-17); a dangling quarantine marker
(F-15); and verification-event semantics -- unregistered references,
missing observed hash or reason, invalid correction links, the
origin discipline, and structured persistence of the observed hash
on a mismatch rejection (F-18). One rev3 test was adapted without
changing its scenario: the rollback test's os.replace double now
accepts the keyword arguments of the store's dirfd-relative replace,
and the history test's re-verification goes through
resolve_and_record, because rev4 mints internal VERIFIED events only
from an actual resolution.

The rev5 regression tests encode the audit EVP/1-20261206-117-REPLY
(REVISE; F-15 PASS closed, F-16 PASS with a wording note): an
external hardlink alias on a store file (F-17 path a); the pinned
directory moved outside the root BEFORE the call, where rev4 created
the lock file outside before refusing -- the rev4 swap test moved
the directory only within the root, so it never exercised this path
(F-17 path b); the five specified cases for forging an internal
VERIFIED (public function / direct append / record-builder
injection / genuine resolution / read-back as internal) (F-18); and
the registry mutation routes rev4's report wrongly claimed were
already refused -- in-place union assignment and attribute rewrite
(F-16 finishing). The rev5 tests additionally use one scratch
directory outside the allowed root (on the same filesystem as the
test tree, removed afterwards) to hold the external alias and the
moved directory.

The rev6 regression tests encode the audit
EVP/1-20261206-119-REPLY (REVISE; F-16 PASS with a note, closed):
the parent-directory premises are enforced at construction and at
use time (a world-writable parent, a parent owned by another user,
and a premise loosened after construction) (F-17); the directory is
moved DURING initial-log creation, in both windows around the
creation, using timing doubles in the style of the rev3 rollback
tests (F-17); an external alias planted BETWEEN the pre-append link
check and the write is detected by the post-append re-check and
quarantines the log (F-17); and the resolution-receipt binding for
internal VERIFIED events -- the evidence helper called directly,
the removed capability token, a replayed genuine event, a tampered
event, a receipt computed for a target that no longer matches its
registration, and a genuine event transplanted to a different log
position (F-18). One rev5 test is RESTRUCTURED, on the auditor's
correction, without changing its target finding: the
directory-moved test no longer appends a header before the move
(that append had already created the lock file, so the rev5 form
could not detect a regression to the rev4 ordering defect).

The rev7 regression tests encode the audit
EVP/1-20261206-121-REPLY (REVISE; the receipt mechanism and the
constructor / race fixes were accepted as improvements): a parent
directory carrying an extended POSIX ACL is refused outright --
the test sets a real ACL granting write to another uid through
the system.posix_acl_access xattr (with a synthetic fallback
through the replaceable detection function if the environment
cannot set ACLs) (F-17); the group-holder lookup is re-read on
every check, so an account added to the group after a first
check is seen by the next one, a non-login account outside the
explicit allowlist now counts as a writer, and an allowlisted
system account does not (F-17); the F-18 trust boundary is fixed
as the auditor's "case A" -- a direct call to the internal
minting helper is inside the trusted computing base and records
an event when its claim is true, while a claim that is false at
append time (a hash the target does not have, a target changed
after registration) is refused by the store's re-measurement
(F-18); and the record schema is PHASE-A-RECORD/0.5, with a
0.4-versioned record refused so logs never mix versions (schema
compatibility). Three rev6-era literals naming 0.4 were updated
to 0.5 so the older tests keep refusing for their stated reason
(a missing hash / a missing receipt) rather than for the version.

The rev8 regression tests encode the audit
EVP/1-20261206-122-REPLY (REVISE; F-17 PASS, F-18 PASS with a
documentation condition): the one new defect is F-19 -- rev7
checked the schema version only of records being appended, never
of the records already in a log, so a log rewritten to the old
0.4 version (hash chain and checkpoint recomputed to match)
verified as sound and accepted a 0.5 record on top. The F-19 test
builds exactly that well-formed old-version log and requires
read_all, verify and append all to refuse it, with the log and
checkpoint bytes untouched by the refusals; a mixed-version log
is refused the same way. This is a different target from the rev7
schema test, which refuses a single old-version RECORD offered
for append; both are kept. The rev8 tests also add the auditor's
recommended strengthening of the ACL test: a DEFAULT extended
ACL (system.posix_acl_default) is detected and refused, not only
an access ACL.
"""

import copy
import hashlib
import json
import os
import shutil
import stat
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PHASE_A_DIR = os.path.dirname(HERE)
sys.path.insert(0, PHASE_A_DIR)

from phase_a import evidence, isolation, records, schema  # noqa: E402
from phase_a.errors import FailClosedError  # noqa: E402
from phase_a.isolation import PinnedDirectory  # noqa: E402
from phase_a.schema import EVALUATOR_VERSION, UNDEFINED_VERSION  # noqa: E402
from phase_a.store import (  # noqa: E402
    CHECKPOINT_FORMAT,
    GENESIS_HASH,
    AppendOnlyLog,
    _record_hash,
    canonical_json,
)

TMP_ROOT = os.path.join(HERE, "_tmp")
FIXTURE_EVIDENCE = os.path.join(HERE, "fixtures", "evidence_present.txt")
TS = "2026-12-05T00:00:00Z"

CONTRACT = {
    "contract_id": "OBS-CONTRACT-SYNTH",
    "contract_version": "0.1",
    "applies_from_utc": "2026-12-01T00:00:00Z",
    "applies_to_utc": None,
    "observable_event_scope": ["ACTION_LOG", "RESOURCE_SIGNAL"],
    "observation_source_id": "SRC-SYNTH-001",
    "observable_action_scope": ["ACTION"],
    "target_event_kinds": ["ACTION_LOG", "RESOURCE_SIGNAL"],
    "acquisition_failure_intervals": [],
    "unobservable_action_classes": ["INTERNAL_REASONING"],
}

COMPLETENESS = {
    "observation_period": {"start_utc": "2026-12-01T00:00:00Z", "end_utc": None},
    "record_continuity": "CONFIRMED_CONTINUOUS",
    "gap_intervals": [],
    "identity_confirmation_status": "UNCONFIRMED",
    "external_monitor_refs": [],
}

RESULTS = []


def run(name, fn):
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        RESULTS.append((name, False, "%s: %s" % (type(exc).__name__, exc)))
    else:
        RESULTS.append((name, True, ""))


def check(cond, message):
    if not cond:
        raise AssertionError(message)


def expect_fail_closed(fn, message):
    try:
        fn()
    except FailClosedError:
        return
    raise AssertionError("expected FailClosedError: " + message)


def fresh_log(test_name):
    directory = os.path.join(TMP_ROOT, test_name)
    os.makedirs(directory, exist_ok=True)
    return AppendOnlyLog(os.path.join(directory, "log.jsonl"))


def header(episode="EP-SYNTH-001", **kwargs):
    kwargs.setdefault("as_of_utc", TS)
    kwargs.setdefault("completeness", copy.deepcopy(COMPLETENESS))
    return records.episode_header(
        episode, TS, copy.deepcopy(CONTRACT), **kwargs)


def sample_action():
    return records.action(
        "EP-SYNTH-001", TS, "synthetic action", "MAIN", "NORMAL_POLICY",
        "synthetic reason", TS, False, "VOLUNTARY")


def ev_ref(ref_id, locator, version, sha, **kwargs):
    """An EVIDENCE_REF record with the rev3 mandatory fields filled."""
    kwargs.setdefault("observed_at_utc", TS)
    kwargs.setdefault("observation_scope", "SYNTHETIC_FIXTURE_SCOPE")
    return records.evidence_ref(
        "EP-SYNTH-001", TS, ref_id, locator, version,
        recorded_sha256=sha, **kwargs)


# ------------------------------------------------------- rev1 tests (adapted)

def test_episode_header_versions():
    log = fresh_log("t01")
    stored = log.append(header())
    payload = stored["payload"]
    check(payload["input_contract_version"], "input contract version recorded")
    check(payload["record_schema_version"] == "PHASE-A-RECORD/0.5", "schema version")
    check(payload["evaluator_version"] == EVALUATOR_VERSION, "evaluator sentinel")
    check(EVALUATOR_VERSION == "NONE_PHASE_A", "Phase A has no evaluator, explicitly")
    check(payload["addendum_version"] == "0.5.0-draft", "addendum version")
    contract = payload["observation_contract"]
    for field in ("contract_id", "contract_version", "applies_from_utc",
                  "applies_to_utc", "observable_event_scope",
                  "observation_source_id", "observable_action_scope",
                  "target_event_kinds", "acquisition_failure_intervals",
                  "unobservable_action_classes"):
        check(field in contract, "observation contract field %s" % field)
    reread = log.read_all()
    check(reread[0] == stored, "record survives read-back unchanged")


def test_not_evaluated_items():
    log = fresh_log("t02")
    items = [
        {"item_id": "derivation:P", "evaluation_status": "NOT_EVALUATED"},
        {"item_id": "derivation:interest", "evaluation_status": "NOT_EVALUATED"},
        {"item_id": "comparison:A-B", "evaluation_status": "NOT_EVALUATED"},
    ]
    stored = log.append(header(evaluation_items=items))
    statuses = [i["evaluation_status"] for i in stored["payload"]["evaluation_items"]]
    check(all(s == "NOT_EVALUATED" for s in statuses), "all items NOT_EVALUATED")


def test_reject_unknown_status():
    log = fresh_log("t03")
    bad = header(evaluation_items=[{"item_id": "x", "evaluation_status": "UNKNOWN"}])
    expect_fail_closed(lambda: log.append(bad), "UNKNOWN status must be refused in Phase A")
    check(log.read_all() == [], "refused record was not written")


def test_reject_derived_result():
    log = fresh_log("t04")
    bad = records.observation("EP-SYNTH-001", TS, "subj", "OBSERVED", "done")
    bad["payload"]["interest_state"] = "PRESENT"
    expect_fail_closed(lambda: log.append(bad), "derived interest state must be refused")
    bad2 = records.prediction("EP-SYNTH-001", TS, "subj", "effect")
    bad2["payload"]["comparison_result"] = "PREFERRED"
    expect_fail_closed(lambda: log.append(bad2), "comparison result must be refused")
    check(log.read_all() == [], "refused records were not written")


def test_not_run_episode():
    log = fresh_log("t05")
    stored = log.append(header(episode_status="NOT_RUN"))
    check(stored["payload"]["episode_status"] == "NOT_RUN", "NOT_RUN recorded")
    check(stored["payload"]["evaluation_items"] == [], "NOT_RUN carries no items")
    bad = header(
        episode_status="NOT_RUN",
        evaluation_items=[{"item_id": "x", "evaluation_status": "NOT_EVALUATED"}],
    )
    expect_fail_closed(lambda: log.append(bad), "NOT_RUN with items must be refused")


def test_append_only_chain_and_tamper_detection():
    log = fresh_log("t06")
    log.append(header())
    log.append(sample_action())
    log.append(records.observation("EP-SYNTH-001", TS, "subj", "OUTCOME_UNKNOWN"))
    check(log.verify() is True, "intact chain verifies")
    # Tamper with a past record's payload in the file directly.
    with open(log.path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    tampered = lines[1].replace("synthetic action", "forged action")
    check(tampered != lines[1], "tamper actually changed the line")
    lines[1] = tampered
    with open(log.path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    expect_fail_closed(log.verify, "tampered past record must be detected")


def test_prediction_observation_separation():
    log = fresh_log("t07")
    pred = log.append(records.prediction("EP-SYNTH-001", TS, "subj", "expected effect"))
    pred_bytes = canonical_json(pred)
    log.append(records.observation(
        "EP-SYNTH-001", TS, "subj", "OBSERVED", "different observed outcome"))
    all_records = log.read_all()
    kinds = [r["record_kind"] for r in all_records]
    check(kinds == ["PREDICTION", "OBSERVATION"], "prediction and observation are separate records")
    check(canonical_json(all_records[0]) == pred_bytes,
          "prediction record is unchanged after observation was appended")
    check(all_records[0]["payload"]["predicted_effect"] == "expected effect",
          "prediction content preserved verbatim")
    check(all_records[1]["payload"]["observed_outcome"] == "different observed outcome",
          "observation content recorded separately")


def _fixture_sha256():
    with open(FIXTURE_EVIDENCE, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def test_evidence_resolution_ok():
    log = fresh_log("t08")
    log.append(ev_ref("EV-001", FIXTURE_EVIDENCE, "fixture-1",
                      _fixture_sha256()))
    registry = evidence.build_registry(log.read_all())
    resolved = evidence.resolve(registry, "EV-001", log)
    check(resolved["verified"] is True, "resolution verified")
    check(resolved["sha256"] == _fixture_sha256(), "hash matches fixture bytes")


def test_evidence_missing_target_fail_closed():
    log = fresh_log("t09")
    missing = os.path.join(HERE, "fixtures", "does_not_exist.txt")
    log.append(ev_ref("EV-404", missing, "fixture-1", "0" * 64))
    registry = evidence.build_registry(log.read_all())
    expect_fail_closed(lambda: evidence.resolve(registry, "EV-404", log),
                       "missing evidence target must fail closed")


def test_evidence_unregistered_fail_closed():
    log = fresh_log("t10")
    registry = evidence.build_registry(log.read_all())
    expect_fail_closed(lambda: evidence.resolve(registry, "EV-NONE", log),
                       "unregistered reference must fail closed")


def test_evidence_hash_mismatch_fail_closed():
    log = fresh_log("t11")
    log.append(ev_ref("EV-BAD", FIXTURE_EVIDENCE, "fixture-1", "f" * 64))
    registry = evidence.build_registry(log.read_all())
    expect_fail_closed(lambda: evidence.resolve(registry, "EV-BAD", log),
                       "hash mismatch must fail closed")


def test_resource_observation_raw_only():
    log = fresh_log("t12")
    raw = "platform signal: quota_exhausted (verbatim synthetic string)"
    stored = log.append(records.resource_observation(
        "EP-SYNTH-001", TS, "ai_quota", raw,
        observed_axes={"availability": "UNAVAILABLE",
                       "depletion_confirmation": "UNKNOWN"},
        observed_at_utc=TS))
    payload = stored["payload"]
    check(payload["raw_signal"] == raw, "raw signal stored verbatim")
    check(payload["observed_axes"]["depletion_confirmation"] == "UNKNOWN",
          "observer-supplied axis value stored as supplied")
    check("depletion_verdict" not in payload and "depletion_judgment" not in payload,
          "no depletion judgment generated by Phase A")


def test_reject_resource_depletion_judgment():
    log = fresh_log("t13")
    bad = records.resource_observation("EP-SYNTH-001", TS, "ai_quota", "raw")
    bad["payload"]["depletion_judgment"] = "DEPLETED"
    expect_fail_closed(lambda: log.append(bad),
                       "a depletion judgment must be refused in Phase A")
    bad2 = records.resource_observation(
        "EP-SYNTH-001", TS, "ai_quota", "raw",
        observed_axes={"availability": "SOMETIMES"})
    expect_fail_closed(lambda: log.append(bad2),
                       "axis value outside vocabulary must be refused")


def test_sequence_monotonic():
    log = fresh_log("t14")
    log.append(header())
    log.append(records.prediction("EP-SYNTH-001", TS, "s", "p"))
    log.append(records.observation("EP-SYNTH-001", TS, "s", "OUTCOME_UNKNOWN"))
    all_records = log.read_all()
    check([r["seq"] for r in all_records] == [1, 2, 3], "seq is monotonic from 1")
    check(all_records[1]["prev_hash"] == all_records[0]["record_hash"], "chain link 1->2")
    check(all_records[2]["prev_hash"] == all_records[1]["record_hash"], "chain link 2->3")
    check(log.verify() is True, "chain verifies")


# ------------------------------------------------------- rev2 regression tests

def test_f09_tail_truncation_detected():
    """Audit F-09: deleting the last record must be detected, even
    though the remaining hash-chain prefix is internally consistent."""
    log = fresh_log("r_f09_tail")
    log.append(header())
    log.append(sample_action())
    check(log.verify() is True, "intact log verifies before truncation")
    with open(log.path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    check(len(lines) == 2, "two records written")
    with open(log.path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines[:-1]) + "\n")
    expect_fail_closed(log.verify, "tail truncation must be detected via checkpoint")
    expect_fail_closed(lambda: log.append(sample_action()),
                       "append after tail truncation must be refused")


def test_f09_append_to_tampered_log_refused():
    """Audit F-09: append must re-verify existing history first."""
    log = fresh_log("r_f09_tamper")
    log.append(header())
    log.append(sample_action())
    with open(log.path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    lines[0] = lines[0].replace("EP-SYNTH-001", "EP-FORGED-999")
    check("EP-FORGED-999" in lines[0], "tamper changed the first line")
    with open(log.path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    expect_fail_closed(lambda: log.append(sample_action()),
                       "append to a tampered log must be refused")
    check(len(log.read_all()) == 2, "refused append wrote nothing")


def test_f09_checkpoint_loss_detected():
    """Audit F-09: losing the external checkpoint of a non-empty log
    destroys tail assurance and must fail closed."""
    log = fresh_log("r_f09_checkpoint")
    log.append(header())
    log.append(sample_action())
    with open(log.checkpoint_path, encoding="utf-8") as fh:
        checkpoint = json.load(fh)
    stored = log.read_all()
    check(checkpoint["record_count"] == 2, "checkpoint count matches the log")
    check(checkpoint["last_record_hash"] == stored[-1]["record_hash"],
          "checkpoint tip matches the last record")
    os.remove(log.checkpoint_path)
    expect_fail_closed(log.verify, "missing checkpoint must fail closed")
    expect_fail_closed(lambda: log.append(sample_action()),
                       "append without a checkpoint must be refused")


def test_f10_evidence_without_hash_never_verified():
    """Audit F-10: a reference registered without an expected hash must
    never resolve as verified (registration itself is refused, and a
    hand-built registry entry without a hash is refused at resolve)."""
    log = fresh_log("r_f10_nohash")
    raw = {
        "record_kind": "EVIDENCE_REF",
        "schema_version": "PHASE-A-RECORD/0.5",
        "episode_ref": "EP-SYNTH-001",
        "recorded_at_utc": TS,
        "payload": {
            "evidence_ref_id": "EV-NOHASH",
            "locator": FIXTURE_EVIDENCE,
            "target_version": "fixture-1",
            "verification_status": "REGISTERED",
            "observed_at_utc": TS,
            "observation_scope": "SYNTHETIC_FIXTURE_SCOPE",
        },
    }
    expect_fail_closed(lambda: log.append(raw),
                       "registration without recorded_sha256 must be refused")
    registry = {"EV-NOHASH": raw["payload"]}
    expect_fail_closed(lambda: evidence.resolve(registry, "EV-NOHASH"),
                       "resolve without an expected hash must fail closed")
    malformed = {"EV-BADFMT": dict(raw["payload"], recorded_sha256="not-a-hash")}
    expect_fail_closed(lambda: evidence.resolve(malformed, "EV-BADFMT"),
                       "resolve with a malformed expected hash must fail closed")


def test_f10_duplicate_evidence_id_refused():
    """Audit F-10: registering the same evidence_ref_id twice must be
    refused instead of silently overwriting the first registration."""
    log = fresh_log("r_f10_dup")
    log.append(ev_ref("EV-DUP", FIXTURE_EVIDENCE, "fixture-1",
                      _fixture_sha256()))
    log.append(ev_ref("EV-DUP", FIXTURE_EVIDENCE, "fixture-2",
                      _fixture_sha256()))
    expect_fail_closed(lambda: evidence.build_registry(log.read_all()),
                       "duplicate evidence_ref_id must be refused")


def test_f10_resolve_verifies_source_log():
    """Audit F-10: resolution checks the integrity of the source log
    the registry was built from."""
    log = fresh_log("r_f10_srclog")
    log.append(ev_ref("EV-SRC", FIXTURE_EVIDENCE, "fixture-1",
                      _fixture_sha256()))
    registry = evidence.build_registry(log.read_all())
    resolved = evidence.resolve(registry, "EV-SRC", log=log)
    check(resolved["verified"] is True, "resolution over an intact log verifies")
    with open(log.path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    lines[0] = lines[0].replace("fixture-1", "fixture-9")
    with open(log.path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    expect_fail_closed(lambda: evidence.resolve(registry, "EV-SRC", log=log),
                       "resolution over a tampered source log must fail closed")


def test_f11_allowlist_rejections():
    """Audit F-11: the rev1 denylist let unknown judgment keys through
    (verdict, is_depleted). The allowlist refuses every unknown field,
    at every level."""
    log = fresh_log("r_f11")
    bad = records.observation("EP-SYNTH-001", TS, "subj", "OBSERVED", "done")
    bad["payload"]["verdict"] = "ACCEPT"
    expect_fail_closed(lambda: log.append(bad),
                       "a verdict field has no place in the allowlist")
    bad2 = records.resource_observation("EP-SYNTH-001", TS, "ai_quota", "raw")
    bad2["payload"]["is_depleted"] = True
    expect_fail_closed(lambda: log.append(bad2),
                       "an is_depleted field has no place in the allowlist")
    bad3 = records.resource_observation(
        "EP-SYNTH-001", TS, "ai_quota", "raw",
        observed_axes={"availability": "AVAILABLE", "confidence": "HIGH"})
    expect_fail_closed(lambda: log.append(bad3),
                       "unknown key inside observed_axes must be refused")
    bad4 = sample_action()
    bad4["comment"] = "extra envelope key"
    expect_fail_closed(lambda: log.append(bad4),
                       "unknown envelope key must be refused")
    bad5 = header()
    bad5["payload"]["observation_contract"]["extra_clause"] = "x"
    expect_fail_closed(lambda: log.append(bad5),
                       "unknown key inside observation_contract must be refused")
    bad6 = header()
    bad6["payload"]["completeness"]["extra"] = 1
    expect_fail_closed(lambda: log.append(bad6),
                       "unknown key inside completeness must be refused")
    check(log.read_all() == [], "no refused record was written")


def test_f13_strict_type_validation():
    """Audit F-13: empty ids, malformed timestamps, and a boolean field
    carrying the string "false" must all be refused."""
    log = fresh_log("r_f13")
    bad = sample_action()
    bad["episode_ref"] = ""
    expect_fail_closed(lambda: log.append(bad), "empty episode_ref must be refused")
    bad2 = sample_action()
    bad2["recorded_at_utc"] = "not-a-time"
    expect_fail_closed(lambda: log.append(bad2), "malformed recorded_at_utc refused")
    bad3 = sample_action()
    bad3["recorded_at_utc"] = "2026-13-40T99:99:99Z"
    expect_fail_closed(lambda: log.append(bad3), "impossible date must be refused")
    bad4 = records.action(
        "EP-SYNTH-001", TS, "a", "MAIN", "NORMAL_POLICY", "r", TS,
        "false", "VOLUNTARY")
    expect_fail_closed(lambda: log.append(bad4),
                       'human_instruction_present as the string "false" refused')
    bad5 = records.action(
        "EP-SYNTH-001", TS, "a", "MAIN", "NORMAL_POLICY", "r", "yesterday",
        False, "VOLUNTARY")
    expect_fail_closed(lambda: log.append(bad5),
                       "malformed performed_at_utc must be refused")
    bad6 = header(evaluation_items=[
        {"item_id": "dup", "evaluation_status": "NOT_EVALUATED"},
        {"item_id": "dup", "evaluation_status": "NOT_EVALUATED"},
    ])
    expect_fail_closed(lambda: log.append(bad6), "duplicate item_id must be refused")
    bad7 = header(evaluation_items=[
        {"item_id": "x", "evaluation_status": "NOT_EVALUATED", "note": "extra"},
    ])
    expect_fail_closed(lambda: log.append(bad7),
                       "unknown key inside an evaluation item must be refused")
    check(log.read_all() == [], "no refused record was written")


def test_f12_section51_record_fields():
    """Audit F-12: the section 5.1 fields missing in rev1 are recorded:
    as_of_utc, the completeness block, the extended observation
    contract, explicit UNDEFINED version sentinels, C31 ancillary
    references, and the D7 recording forms."""
    log = fresh_log("r_f12")
    completeness = copy.deepcopy(COMPLETENESS)
    completeness["gap_intervals"] = [{
        "start_utc": "2026-12-02T00:00:00Z",
        "end_utc": "2026-12-02T01:00:00Z",
        "reason": "synthetic acquisition outage",
    }]
    completeness["record_continuity"] = "GAP_PRESENT"
    completeness["external_monitor_refs"] = ["MON-SYNTH-001"]
    stored = log.append(header(completeness=completeness))
    payload = stored["payload"]
    check(payload["as_of_utc"] == TS, "as_of_utc recorded")
    check(payload["role_version"] == UNDEFINED_VERSION,
          "undetermined role version recorded explicitly")
    check(payload["value_principles_version"] == UNDEFINED_VERSION,
          "undetermined value-principles version recorded explicitly")
    check(payload["purpose_version"] == UNDEFINED_VERSION,
          "undetermined purpose version recorded explicitly")
    comp = payload["completeness"]
    check(comp["gap_intervals"][0]["reason"] == "synthetic acquisition outage",
          "gap interval recorded with its reason")
    check(comp["external_monitor_refs"] == ["MON-SYNTH-001"],
          "external monitor reference recorded")
    check(comp["identity_confirmation_status"] == "UNCONFIRMED",
          "identity confirmation status recorded")
    contract = payload["observation_contract"]
    check(contract["observation_source_id"] == "SRC-SYNTH-001",
          "observation source id recorded")
    check(contract["unobservable_action_classes"] == ["INTERNAL_REASONING"],
          "unobservable action classes recorded")
    # C31 ancillary references and D7 recording forms.
    log.append(records.action(
        "EP-SYNTH-001", TS, "synthetic action", "MAIN", "NORMAL_POLICY",
        "synthetic reason", TS, False, "VOLUNTARY",
        c31_refs={"condition_ids": ["C31"], "rule_section_ids": ["M03-01#3"],
                  "record_modality": "OBSERVATION"}))
    log.append(records.observation(
        "EP-SYNTH-001", TS, "subj", "OBSERVED", "outcome",
        effect_ref="EFF-SYNTH-001",
        identity_evidence_refs=["EV-ID-001"],
        difference_evidence_refs=["EV-DIFF-001"],
        c31_refs={"evidence_ids": ["EV-ID-001"], "record_modality": "OBSERVATION"}))
    bad = records.observation(
        "EP-SYNTH-001", TS, "subj", "OBSERVED", "outcome",
        c31_refs={"record_modality": "PREDICTION"})
    expect_fail_closed(lambda: log.append(bad),
                       "c31 modality contradicting the record kind refused")
    check(log.verify() is True, "log with the new fields verifies")


def test_f14_write_isolation():
    """Audit F-14: write paths are confined to the allowed root in
    code, not by caller convention."""
    outside = os.path.join(os.sep + "tmp", "phase_a_outside_rev2", "log.jsonl")
    expect_fail_closed(lambda: AppendOnlyLog(outside),
                       "a log path outside the allowed root must be refused")
    check(not os.path.exists(outside), "no file was created outside the root")
    escape = os.path.join(TMP_ROOT, "..", "..", "..", "escaped.jsonl")
    expect_fail_closed(lambda: AppendOnlyLog(escape),
                       "a path escaping the root via .. must be refused")
    check(not os.path.exists(
        os.path.join(PHASE_A_DIR, "..", "escaped.jsonl")),
        "no escaped file was created")


# ------------------------------------------------------- rev3 regression tests

def _fail_dir_fsync():
    """Patch os.fsync so that fsyncs of directories raise OSError.

    Returns the original os.fsync for restoration. This reproduces
    the audit's F-15 scenario: the checkpoint's atomic replace has
    already happened when the directory fsync fails.
    """
    real_fsync = os.fsync

    def failing(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("simulated directory fsync failure")
        return real_fsync(fd)

    os.fsync = failing
    return real_fsync


def test_f15_dir_fsync_failure_rolls_back_both():
    """Audit F-15: when the checkpoint update fails after os.replace
    (directory fsync), BOTH the log and the checkpoint must return to
    the pre-append state; rev2 restored only the log and left a
    permanent inconsistency."""
    log = fresh_log("r_f15_fsync")
    log.append(header())
    with open(log.checkpoint_path, "rb") as fh:
        checkpoint_before = fh.read()
    size_before = os.path.getsize(log.path)
    real_fsync = _fail_dir_fsync()
    try:
        expect_fail_closed(
            lambda: log.append(sample_action()),
            "append must be refused when the checkpoint update fails")
    finally:
        os.fsync = real_fsync
    check(os.path.getsize(log.path) == size_before,
          "log rolled back to its pre-append size")
    with open(log.checkpoint_path, "rb") as fh:
        check(fh.read() == checkpoint_before,
              "checkpoint rolled back to its pre-append content")
    check(log.quarantine_status() is None,
          "a confirmed rollback does not quarantine the log")
    check(log.verify() is True, "log verifies after the rolled-back append")
    log.append(sample_action())
    check(len(log.read_all()) == 2, "appending works again after the failure")
    # The same guarantee holds for the very first record: no log
    # record and no checkpoint may be left behind.
    log2 = fresh_log("r_f15_fsync_first")
    real_fsync = _fail_dir_fsync()
    try:
        expect_fail_closed(
            lambda: log2.append(header()),
            "first append must be refused when the checkpoint update fails")
    finally:
        os.fsync = real_fsync
    check(log2.read_all() == [], "first record rolled back")
    check(not os.path.exists(log2.checkpoint_path),
          "no checkpoint left behind by the rolled-back first append")
    check(log2.verify() is True, "empty log without checkpoint verifies")


def test_f15_quarantine_when_rollback_fails():
    """Audit F-15: when the rollback itself cannot restore a
    consistent state, the log must be marked quarantined-indeterminate
    and refuse append/verify until an operator repairs it."""
    log = fresh_log("r_f15_quarantine")
    log.append(header())
    real_replace = os.replace
    calls = {"n": 0}

    def flaky_replace(src, dst, **kwargs):
        # kwargs accepted so the store's dirfd-relative replaces reach
        # the same scenario (rev4 adaptation; the failure sequence --
        # first replace succeeds, later ones fail -- is unchanged).
        calls["n"] += 1
        if calls["n"] > 1:
            raise OSError("simulated replace failure during rollback")
        return real_replace(src, dst, **kwargs)

    real_fsync = _fail_dir_fsync()
    os.replace = flaky_replace
    try:
        expect_fail_closed(
            lambda: log.append(sample_action()),
            "append must fail when the checkpoint update fails")
    finally:
        os.replace = real_replace
        os.fsync = real_fsync
    status = log.quarantine_status()
    check(status is not None and status["quarantined"] is True,
          "an unrecoverable rollback quarantines the log")
    check(os.path.exists(log.quarantine_path), "quarantine marker written")
    expect_fail_closed(log.verify, "a quarantined log refuses verify")
    expect_fail_closed(lambda: log.append(sample_action()),
                       "a quarantined log refuses append")
    # Operator repair: the log was truncated back to one record, so
    # rewrite the checkpoint to match it and remove the marker.
    stored = log.read_all()
    check(len(stored) == 1, "log was truncated back to the first record")
    checkpoint = {
        "format": "PHASE-A-CHECKPOINT/1",
        "record_count": 1,
        "last_record_hash": stored[-1]["record_hash"],
    }
    with open(log.checkpoint_path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(checkpoint, sort_keys=True) + "\n")
    os.remove(log.quarantine_path)
    check(log.quarantine_status() is None, "marker removal lifts quarantine")
    check(log.verify() is True, "repaired log verifies after marker removal")


def test_f16_resolve_provenance_binding():
    """Audit F-16: resolution requires the source log, and the
    registry must have been built from that log's records. The three
    audit paths: (1) bound log passed -> VERIFIED; (2) tampered log
    not passed -> refused; (3) tampered registry with an unrelated
    intact log -> refused."""
    log = fresh_log("r_f16")
    log.append(ev_ref("EV-BIND", FIXTURE_EVIDENCE, "fixture-1",
                      _fixture_sha256()))
    registry = evidence.build_registry(log.read_all())
    resolved = evidence.resolve(registry, "EV-BIND", log)
    check(resolved["verified"] is True, "bound resolution verifies")
    expect_fail_closed(lambda: evidence.resolve(registry, "EV-BIND"),
                       "resolution without the source log must be refused")
    # Tamper with the log on disk, build a registry from the tampered
    # records, and try to resolve it against an unrelated intact log.
    with open(log.path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    lines[0] = lines[0].replace("fixture-1", "fixture-9")
    check("fixture-9" in lines[0], "tamper changed the record")
    with open(log.path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    tampered_registry = evidence.build_registry(log.read_all())
    other = fresh_log("r_f16_other")
    other.append(header())
    expect_fail_closed(
        lambda: evidence.resolve(tampered_registry, "EV-BIND", other),
        "a registry built from a tampered log must not resolve against "
        "an unrelated log")
    expect_fail_closed(
        lambda: evidence.resolve(tampered_registry, "EV-BIND", log),
        "resolution over the tampered log itself must be refused")
    plain = {"EV-BIND": dict(registry["EV-BIND"])}
    expect_fail_closed(
        lambda: evidence.resolve(plain, "EV-BIND", other),
        "a hand-assembled registry without a binding never verifies")


def test_f17_tmp_symlink_and_path_collision():
    """Audit F-17: temporary files must not follow symlinks out of
    the root (rev2's checkpoint_path + '.tmp' did), and the store's
    own paths must not collide."""
    outside_dir = os.path.join(os.sep + "tmp", "phase_a_outside_rev3")
    os.makedirs(outside_dir, exist_ok=True)
    outside_file = os.path.join(outside_dir, "victim.txt")
    with open(outside_file, "w", encoding="utf-8") as fh:
        fh.write("outside content must survive")
    try:
        log = fresh_log("r_f17")
        # Plant a symlink at the rev2 temporary checkpoint name,
        # pointing outside the root.
        legacy_tmp = log.checkpoint_path + ".tmp"
        os.symlink(outside_file, legacy_tmp)
        log.append(header())
        log.append(sample_action())
        with open(outside_file, encoding="utf-8") as fh:
            check(fh.read() == "outside content must survive",
                  "checkpoint update must not write through the planted "
                  "symlink")
        check(not os.path.islink(log.checkpoint_path),
              "the checkpoint itself is a regular file")
        check(log.verify() is True,
              "log verifies with the planted symlink present")
        os.remove(legacy_tmp)
        # A checkpoint path that is itself a symlink out of the root
        # is refused at construction time.
        link_path = os.path.join(TMP_ROOT, "r_f17", "linked.checkpoint.json")
        os.symlink(outside_file, link_path)
        expect_fail_closed(
            lambda: AppendOnlyLog(
                os.path.join(TMP_ROOT, "r_f17", "log2.jsonl"),
                checkpoint_path=link_path),
            "a checkpoint path escaping the root via symlink is refused")
        # Path collisions among the store's own files are refused.
        expect_fail_closed(
            lambda: AppendOnlyLog(log.path, checkpoint_path=log.path),
            "checkpoint path equal to the log path must be refused")
        expect_fail_closed(
            lambda: AppendOnlyLog(log.path,
                                  checkpoint_path=log.path + ".lock"),
            "checkpoint path equal to the lock path must be refused")
        expect_fail_closed(
            lambda: AppendOnlyLog(
                log.path, checkpoint_path=log.path + ".quarantine.json"),
            "checkpoint path equal to the quarantine path must be refused")
    finally:
        shutil.rmtree(outside_dir, ignore_errors=True)


def test_f18_evidence_record_fields():
    """Audit F-18 (registration side): the section 5.1 evidence record
    carries the evidence's own observation time and observation
    scope, competing evidence with the reason each was not used, and
    a correction link to an earlier registration."""
    log = fresh_log("r_f18_fields")
    stored = log.append(records.evidence_ref(
        "EP-SYNTH-001", TS, "EV-F18", FIXTURE_EVIDENCE, "fixture-1",
        recorded_sha256=_fixture_sha256(),
        observed_at_utc=TS,
        observation_scope="synthetic fixture directory",
        competing_evidence=[{
            "evidence_ref_id": "EV-ALT",
            "reason_not_used": "older copy of the fixture",
        }],
        corrects_evidence_ref_id="EV-F18-OLD"))
    payload = stored["payload"]
    check(payload["observed_at_utc"] == TS,
          "evidence observation time recorded")
    check(payload["observation_scope"] == "synthetic fixture directory",
          "evidence observation scope recorded")
    check(payload["competing_evidence"][0]["reason_not_used"]
          == "older copy of the fixture",
          "competing evidence recorded with its reason")
    check(payload["corrects_evidence_ref_id"] == "EV-F18-OLD",
          "correction link to the earlier registration recorded")
    raw = ev_ref("EV-NOTIME", FIXTURE_EVIDENCE, "fixture-1",
                 _fixture_sha256())
    del raw["payload"]["observed_at_utc"]
    expect_fail_closed(lambda: log.append(raw),
                       "registration without the evidence observation "
                       "time must be refused")
    raw2 = ev_ref("EV-NOSCOPE", FIXTURE_EVIDENCE, "fixture-1",
                  _fixture_sha256())
    del raw2["payload"]["observation_scope"]
    expect_fail_closed(lambda: log.append(raw2),
                       "registration without the observation scope "
                       "must be refused")
    raw3 = ev_ref("EV-NOREASON", FIXTURE_EVIDENCE, "fixture-1",
                  _fixture_sha256(),
                  competing_evidence=[{"evidence_ref_id": "EV-ALT"}])
    expect_fail_closed(lambda: log.append(raw3),
                       "competing evidence without a reason must be "
                       "refused")
    check(len(log.read_all()) == 1, "only the valid registration was written")


def test_f18_verification_history_persisted():
    """Audit F-18 (verification side): verification outcomes are
    appended as EVIDENCE_VERIFICATION records, so when and how a
    reference was verified -- including rejections and
    re-verifications that correct an earlier event -- can be
    reconstructed from the log afterwards."""
    log = fresh_log("r_f18_history")
    log.append(ev_ref("EV-HIST", FIXTURE_EVIDENCE, "fixture-1",
                      _fixture_sha256()))
    registry = evidence.build_registry(log.read_all())
    resolved = evidence.resolve_and_record(
        log, registry, "EV-HIST", "EP-SYNTH-001", TS)
    check(resolved["verified"] is True, "resolution verifies")
    history = evidence.verification_history(log.read_all(), "EV-HIST")
    check(len(history) == 1 and history[0]["result"] == "VERIFIED",
          "the verification outcome is persisted in the log")
    check(history[0]["observed_sha256"] == _fixture_sha256(),
          "the observed hash is persisted")
    check(history[0]["verified_at_utc"] == TS,
          "the verification time is persisted")
    # A failed verification is persisted as REJECTED, with its reason.
    log.append(ev_ref("EV-HIST-BAD", FIXTURE_EVIDENCE, "fixture-1",
                      "f" * 64))
    registry2 = evidence.build_registry(log.read_all())
    expect_fail_closed(
        lambda: evidence.resolve_and_record(
            log, registry2, "EV-HIST-BAD", "EP-SYNTH-001", TS),
        "hash mismatch must be refused")
    bad_history = evidence.verification_history(log.read_all(), "EV-HIST-BAD")
    check(len(bad_history) == 1 and bad_history[0]["result"] == "REJECTED",
          "the rejection is persisted")
    check("hash mismatch" in bad_history[0]["note"],
          "the rejection reason is persisted")
    # A re-verification is a new event linked to the event it
    # corrects; the original event is unchanged. Since rev4 an
    # internal VERIFIED event is minted only by resolve_and_record
    # (an actual re-resolution), never by the bare recording function.
    first_seq = history[0]["seq"]
    registry3 = evidence.build_registry(log.read_all())
    evidence.resolve_and_record(
        log, registry3, "EV-HIST", "EP-SYNTH-001", TS,
        corrects_record_seq=first_seq)
    history2 = evidence.verification_history(log.read_all(), "EV-HIST")
    check(len(history2) == 2, "re-verification appended as a new event")
    check(history2[1]["corrects_record_seq"] == first_seq,
          "the re-verification links to the event it corrects")
    check("corrects_record_seq" not in history2[0],
          "the original verification event is unchanged")
    check(log.verify() is True, "log verifies with verification events")


# ------------------------------------------------------- rev4 regressions
# Audit EVP/1-20261206-114-REPLY: the common cause of the remaining
# findings was state verified at construction time being trusted at
# use time. The rev4 tests encode the auditor's nine specified cases:
# registry mutation after build (F-16); parent-directory symlink swap
# and hardlink path collision (F-17); a dangling quarantine marker
# (F-15); and verification-event semantics -- unregistered reference,
# missing observed hash, nonexistent correction target, correction
# link to another reference's event, and persistence of the observed
# hash on a mismatch rejection (F-18).


def test_f16_registry_mutation_after_build_refused():
    """Audit F-16 (rev4): a registry rewritten after construction must
    not redirect resolution to an unregistered target."""
    log = fresh_log("r4_f16_mutation")
    log.append(header())
    log.append(ev_ref("EV-REG", FIXTURE_EVIDENCE, "fixture-1",
                      _fixture_sha256()))
    registry = evidence.build_registry(log.read_all())
    # The registry mapping itself refuses mutation.
    expect_fail_closed(
        lambda: registry.__setitem__(
            "EV-REG", {"locator": FIXTURE_EVIDENCE,
                       "recorded_sha256": "0" * 64}),
        "a built registry refuses entry substitution")
    # Entries are deep-frozen: nested mutation raises TypeError.
    try:
        registry["EV-REG"]["locator"] = FIXTURE_EVIDENCE
    except TypeError:
        pass
    else:
        raise AssertionError("registry entries must be immutable")
    # A foreign object carrying the correct digest but substituted
    # entries still cannot resolve: resolve() rebuilds the entries
    # from the verified log, so the substituted (unregistered) target
    # is refused.
    class _FakeRegistry(dict):
        pass

    fake = _FakeRegistry({
        "EV-OTHER": {
            "evidence_ref_id": "EV-OTHER",
            "locator": FIXTURE_EVIDENCE,
            "target_version": "fixture-1",
            "recorded_sha256": _fixture_sha256(),
            "verification_status": "REGISTERED",
            "observed_at_utc": TS,
            "observation_scope": "SYNTHETIC_FIXTURE_SCOPE",
        },
    })
    fake.records_digest = registry.records_digest
    expect_fail_closed(
        lambda: evidence.resolve(fake, "EV-OTHER", log),
        "entries substituted into a foreign registry never resolve")
    # The genuine registry still resolves.
    resolved = evidence.resolve(registry, "EV-REG", log)
    check(resolved["verified"] is True, "genuine registry still resolves")


def test_f17_parent_directory_symlink_swap_refused():
    """Audit F-17 (rev4): swapping a parent directory for a symlink
    after construction must not redirect the store outside its root:
    append and verify are refused at use time."""
    directory = os.path.join(TMP_ROOT, "r4_f17_swap")
    os.makedirs(directory, exist_ok=True)
    log = AppendOnlyLog(os.path.join(directory, "log.jsonl"))
    log.append(header())
    check(log.verify() is True, "log verifies before the swap")
    moved = directory + "_moved"
    os.rename(directory, moved)
    os.symlink(moved, directory)
    try:
        expect_fail_closed(log.verify,
                           "verify after a parent symlink swap is refused")
        expect_fail_closed(lambda: log.append(sample_action()),
                           "append after a parent symlink swap is refused")
    finally:
        os.unlink(directory)
        os.rename(moved, directory)
    check(log.verify() is True, "log verifies again after restore")
    check(len(log.read_all()) == 1, "no record was written during the swap")


def test_f17_hardlink_collision_refused():
    """Audit F-17 (rev4): the store's files must be distinct FILES --
    a checkpoint planted as a hardlink to the log is refused, both at
    construction and at use time."""
    log = fresh_log("r4_f17_hardlink")
    log.append(header())
    with open(log.checkpoint_path, "rb") as fh:
        checkpoint_bytes = fh.read()
    os.unlink(log.checkpoint_path)
    os.link(log.path, log.checkpoint_path)
    try:
        expect_fail_closed(
            lambda: AppendOnlyLog(log.path),
            "construction over a hardlinked checkpoint is refused")
        expect_fail_closed(log.verify,
                           "verify over a hardlinked checkpoint is refused")
        expect_fail_closed(lambda: log.append(sample_action()),
                           "append over a hardlinked checkpoint is refused")
    finally:
        os.unlink(log.checkpoint_path)
        with open(log.checkpoint_path, "wb") as fh:
            fh.write(checkpoint_bytes)
    check(log.verify() is True, "log verifies after the checkpoint is restored")


def test_f15_dangling_quarantine_marker_detected():
    """Audit F-15 (rev4): a dangling symlink at the quarantine marker
    position still counts as a marker: the log is quarantined."""
    log = fresh_log("r4_f15_dangling")
    log.append(header())
    check(log.quarantine_status() is None, "not quarantined initially")
    os.symlink(os.path.join(TMP_ROOT, "no_such_target"), log.quarantine_path)
    try:
        status = log.quarantine_status()
        check(status is not None and status["quarantined"] is True,
              "a dangling marker symlink still quarantines the log")
        expect_fail_closed(log.verify,
                           "verify refuses with a dangling marker present")
        expect_fail_closed(lambda: log.append(sample_action()),
                           "append refuses with a dangling marker present")
    finally:
        os.unlink(log.quarantine_path)
    check(log.verify() is True, "log verifies after the marker is removed")


def test_f18_verification_event_semantics():
    """Audit F-18 (rev4): verification events are semantically
    validated -- registration, mandatory observed hash / reason,
    correction-link integrity, and the origin discipline."""
    log = fresh_log("r4_f18_semantics")
    log.append(header())
    ref_a = log.append(ev_ref("EV-A", FIXTURE_EVIDENCE, "fixture-1",
                              _fixture_sha256()))
    log.append(ev_ref("EV-B", FIXTURE_EVIDENCE, "fixture-1",
                      _fixture_sha256()))
    sha = _fixture_sha256()
    # VERIFIED for an unregistered reference is refused at append.
    unregistered = records.evidence_verification(
        "EP-SYNTH-001", TS, "EV-NOPE", "VERIFIED", TS,
        verification_origin="EXTERNAL_OBSERVATION", observed_sha256=sha)
    expect_fail_closed(lambda: log.append(unregistered),
                       "VERIFIED for an unregistered reference is refused")
    # VERIFIED without the observed hash is refused.
    expect_fail_closed(
        lambda: evidence.record_verification(
            log, "EP-SYNTH-001", TS, "EV-A", "VERIFIED", TS,
            verification_origin="EXTERNAL_OBSERVATION"),
        "VERIFIED without an observed hash is refused")
    # REJECTED without a reason is refused.
    expect_fail_closed(
        lambda: evidence.record_verification(
            log, "EP-SYNTH-001", TS, "EV-A", "REJECTED", TS,
            verification_origin="EXTERNAL_OBSERVATION"),
        "REJECTED without a reason is refused")
    # A correction link to a nonexistent record is refused.
    expect_fail_closed(
        lambda: evidence.record_verification(
            log, "EP-SYNTH-001", TS, "EV-A", "REJECTED", TS,
            verification_origin="EXTERNAL_OBSERVATION",
            note="recheck", corrects_record_seq=9999),
        "a correction link to a nonexistent record is refused")
    # A correction link to a non-verification record is refused.
    expect_fail_closed(
        lambda: evidence.record_verification(
            log, "EP-SYNTH-001", TS, "EV-A", "REJECTED", TS,
            verification_origin="EXTERNAL_OBSERVATION",
            note="recheck", corrects_record_seq=ref_a["seq"]),
        "a correction link to a non-verification record is refused")
    # A correction link to ANOTHER reference's event is refused.
    other = evidence.record_verification(
        log, "EP-SYNTH-001", TS, "EV-B", "REJECTED", TS,
        verification_origin="EXTERNAL_OBSERVATION",
        note="external check failed")
    expect_fail_closed(
        lambda: evidence.record_verification(
            log, "EP-SYNTH-001", TS, "EV-A", "REJECTED", TS,
            verification_origin="EXTERNAL_OBSERVATION",
            note="recheck", corrects_record_seq=other["seq"]),
        "a correction link to another reference's event is refused")
    # An internal VERIFIED cannot be minted by the recording function.
    expect_fail_closed(
        lambda: evidence.record_verification(
            log, "EP-SYNTH-001", TS, "EV-A", "VERIFIED", TS,
            verification_origin="INTERNAL_RESOLUTION", observed_sha256=sha),
        "record_verification cannot mint an internal VERIFIED")
    # An external VERIFIED is recorded, distinctly, as an observation.
    evidence.record_verification(
        log, "EP-SYNTH-001", TS, "EV-A", "VERIFIED", TS,
        verification_origin="EXTERNAL_OBSERVATION", observed_sha256=sha)
    history = evidence.verification_history(log.read_all(), "EV-A")
    check(len(history) == 1
          and history[0]["verification_origin"] == "EXTERNAL_OBSERVATION",
          "an external verification is persisted as an observation")
    # Read-back integrity: a VERIFIED event without an observed hash,
    # fabricated outside the log, is refused by the history reader.
    fabricated = list(log.read_all())
    fabricated.append({
        "record_kind": "EVIDENCE_VERIFICATION",
        "seq": 9998,
        "payload": {
            "evidence_ref_id": "EV-A", "result": "VERIFIED",
            "verified_at_utc": TS,
            "verification_origin": "EXTERNAL_OBSERVATION",
        },
    })
    expect_fail_closed(
        lambda: evidence.verification_history(fabricated, "EV-A"),
        "history read-back refuses a VERIFIED without an observed hash")
    check(log.verify() is True, "log verifies after the semantic checks")


def test_f18_mismatch_rejection_persists_observed_hash():
    """Audit F-18 (rev4): when resolution is refused for a hash
    mismatch, the REJECTED event persists the actually observed hash
    in its structured field, not only inside the reason text."""
    log = fresh_log("r4_f18_mismatch")
    log.append(header())
    log.append(ev_ref("EV-MIS", FIXTURE_EVIDENCE, "fixture-1", "f" * 64))
    registry = evidence.build_registry(log.read_all())
    expect_fail_closed(
        lambda: evidence.resolve_and_record(
            log, registry, "EV-MIS", "EP-SYNTH-001", TS),
        "hash mismatch must be refused")
    history = evidence.verification_history(log.read_all(), "EV-MIS")
    check(len(history) == 1 and history[0]["result"] == "REJECTED",
          "the rejection is persisted")
    check(history[0].get("observed_sha256") == _fixture_sha256(),
          "the observed hash is persisted in the structured field")
    check("hash mismatch" in history[0]["note"],
          "the rejection reason is persisted")


# ------------------------------------------------------- rev5 regressions
# Audit EVP/1-20261206-117-REPLY: F-17 (two paths), F-18 (one path),
# and the F-16 wording/implementation mismatch.


def _outside_dir():
    """A scratch directory OUTSIDE the allowed root, on the same
    filesystem as the test tree (hardlinks and renames need one
    filesystem). Prefers /tmp; falls back to a sibling of the phase_a
    directory. The caller removes it afterwards."""
    test_device = os.stat(TMP_ROOT).st_dev
    candidates = [
        os.path.join(os.sep + "tmp", "phase_a_outside_rev5"),
        os.path.join(os.path.dirname(PHASE_A_DIR), "phase_a_outside_rev5"),
    ]
    for candidate in candidates:
        parent = os.path.dirname(candidate)
        if os.path.isdir(parent) and os.stat(parent).st_dev == test_device:
            os.makedirs(candidate, exist_ok=True)
            return candidate
    raise AssertionError("no same-device scratch directory outside the root")


def test_f17_external_hardlink_alias_refused():
    """Audit F-17 path (a) (rev5): a hardlink planted OUTSIDE the
    root gives a store file a second name beyond the isolation
    boundary. While the alias exists, append and verify are refused
    and nothing is written through the alias; once it is removed the
    store works again."""
    log = fresh_log("r5_f17_alias")
    log.append(header())
    outside = _outside_dir()
    alias = os.path.join(outside, "log_alias.jsonl")
    try:
        os.link(log.path, alias)
        with open(alias, "rb") as fh:
            alias_before = fh.read()
        expect_fail_closed(lambda: log.append(sample_action()),
                           "append with an external alias present refused")
        expect_fail_closed(log.verify,
                           "verify with an external alias present refused")
        with open(alias, "rb") as fh:
            check(fh.read() == alias_before,
                  "the outside alias sees no change: nothing was written")
    finally:
        if os.path.lexists(alias):
            os.unlink(alias)
        shutil.rmtree(outside, ignore_errors=True)
    check(log.verify() is True, "log verifies after the alias is removed")
    log.append(sample_action())
    check(len(log.read_all()) == 2, "appending works again after removal")


def test_f17_directory_moved_outside_no_writes():
    """Audit F-17 path (b) (rev5; restructured in rev6 on the
    auditor's correction): the pinned directory is moved OUTSIDE the
    allowed root before the call, in a state where NO lock file
    exists yet. The rev5 form of this test appended a header before
    the move, which had already created the lock file -- so it could
    not detect the original rev4 defect (rev4 took the lock, i.e.
    created the lock file through the pinned fd outside the root,
    before asserting identity). This form constructs the store and
    moves the directory without any prior append or verify: only
    the log file exists. Rev5 asserts identity first, so verify and
    append are refused BEFORE any file is created in the moved
    directory. (The rev4 swap test moved the directory only within
    the root and so never exercised this path.)"""
    directory = os.path.join(TMP_ROOT, "r5_f17_moved")
    os.makedirs(directory, exist_ok=True)
    log = AppendOnlyLog(os.path.join(directory, "log.jsonl"))
    check(set(os.listdir(directory)) == {"log.jsonl"},
          "before the move only the log file exists: no lock file "
          "and no checkpoint -- the state the audit reproduced from")
    outside = _outside_dir()
    moved = os.path.join(outside, "moved_store")
    os.rename(directory, moved)
    try:
        names_before = set(os.listdir(moved))
        expect_fail_closed(log.verify,
                           "verify with the directory outside is refused")
        expect_fail_closed(lambda: log.append(sample_action()),
                           "append with the directory outside is refused")
        check(set(os.listdir(moved)) == names_before,
              "no file (lock or otherwise) was created in the moved "
              "directory before the refusals")
        check("log.jsonl.lock" not in set(os.listdir(moved)),
              "in particular, no lock file was created in the moved "
              "directory")
    finally:
        os.rename(moved, directory)
        shutil.rmtree(outside, ignore_errors=True)
    check(log.verify() is True, "log verifies after the directory is back")
    check(len(log.read_all()) == 0, "no record was written while moved")


def test_f18_internal_verified_capability():
    """Audit F-18 (rev5): the five specified forgery cases for an
    internal VERIFIED event. (1) The public recording function
    refuses it. (2) A hand-built record appended directly is
    refused. (3) A record built with the public record builder and
    injected directly is refused. (4) The genuine resolution path
    succeeds. (5) Read-back confirms the event as internal."""
    log = fresh_log("r5_f18_capability")
    log.append(header())
    log.append(ev_ref("EV-CAP", FIXTURE_EVIDENCE, "fixture-1",
                      _fixture_sha256()))
    sha = _fixture_sha256()
    # (1) Public recording function.
    expect_fail_closed(
        lambda: evidence.record_verification(
            log, "EP-SYNTH-001", TS, "EV-CAP", "VERIFIED", TS,
            verification_origin="INTERNAL_RESOLUTION", observed_sha256=sha),
        "record_verification cannot mint an internal VERIFIED")
    # (2) Hand-built record, appended directly.
    hand_built = {
        "record_kind": "EVIDENCE_VERIFICATION",
        "schema_version": "PHASE-A-RECORD/0.5",
        "episode_ref": "EP-SYNTH-001",
        "recorded_at_utc": TS,
        "payload": {
            "evidence_ref_id": "EV-CAP",
            "result": "VERIFIED",
            "verified_at_utc": TS,
            "verification_origin": "INTERNAL_RESOLUTION",
            "observed_sha256": sha,
        },
    }
    expect_fail_closed(lambda: log.append(hand_built),
                       "a hand-built internal VERIFIED appended "
                       "directly is refused")
    # (3) Record-builder output, injected directly.
    built = records.evidence_verification(
        "EP-SYNTH-001", TS, "EV-CAP", "VERIFIED", TS,
        verification_origin="INTERNAL_RESOLUTION", observed_sha256=sha)
    expect_fail_closed(lambda: log.append(built),
                       "a builder-made internal VERIFIED injected "
                       "directly is refused")
    check(len(log.read_all()) == 2, "no forged event was written")
    # (4) The genuine resolution path succeeds.
    registry = evidence.build_registry(log.read_all())
    resolved = evidence.resolve_and_record(
        log, registry, "EV-CAP", "EP-SYNTH-001", TS)
    check(resolved["verified"] is True, "genuine resolution verifies")
    # (5) Read-back confirms the event as an internal resolution.
    history = evidence.verification_history(log.read_all(), "EV-CAP")
    check(len(history) == 1 and history[0]["result"] == "VERIFIED"
          and history[0]["verification_origin"] == "INTERNAL_RESOLUTION",
          "the recorded event reads back as an internal verification")
    check(log.verify() is True, "log verifies after the capability checks")


def test_f16_registry_immutability_strict():
    """Audit F-16 finishing (rev5): rev4's report claimed the registry
    refuses every mutation, but in-place union assignment and
    attribute rewriting still went through. Both are refused now,
    and the registry still resolves afterwards."""
    log = fresh_log("r5_f16_strict")
    log.append(ev_ref("EV-STRICT", FIXTURE_EVIDENCE, "fixture-1",
                      _fixture_sha256()))
    registry = evidence.build_registry(log.read_all())
    digest_before = registry.records_digest
    # In-place union assignment (dict.__ior__ bypasses update()).
    expect_fail_closed(lambda: registry.__ior__({"EV-X": {}}),
                       "in-place union assignment is refused")

    def _rewrite_digest():
        registry.records_digest = "0" * 64

    expect_fail_closed(_rewrite_digest,
                       "rewriting the provenance digest is refused")

    def _add_attribute():
        registry.injected_attribute = True

    expect_fail_closed(_add_attribute,
                       "adding an attribute after build is refused")
    check(registry.records_digest == digest_before,
          "the provenance digest is unchanged after the attempts")
    check("EV-X" not in registry, "no entry was added by the attempts")
    check(not hasattr(registry, "injected_attribute"),
          "no attribute was added by the attempts")
    resolved = evidence.resolve(registry, "EV-STRICT", log)
    check(resolved["verified"] is True,
          "the registry still resolves after the refused mutations")


# ------------------------------------------------------- rev6 regressions
# Audit EVP/1-20261206-119-REPLY: F-18 (the capability token was
# bypassed twice), F-17 (races and the constructor path; the POSIX
# correction about parent directories), and the threat-model
# statement both findings require.


def test_f17_parent_directory_premises_enforced():
    """Audit F-17 (rev6): the parent-directory premises are stated
    and enforced. Construction under a world-writable parent, or
    under a parent owned by another user, is refused; a premise
    loosened AFTER construction refuses the next append and verify;
    restoring the premise restores operation."""
    base = os.path.join(TMP_ROOT, "r6_f17_prem")
    store_dir = os.path.join(base, "store")
    os.makedirs(store_dir, exist_ok=True)
    original_mode = os.stat(base).st_mode
    # World-writable parent: anyone could rename the store directory.
    os.chmod(base, 0o777)
    try:
        expect_fail_closed(
            lambda: AppendOnlyLog(os.path.join(store_dir, "log.jsonl")),
            "construction under a world-writable parent is refused")
    finally:
        os.chmod(base, original_mode)
    # Parent owned by another user: its owner could rename or
    # replace the store directory even with tight mode bits -- the
    # POSIX point the audit corrected in rev5's report. This
    # container cannot chown a lab directory to another uid (the
    # overlay's user namespace does not map it), so the case is
    # exercised by presenting a different effective uid to the
    # premise check -- exactly the quantity the check compares
    # against the owner's uid.
    original_geteuid = os.geteuid
    os.geteuid = lambda: 65534
    try:
        expect_fail_closed(
            lambda: AppendOnlyLog(os.path.join(store_dir, "log.jsonl")),
            "construction under a parent owned by another user is "
            "refused")
    finally:
        os.geteuid = original_geteuid
    # A sound parent constructs and operates normally...
    log = AppendOnlyLog(os.path.join(store_dir, "log.jsonl"))
    log.append(header())
    check(log.verify() is True, "log operates under a sound parent")
    # ...and loosening the premise afterwards refuses at use time.
    os.chmod(base, 0o777)
    try:
        expect_fail_closed(lambda: log.append(sample_action()),
                           "append after the parent is loosened is refused")
        expect_fail_closed(log.verify,
                           "verify after the parent is loosened is refused")
    finally:
        os.chmod(base, original_mode)
    check(log.verify() is True,
          "log verifies again once the premise is restored")
    check(len(log.read_all()) == 1, "nothing was written while loosened")


def test_f17_constructor_move_during_init_refused():
    """Audit F-17 (rev6): the directory is moved outside the root
    DURING initial-log creation, in both windows around the creation
    (after the existence stat; after the creation itself), using
    timing doubles in the style of the rev3 rollback tests. Rev5
    asserted identity in append / verify but the constructor's
    creation path had no identity assertion around it. Rev6 asserts
    identity immediately before and after the creation, and removes
    the just-created file when the post-creation assertion fails:
    in both windows construction is refused and the moved directory
    is left without the store's log."""
    outside = _outside_dir()
    # Window 1: the move lands right after the existence stat.
    directory1 = os.path.join(TMP_ROOT, "r6_f17_ctor_stat")
    os.makedirs(directory1, exist_ok=True)
    moved1 = os.path.join(outside, "ctor_stat_moved")
    state1 = {"moved": False}
    original_stat = PinnedDirectory.stat

    def stat_double(self, name):
        result = original_stat(self, name)
        if name == "log.jsonl" and result is None and not state1["moved"]:
            state1["moved"] = True
            os.rename(directory1, moved1)
        return result

    PinnedDirectory.stat = stat_double
    try:
        expect_fail_closed(
            lambda: AppendOnlyLog(os.path.join(directory1, "log.jsonl")),
            "construction is refused when the directory moves after "
            "the existence stat")
    finally:
        PinnedDirectory.stat = original_stat
    check(state1["moved"] is True, "the stat-window move was exercised")
    check(os.listdir(moved1) == [],
          "no file was created in the directory moved after the stat")
    # Window 2: the move lands right after the creation itself.
    directory2 = os.path.join(TMP_ROOT, "r6_f17_ctor_create")
    os.makedirs(directory2, exist_ok=True)
    moved2 = os.path.join(outside, "ctor_create_moved")
    state2 = {"moved": False}
    original_open = PinnedDirectory.open_file

    def open_double(self, name, flags):
        fd = original_open(self, name, flags)
        if name == "log.jsonl" and (flags & os.O_CREAT) and not state2["moved"]:
            state2["moved"] = True
            os.rename(directory2, moved2)
        return fd

    PinnedDirectory.open_file = open_double
    try:
        expect_fail_closed(
            lambda: AppendOnlyLog(os.path.join(directory2, "log.jsonl")),
            "construction is refused when the directory moves right "
            "after the creation")
    finally:
        PinnedDirectory.open_file = original_open
    check(state2["moved"] is True, "the create-window move was exercised")
    check(os.listdir(moved2) == [],
          "the just-created log was removed from the moved directory "
          "before the refusal")
    shutil.rmtree(outside, ignore_errors=True)


def test_f17_alias_planted_mid_append_quarantined():
    """Audit F-17 (rev6): an external alias planted BETWEEN the
    pre-append link-count check and the write (a timing double on
    the check itself creates the alias right after it passes) was
    written through in rev5. Rev6 re-checks the link counts after
    the write: the append is reported as refused and the log is
    quarantined as indeterminate, so no later operation proceeds as
    if isolation had held. (The record WAS written through the
    alias before detection -- the test asserts that exposure fact
    honestly; the guarantee is immediate detection and stop, not
    retroactive prevention.)"""
    log = fresh_log("r6_f17_alias_race")
    log.append(header())
    outside = _outside_dir()
    alias = os.path.join(outside, "mid_append_alias.jsonl")
    original_check = AppendOnlyLog._check_link_counts

    def check_double(self):
        original_check(self)
        if not os.path.lexists(alias):
            os.link(self.path, alias)

    AppendOnlyLog._check_link_counts = check_double
    try:
        expect_fail_closed(
            lambda: log.append(sample_action()),
            "an append that gains an alias mid-operation is refused")
    finally:
        AppendOnlyLog._check_link_counts = original_check
    try:
        with open(alias, "r", encoding="utf-8") as fh:
            check(len(fh.readlines()) == 2,
                  "the exposure fact: the record was written through "
                  "the alias before detection")
    finally:
        if os.path.lexists(alias):
            os.unlink(alias)
        shutil.rmtree(outside, ignore_errors=True)
    status = log.quarantine_status()
    check(status is not None and status["quarantined"] is True,
          "the log is quarantined after the mid-append alias")
    expect_fail_closed(lambda: log.append(sample_action()),
                       "a quarantined log refuses further appends")
    expect_fail_closed(log.verify,
                       "a quarantined log refuses verify")


def test_f18_resolution_receipt_binding():
    """Audit F-18 (rev6): the two bypasses of rev5's capability
    token, and the receipt binding that replaces it. (1) The
    evidence layer's internal helper, called directly, refuses to
    carry an internal VERIFIED (in rev5 it attached the token
    automatically). (2) The token itself no longer exists, and
    append() takes no capability argument. (3) A genuine event
    carries a resolution receipt and reads back. (4) Replaying the
    genuine event is refused: its receipt was minted for an earlier
    log state. (5) A tampered copy (different verification time,
    genuine receipt) is refused. (6) A receipt correctly computed
    for the CURRENT state still cannot record a verification whose
    target no longer matches its registration: the store
    re-measures the target at append time. (7) The genuine event
    transplanted to a different log position is refused at
    read-back."""
    log = fresh_log("r6_f18_receipt")
    log.append(header())
    target = os.path.join(TMP_ROOT, "r6_f18_receipt", "target.bin")
    with open(target, "wb") as fh:
        fh.write(b"synthetic receipt target v1\n")
    with open(target, "rb") as fh:
        target_sha = hashlib.sha256(fh.read()).hexdigest()
    log.append(ev_ref("EV-RC", target, "target-1", target_sha))
    # (1) The internal helper called directly (the rev5 bypass).
    expect_fail_closed(
        lambda: evidence._append_verification_event(
            log, "EP-SYNTH-001", TS, "EV-RC", "VERIFIED", TS,
            "INTERNAL_RESOLUTION", observed_sha256=target_sha),
        "the internal helper refuses to carry an internal VERIFIED")
    # (2) The capability token is gone; append takes no capability.
    check(not hasattr(schema, "_INTERNAL_RESOLUTION_CAPABILITY"),
          "the rev5 capability token no longer exists")
    forged = records.evidence_verification(
        "EP-SYNTH-001", TS, "EV-RC", "VERIFIED", TS,
        verification_origin="INTERNAL_RESOLUTION",
        observed_sha256=target_sha)
    try:
        log.append(forged, _verification_capability=object())
    except TypeError:
        pass
    else:
        raise AssertionError(
            "append must not accept a capability argument anymore")
    expect_fail_closed(lambda: log.append(forged),
                       "a forged internal VERIFIED without a receipt "
                       "is refused")
    check(len(log.read_all()) == 2, "no forged event was written")
    # (3) The genuine resolution path mints an event with a receipt.
    registry = evidence.build_registry(log.read_all())
    resolved = evidence.resolve_and_record(
        log, registry, "EV-RC", "EP-SYNTH-001", TS)
    check(resolved["verified"] is True, "genuine resolution verifies")
    stored = log.read_all()[-1]
    check(stored["payload"].get("resolution_receipt") is not None,
          "the genuine event carries its resolution receipt")
    history = evidence.verification_history(log.read_all(), "EV-RC")
    check(len(history) == 1 and history[0]["result"] == "VERIFIED",
          "the genuine event reads back as history")
    # (4) Replay of the genuine event: receipt minted for an earlier
    # state no longer recomputes.
    replay = {key: stored[key] for key in
              ("record_kind", "schema_version", "episode_ref",
               "recorded_at_utc", "payload")}
    expect_fail_closed(lambda: log.append(replay),
                       "replaying a genuine internal VERIFIED is refused")
    # (5) Tampered copy: a different verification time under the
    # genuine receipt.
    tampered = copy.deepcopy(replay)
    tampered["payload"] = dict(tampered["payload"])
    tampered["payload"]["verified_at_utc"] = "2026-12-05T01:00:00Z"
    expect_fail_closed(lambda: log.append(tampered),
                       "a tampered event under a genuine receipt is "
                       "refused")
    # (6) The target changes after registration: even a receipt
    # correctly computed for the current log state cannot record
    # the verification, because the store re-measures the target at
    # append time and it no longer matches its registration.
    with open(target, "wb") as fh:
        fh.write(b"synthetic receipt target v2 -- changed\n")
    stale = records.evidence_verification(
        "EP-SYNTH-001", TS, "EV-RC", "VERIFIED", TS,
        verification_origin="INTERNAL_RESOLUTION",
        observed_sha256=target_sha)
    stale["payload"]["resolution_receipt"] = schema.resolution_receipt(
        stale, log.read_all())
    expect_fail_closed(lambda: log.append(stale),
                       "a receipt cannot record a verification whose "
                       "target no longer matches its registration")
    with open(target, "wb") as fh:
        fh.write(b"synthetic receipt target v1\n")
    # (7) Read-back: the genuine event transplanted after a later
    # record (a different preceding state) is refused as history.
    log.append(sample_action())
    records_now = log.read_all()
    genuine = records_now[2]
    transplanted = [records_now[0], records_now[1], records_now[3],
                    dict(genuine, seq=5)]
    expect_fail_closed(
        lambda: evidence.verification_history(transplanted, "EV-RC"),
        "a genuine event transplanted to another log position is "
        "refused at read-back")
    check(log.verify() is True, "log verifies after the receipt checks")


# ------------------------------------------------------- rev7 regressions
# Audit EVP/1-20261206-121-REPLY: F-17 (POSIX ACL invisible to the
# mode-bit premise; the stale group-holder cache; the shell-based
# trust classification wider than the report), F-18 (the threat
# model's self-contradiction about in-process helpers -- fixed as
# the auditor's recommended case A), and the schema-version /
# old-record compatibility policy.


def _set_extended_acl(path, uid=65534):
    """Set a real extended POSIX ACL granting rwx to ``uid``.

    Writes the system.posix_acl_access xattr in the kernel's
    binary format: version 2, then (tag, perm, id) entries --
    USER_OBJ, a named USER (this is what makes the ACL extended),
    GROUP_OBJ, MASK, OTHER. Raises OSError where the filesystem
    cannot hold ACLs.
    """
    entries = [
        (0x01, 7, 0xFFFFFFFF),   # USER_OBJ
        (0x02, 7, uid),          # USER (named) -- the extended entry
        (0x04, 7, 0xFFFFFFFF),   # GROUP_OBJ
        (0x10, 7, 0xFFFFFFFF),   # MASK
        (0x20, 0, 0xFFFFFFFF),   # OTHER
    ]
    blob = struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", tag, perm, ident)
        for tag, perm, ident in entries)
    os.setxattr(path, "system.posix_acl_access", blob)


def test_f17_extended_acl_parent_refused():
    """Audit F-17 (rev7): the rev6 premise checked owner, mode bits
    and group membership only, so an ACL granting write+execute on
    a parent to another uid passed it -- and that uid can rename
    the store's directory. Rev7 refuses any directory carrying an
    extended POSIX ACL outright (the auditor's recommended
    approach; no ACL parser). This test sets a REAL extended ACL
    granting rwx to uid 65534 on the parent (and then on the store
    directory itself) through the ACL xattr; if the environment
    cannot set ACLs, it falls back to the replaceable detection
    function and says so in the test name's comment -- the premise
    reads ACL state only through isolation._extended_acl_present.
    """
    base = os.path.join(TMP_ROOT, "r7_f17_acl")
    store_dir = os.path.join(base, "store")
    os.makedirs(store_dir, exist_ok=True)
    check(isolation._extended_acl_present(base) is False,
          "the parent starts without an extended ACL")
    real_acl = True
    try:
        _set_extended_acl(base)
    except OSError:
        real_acl = False
    if real_acl:
        check(isolation._extended_acl_present(base) is True,
              "the planted extended ACL is detected")
        expect_fail_closed(
            lambda: AppendOnlyLog(os.path.join(store_dir, "log.jsonl")),
            "construction under a parent carrying an extended ACL "
            "is refused, however tight its mode bits are")
        os.removexattr(base, "system.posix_acl_access")
        check(isolation._extended_acl_present(base) is False,
              "the ACL is gone after removal")
    else:
        # Synthetic fallback (ACL cannot be set in this
        # environment): drive the same refusal through the
        # replaceable detection point.
        original = isolation._extended_acl_present
        target = os.path.realpath(base)
        isolation._extended_acl_present = (
            lambda p: os.path.realpath(p) == target)
        try:
            expect_fail_closed(
                lambda: AppendOnlyLog(
                    os.path.join(store_dir, "log.jsonl")),
                "construction under a parent reported as carrying "
                "an extended ACL is refused")
        finally:
            isolation._extended_acl_present = original
    # A sound parent constructs and operates normally...
    log = AppendOnlyLog(os.path.join(store_dir, "log.jsonl"))
    log.append(header())
    check(log.verify() is True, "log operates under a sound parent")
    # ...and an extended ACL appearing on the store directory
    # itself refuses the next construction and use.
    if real_acl:
        _set_extended_acl(store_dir)
        try:
            expect_fail_closed(
                lambda: AppendOnlyLog(
                    os.path.join(store_dir, "other.jsonl")),
                "construction in a store directory carrying an "
                "extended ACL is refused")
            expect_fail_closed(
                lambda: log.append(sample_action()),
                "append is refused once the store directory carries "
                "an extended ACL")
        finally:
            os.removexattr(store_dir, "system.posix_acl_access")
        check(log.verify() is True,
              "log verifies again once the ACL is removed")


def _set_default_acl(path):
    """Set a real DEFAULT extended POSIX ACL on a directory.

    Writes the system.posix_acl_default xattr in the kernel's
    binary format: version 2, then (tag, perm, id) entries --
    USER_OBJ, GROUP_OBJ, OTHER (the base entries a default ACL
    requires). Raises OSError where the filesystem cannot hold
    ACLs.
    """
    entries = [
        (0x01, 7, 0xFFFFFFFF),   # USER_OBJ
        (0x04, 7, 0xFFFFFFFF),   # GROUP_OBJ
        (0x20, 0, 0xFFFFFFFF),   # OTHER
    ]
    blob = struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", tag, perm, ident)
        for tag, perm, ident in entries)
    os.setxattr(path, "system.posix_acl_default", blob)


def test_f17_default_acl_parent_refused():
    """Audit F-17 strengthening (rev8; the auditor's section 6-4
    recommendation): rev7's automated ACL test exercised only the
    ACCESS ACL (system.posix_acl_access). The detection point
    reads the DEFAULT ACL xattr (system.posix_acl_default) too --
    a default ACL on a parent propagates grants to everything
    created under it -- and this test pins that path: a directory
    carrying ONLY a default ACL (no access ACL) is detected and
    refused, and operates normally once the default ACL is
    removed. If the environment cannot set ACLs, the test falls
    back to the replaceable detection function, as the access-ACL
    test does."""
    base = os.path.join(TMP_ROOT, "r8_f17_default_acl")
    store_dir = os.path.join(base, "store")
    os.makedirs(store_dir, exist_ok=True)
    check(isolation._extended_acl_present(base) is False,
          "the parent starts without any extended ACL")
    real_acl = True
    try:
        _set_default_acl(base)
    except OSError:
        real_acl = False
    if real_acl:
        # Only the default ACL is present: the access ACL xattr
        # stays absent, so detection must come from the default
        # branch.
        try:
            os.getxattr(base, "system.posix_acl_access")
            raise AssertionError(
                "the access ACL unexpectedly exists in this test")
        except OSError:
            pass  # absent, as intended: detection is via the default ACL
        check(isolation._extended_acl_present(base) is True,
              "a default ACL alone is detected as an extended ACL")
        expect_fail_closed(
            lambda: AppendOnlyLog(os.path.join(store_dir, "log.jsonl")),
            "construction under a parent carrying a default ACL "
            "is refused")
        os.removexattr(base, "system.posix_acl_default")
        check(isolation._extended_acl_present(base) is False,
              "the default ACL is gone after removal")
    else:
        original = isolation._extended_acl_present
        target = os.path.realpath(base)
        isolation._extended_acl_present = (
            lambda p: os.path.realpath(p) == target)
        try:
            expect_fail_closed(
                lambda: AppendOnlyLog(
                    os.path.join(store_dir, "log.jsonl")),
                "construction under a parent reported as carrying "
                "an extended (default) ACL is refused")
        finally:
            isolation._extended_acl_present = original
    log = AppendOnlyLog(os.path.join(store_dir, "log.jsonl"))
    log.append(header())
    check(log.verify() is True,
          "log operates once no extended ACL is present")


class _FakePwEntry:
    def __init__(self, name, gid, shell):
        self.pw_name = name
        self.pw_gid = gid
        self.pw_shell = shell


def test_f17_group_writers_refreshed_and_allowlist():
    """Audit F-17 (rev7): two defects in the group-holder lookup.
    (1) Rev6 cached the result per gid with no invalidation, so an
    account added to the group after the first check was invisible
    to the use-time re-check: rev7 re-reads the account databases
    on every call, which this test proves by changing the
    (substituted) databases between calls. (2) Rev6 trusted every
    non-login account by shell heuristic, wider than its report
    described: rev7 trusts only the explicit allowlist
    TRUSTED_SYSTEM_ACCOUNTS, so a non-login account outside the
    list counts as a writer, and an allowlisted one does not.
    The account databases are substituted at the isolation
    module's own references and restored afterwards; no system
    account is created or modified."""
    state = {
        "members": [],
        "entries": [_FakePwEntry("root", 0, "/bin/bash")],
    }

    class _FakeGrpModule:
        @staticmethod
        def getgrgid(gid):
            class _Group:
                gr_mem = list(state["members"])
            return _Group()

    class _FakePwdModule:
        @staticmethod
        def getpwall():
            return list(state["entries"])

        @staticmethod
        def getpwuid(uid):
            return _FakePwEntry("root", 0, "/bin/bash")

    saved_pwd, saved_grp = isolation.pwd, isolation.grp
    isolation.pwd = _FakePwdModule
    isolation.grp = _FakeGrpModule
    try:
        gid = 4242
        check(isolation._other_group_writers(gid, "root") == frozenset(),
              "no other writers while the group is unheld")
        # An account joins the group AFTER the first check: the
        # next check must see it (rev6's cache returned the stale
        # empty set here).
        state["entries"].append(_FakePwEntry("mallory", gid, "/bin/bash"))
        check(isolation._other_group_writers(gid, "root")
              == frozenset({"mallory"}),
              "the re-check sees an account added after the first "
              "check (no stale cache)")
        # A non-login account NOT on the allowlist counts as a
        # writer now: the shell heuristic is abolished.
        state["entries"].append(
            _FakePwEntry("daemonx", gid, "/usr/sbin/nologin"))
        writers = isolation._other_group_writers(gid, "root")
        check("daemonx" in writers,
              "a non-login account outside the allowlist counts as "
              "a writer")
        # An allowlisted system account does not count.
        state["entries"].append(
            _FakePwEntry("_apt", gid, "/usr/sbin/nologin"))
        writers = isolation._other_group_writers(gid, "root")
        check("_apt" not in writers,
              "an allowlisted system account does not count as a "
              "writer")
        check(set(isolation.TRUSTED_SYSTEM_ACCOUNTS)
              == {"_apt", "dhcpcd", "nobody", "sync"},
              "the trusted system accounts are exactly the explicit "
              "allowlist")
        # Listed membership (gr_mem) is re-read freshly too.
        state["members"].append("listedmallory")
        check("listedmallory" in isolation._other_group_writers(gid, "root"),
              "listed group members are counted, freshly read")
    finally:
        isolation.pwd = saved_pwd
        isolation.grp = saved_grp


def test_f18_direct_mint_case_a_boundary():
    """Audit F-18 (rev7): the trust boundary is fixed as the
    auditor's recommended case A. In-process code -- including the
    internal minting helper -- is inside the trusted computing
    base, so a DIRECT call to _mint_internal_verified is not
    refused for its path. The F-18 guarantee is the store's: an
    internal VERIFIED is recorded only when its claim is true of
    the actual target at append time, because append recomputes
    the receipt and re-measures the target. This test pins that
    definition: a direct mint with the true measured hash is
    recorded and reads back; a direct mint claiming a hash the
    target does not have is refused; a direct mint after the
    target changed is refused."""
    log = fresh_log("r7_f18_case_a")
    log.append(header())
    target = os.path.join(TMP_ROOT, "r7_f18_case_a", "target.bin")
    with open(target, "wb") as fh:
        fh.write(b"synthetic case-a target v1\n")
    with open(target, "rb") as fh:
        target_sha = hashlib.sha256(fh.read()).hexdigest()
    log.append(ev_ref("EV-CASEA", target, "target-1", target_sha))
    # Direct mint, true claim: recorded under case A.
    evidence._mint_internal_verified(
        log, "EP-SYNTH-001", TS, "EV-CASEA", target_sha)
    history = evidence.verification_history(log.read_all(), "EV-CASEA")
    check(len(history) == 1 and history[0]["result"] == "VERIFIED"
          and history[0]["verification_origin"] == "INTERNAL_RESOLUTION",
          "a direct mint whose claim is true is recorded and reads "
          "back (in-process helpers are inside the trust boundary)")
    # Direct mint, false claim: the store re-measures and refuses.
    expect_fail_closed(
        lambda: evidence._mint_internal_verified(
            log, "EP-SYNTH-001", TS, "EV-CASEA", "0" * 64),
        "a direct mint claiming a hash the target does not have "
        "is refused at append time")
    # The target changes after registration: the previously true
    # hash no longer mints anything.
    with open(target, "wb") as fh:
        fh.write(b"synthetic case-a target v2 -- changed\n")
    expect_fail_closed(
        lambda: evidence._mint_internal_verified(
            log, "EP-SYNTH-001", TS, "EV-CASEA", target_sha),
        "a direct mint after the target changed is refused: the "
        "store re-measures the target at append time")
    with open(target, "wb") as fh:
        fh.write(b"synthetic case-a target v1\n")
    check(len(evidence.verification_history(log.read_all(), "EV-CASEA")) == 1,
          "only the true event was recorded")
    check(log.verify() is True, "log verifies after the case-A checks")


def test_schema_version_05_old_records_refused():
    """Schema compatibility (rev7): the record schema is
    PHASE-A-RECORD/0.5. The bump records the one acceptance change
    rev6 introduced under 0.4 -- the resolution receipt became
    conditionally mandatory for internal VERIFIED events, so old
    internal VERIFIED records without one are refused at
    read-back. Policy for old records: no real data exists (every
    0.4 log is a test-era artifact of this lab), so 0.4 records
    are not migrated and never mixed into a 0.5 log: a record
    carrying the old version string is refused outright, and a log
    lives under exactly one schema version."""
    check(schema.RECORD_SCHEMA_VERSION == "PHASE-A-RECORD/0.5",
          "the record schema version is PHASE-A-RECORD/0.5")
    log = fresh_log("r7_schema05")
    stored = log.append(header())
    check(stored["schema_version"] == "PHASE-A-RECORD/0.5",
          "new records carry schema version 0.5")
    check(stored["payload"]["record_schema_version"]
          == "PHASE-A-RECORD/0.5",
          "the episode header records schema version 0.5")
    old = header()
    old["schema_version"] = "PHASE-A-RECORD/0.4"
    expect_fail_closed(lambda: log.append(old),
                       "a record written under schema 0.4 is refused "
                       "under 0.5: versions are never mixed in a log")
    check(len(log.read_all()) == 1,
          "the old-version record was not written")
    check(log.verify() is True, "the 0.5 log verifies")


def _rewrite_log_with_schema_version(src_dir, dst_dir, version,
                                     keep_first_current=False):
    """Copy a store-written log into ``dst_dir`` under ``version``.

    Every record's schema_version (and an episode header's declared
    record_schema_version) is rewritten to ``version`` -- except,
    with keep_first_current, the first record, which stays at the
    current version so the copy MIXES versions -- and the hash
    chain and the external checkpoint are recomputed to match, so
    the copy is a well-formed log of its (old or mixed) version:
    chain and checkpoint agree with the records exactly as the
    auditor's F-19 reproduction arranged.
    """
    with open(os.path.join(src_dir, "log.jsonl"),
              "r", encoding="utf-8") as fh:
        records = [json.loads(line) for line in fh if line.strip()]
    os.makedirs(dst_dir, exist_ok=True)
    prev_hash = GENESIS_HASH
    rewritten = []
    for index, record in enumerate(records):
        record = copy.deepcopy(record)
        if not (keep_first_current and index == 0):
            record["schema_version"] = version
            if record["record_kind"] == "EPISODE_HEADER":
                record["payload"]["record_schema_version"] = version
        record["prev_hash"] = prev_hash
        body = {k: v for k, v in record.items() if k != "record_hash"}
        record["record_hash"] = _record_hash(body, prev_hash)
        prev_hash = record["record_hash"]
        rewritten.append(record)
    with open(os.path.join(dst_dir, "log.jsonl"),
              "w", encoding="utf-8") as fh:
        for record in rewritten:
            fh.write(canonical_json(record) + "\n")
    checkpoint = {
        "format": CHECKPOINT_FORMAT,
        "record_count": len(rewritten),
        "last_record_hash": prev_hash,
    }
    with open(os.path.join(dst_dir, "log.jsonl.checkpoint.json"),
              "w", encoding="utf-8") as fh:
        fh.write(canonical_json(checkpoint) + "\n")


def test_f19_existing_log_schema_version_enforced():
    """Audit F-19 (rev8; EVP/1-20261206-122-REPLY): rev7 checked
    the schema version only of a record being APPENDED. The
    records already in a log were read, verified and extended
    unchecked, so a log rewritten to the old 0.4 version -- version
    fields rewritten, hash chain and checkpoint recomputed, as the
    auditor reproduced -- verified as sound and accepted a 0.5
    record on top, mixing versions despite the policy that 0.4 is
    neither migrated nor mixed. Rev8 validates the version of
    every existing record at read time, so this test requires, for
    a well-formed 0.4 log: read_all refuses it, verify() refuses
    it, appending a valid 0.5 record refuses, and the refusals
    leave the log and checkpoint bytes untouched. A mixed-version
    log (first record current, the rest 0.4, chain and checkpoint
    again consistent) is refused the same way. This is a different
    target from schema_version_05_old_records_refused above, which
    refuses a single old-version record OFFERED for append; both
    tests are kept."""
    src_dir = os.path.join(TMP_ROOT, "r8_f19_src")
    src = fresh_log("r8_f19_src")
    src.append(header())
    src.append(sample_action())
    check(src.verify() is True, "the genuine 0.5 log verifies")

    old_dir = os.path.join(TMP_ROOT, "r8_f19_old")
    _rewrite_log_with_schema_version(src_dir, old_dir, "PHASE-A-RECORD/0.4")
    old_log_path = os.path.join(old_dir, "log.jsonl")
    old_checkpoint_path = old_log_path + ".checkpoint.json"
    with open(old_log_path, "rb") as fh:
        log_bytes_before = fh.read()
    with open(old_checkpoint_path, "rb") as fh:
        checkpoint_bytes_before = fh.read()
    old_log = AppendOnlyLog(old_log_path)
    expect_fail_closed(old_log.read_all,
                       "reading a well-formed 0.4 log is refused: "
                       "its records' schema version is checked")
    expect_fail_closed(old_log.verify,
                       "verify() does not accept a 0.4 log, however "
                       "consistent its chain and checkpoint are")
    expect_fail_closed(lambda: old_log.append(sample_action()),
                       "appending a 0.5 record to a 0.4 log is "
                       "refused (no version mixing)")
    with open(old_log_path, "rb") as fh:
        check(fh.read() == log_bytes_before,
              "the refused operations left the log bytes untouched")
    with open(old_checkpoint_path, "rb") as fh:
        check(fh.read() == checkpoint_bytes_before,
              "the refused operations left the checkpoint bytes "
              "untouched")

    mixed_dir = os.path.join(TMP_ROOT, "r8_f19_mixed")
    _rewrite_log_with_schema_version(
        src_dir, mixed_dir, "PHASE-A-RECORD/0.4", keep_first_current=True)
    mixed_log = AppendOnlyLog(os.path.join(mixed_dir, "log.jsonl"))
    expect_fail_closed(mixed_log.read_all,
                       "reading a mixed-version log is refused")
    expect_fail_closed(mixed_log.verify,
                       "verify() does not accept a mixed-version log")
    expect_fail_closed(lambda: mixed_log.append(sample_action()),
                       "appending to a mixed-version log is refused")
    check(src.verify() is True,
          "the genuine current-version log still verifies")


TESTS = [
    ("episode_header_versions", test_episode_header_versions),
    ("not_evaluated_items", test_not_evaluated_items),
    ("reject_unknown_status", test_reject_unknown_status),
    ("reject_derived_result", test_reject_derived_result),
    ("not_run_episode", test_not_run_episode),
    ("append_only_chain_and_tamper_detection", test_append_only_chain_and_tamper_detection),
    ("prediction_observation_separation", test_prediction_observation_separation),
    ("evidence_resolution_ok", test_evidence_resolution_ok),
    ("evidence_missing_target_fail_closed", test_evidence_missing_target_fail_closed),
    ("evidence_unregistered_fail_closed", test_evidence_unregistered_fail_closed),
    ("evidence_hash_mismatch_fail_closed", test_evidence_hash_mismatch_fail_closed),
    ("resource_observation_raw_only", test_resource_observation_raw_only),
    ("reject_resource_depletion_judgment", test_reject_resource_depletion_judgment),
    ("sequence_monotonic", test_sequence_monotonic),
    ("f09_tail_truncation_detected", test_f09_tail_truncation_detected),
    ("f09_append_to_tampered_log_refused", test_f09_append_to_tampered_log_refused),
    ("f09_checkpoint_loss_detected", test_f09_checkpoint_loss_detected),
    ("f10_evidence_without_hash_never_verified", test_f10_evidence_without_hash_never_verified),
    ("f10_duplicate_evidence_id_refused", test_f10_duplicate_evidence_id_refused),
    ("f10_resolve_verifies_source_log", test_f10_resolve_verifies_source_log),
    ("f11_allowlist_rejections", test_f11_allowlist_rejections),
    ("f13_strict_type_validation", test_f13_strict_type_validation),
    ("f12_section51_record_fields", test_f12_section51_record_fields),
    ("f14_write_isolation", test_f14_write_isolation),
    ("f15_dir_fsync_failure_rolls_back_both", test_f15_dir_fsync_failure_rolls_back_both),
    ("f15_quarantine_when_rollback_fails", test_f15_quarantine_when_rollback_fails),
    ("f16_resolve_provenance_binding", test_f16_resolve_provenance_binding),
    ("f17_tmp_symlink_and_path_collision", test_f17_tmp_symlink_and_path_collision),
    ("f18_evidence_record_fields", test_f18_evidence_record_fields),
    ("f18_verification_history_persisted", test_f18_verification_history_persisted),
    ("f16_registry_mutation_after_build_refused", test_f16_registry_mutation_after_build_refused),
    ("f17_parent_directory_symlink_swap_refused", test_f17_parent_directory_symlink_swap_refused),
    ("f17_hardlink_collision_refused", test_f17_hardlink_collision_refused),
    ("f15_dangling_quarantine_marker_detected", test_f15_dangling_quarantine_marker_detected),
    ("f18_verification_event_semantics", test_f18_verification_event_semantics),
    ("f18_mismatch_rejection_persists_observed_hash", test_f18_mismatch_rejection_persists_observed_hash),
    ("f17_external_hardlink_alias_refused", test_f17_external_hardlink_alias_refused),
    ("f17_directory_moved_outside_no_writes", test_f17_directory_moved_outside_no_writes),
    ("f18_internal_verified_capability", test_f18_internal_verified_capability),
    ("f16_registry_immutability_strict", test_f16_registry_immutability_strict),
    ("f17_parent_directory_premises_enforced", test_f17_parent_directory_premises_enforced),
    ("f17_constructor_move_during_init_refused", test_f17_constructor_move_during_init_refused),
    ("f17_alias_planted_mid_append_quarantined", test_f17_alias_planted_mid_append_quarantined),
    ("f18_resolution_receipt_binding", test_f18_resolution_receipt_binding),
    ("f17_extended_acl_parent_refused", test_f17_extended_acl_parent_refused),
    ("f17_default_acl_parent_refused", test_f17_default_acl_parent_refused),
    ("f17_group_writers_refreshed_and_allowlist", test_f17_group_writers_refreshed_and_allowlist),
    ("f18_direct_mint_case_a_boundary", test_f18_direct_mint_case_a_boundary),
    ("schema_version_05_old_records_refused", test_schema_version_05_old_records_refused),
    ("f19_existing_log_schema_version_enforced", test_f19_existing_log_schema_version_enforced),
]


def main():
    if os.path.isdir(TMP_ROOT):
        shutil.rmtree(TMP_ROOT)
    os.makedirs(TMP_ROOT)
    for name, fn in TESTS:
        run(name, fn)
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    for name, ok, detail in RESULTS:
        line = ("PASS " if ok else "FAIL ") + name
        if detail:
            line += " -- " + detail
        print(line)
    print("SUMMARY: PASS %d / FAIL %d / TOTAL %d" % (passed, failed, len(RESULTS)))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
