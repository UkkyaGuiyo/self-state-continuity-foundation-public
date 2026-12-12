#!/usr/bin/env python3
"""Restart tests for the production-form Phase B monitor
(EVP/1-20261206-146-REPLY revision items 1 and 2).

R1 duplicate prevention: a payload that was appended by a previous
   process instance but whose queue-file rewrite never happened
   (crash between the append and save_pending) is dropped on
   restart via its stable observation_id, never re-registered;
   a genuinely unappended queued payload is appended exactly once,
   before the first fresh record.
R2 restoration across restart: the resource states and the
   heartbeat-sequence baseline are restored through the tail of the
   unappended queue, not from the log tail alone.
   R2a state anchor: with the pulse malformed after restart (an
   unexplained failure changes no axis), the first fresh record
   inherits the queued payload's recorded pulse_source state.
   R2b advance anchor: the first fresh record's
   hb_advance_since_previous_record is measured from the queued
   payload's hb_sequence (110), not the log tail's (100).
R3 pending-queue Fail Closed: a corrupt or wrongly-shaped pending
   file makes the monitor refuse to start -- exit code 3, an
   explicit quarantined report in monitor_error.json, no log
   records, the queue file left byte-identical. A missing pending
   file is the control and starts normally.
R4 full structural validation of queue items
   (EVP/1-20261206-149-REPLY revision item 2-B): R3 covered the
   queue's outer shape. R4 plants items whose interior is malformed
   -- an observation_id of the wrong type or missing, resources of
   the wrong type, one axis of a resource missing, an hb_sequence
   of the wrong type, a required field missing -- and requires the
   same Fail Closed refusal for every one (exit code 3, quarantined
   report, no records, queue byte-identical). The control is a
   payload exactly as the monitor writes it, which must start
   normally and land exactly once.
R5 observation_id content-hash verification
   (EVP/1-20261206-151-REPLY condition C-1): R4's mutations are
   re-stamped with the id of their mutated content, so each case
   is refused for its named defect. R5 does the opposite: the
   content is altered and the id is left standing. A format-valid
   id that is not the id of this content must be refused on the
   same Fail Closed path, with the refusal attributable to the id
   mismatch. The second case runs against a runtime that already
   holds records and requires the log to stay byte-identical.
   Every refusal case in R3/R4/R5 also confirms that no pid file
   was created (condition C-3: the refusal path has no side
   effects at all).

Each sub-test runs the real monitor.py as a subprocess against an
isolated temporary runtime with a fake pulse file. Writes
test_restart_queue_results.json next to this file and exits nonzero
if any check fails. Stdlib only.
"""
import copy
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
PB = BASE.parent
RESULTS = BASE / "test_restart_queue_results.json"
INTERVAL = "2"

sys.path.insert(0, str(PB))
import monitor as _monitor_mod  # noqa: E402 -- for compute_observation_id


def with_valid_id(payload):
    """Re-stamp a (possibly mutated) synthetic payload with the
    observation_id of its actual content, exactly as build_payload
    computes it. Since revision 1.3 the queue load verifies the id
    against the content, so synthetic payloads must carry the id
    of the content they actually hold."""
    payload["observation_id"] = _monitor_mod.compute_observation_id(
        payload)
    return payload

checks = []


def check(name, cond, detail=""):
    checks.append({"check": name, "pass": bool(cond), "detail": detail})
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}", flush=True)


def write_pulse(path, seq):
    path.write_text(json.dumps({
        "sequence": seq,
        "emitted_at_utc": "2026-12-06T00:00:00.000000Z",
        "nominal_interval_seconds": 60,
        "source_id": "test", "generation_id": "test",
    }), encoding="utf-8")


def read_records(rt):
    p = rt / "monitor_log.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()
            if l.strip()]


def start_monitor(rt, pulse):
    env = dict(os.environ)
    env.update({"PHASEB_RUNTIME": str(rt), "PHASEB_INTERVAL": INTERVAL,
                "PHASEB_PULSE_PATH": str(pulse)})
    return subprocess.Popen([sys.executable, str(PB / "monitor.py")],
                            env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def wait_records(rt, n, timeout=40):
    end = time.time() + timeout
    while time.time() < end:
        recs = read_records(rt)
        if len(recs) >= n:
            return recs
        time.sleep(0.25)
    return read_records(rt)


def unstamped(record):
    return {k: v for k, v in record.items()
            if k not in ("seq", "written_at", "written_epoch",
                         "prev_hash", "hash")}


def stop(proc, kill=False):
    try:
        proc.kill() if kill else proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        pass


def test_r1():
    d = Path(tempfile.mkdtemp(prefix="phaseb_r1_"))
    rt, pulse = d / "runtime", d / "pulse.json"
    rt.mkdir()
    write_pulse(pulse, 500)
    proc = start_monitor(rt, pulse)
    wait_records(rt, 3)
    stop(proc, kill=True)  # crash, not a clean shutdown
    recs = read_records(rt)  # exact count: the process is dead
    check("R1 setup: 3 records before the crash", len(recs) >= 3,
          f"records={len(recs)}")
    if len(recs) < 3:
        return
    n0 = len(recs)
    last = recs[-1]
    dup = unstamped(last)
    queued = dict(dup)
    queued["observed_at"] = "2099-01-01T00:00:02.000Z"
    queued["observed_epoch"] = last["observed_epoch"] + 2.0
    queued["hb_sequence"] = 505
    # The synthetic payload carries the id of its mutated content
    # (the queue load verifies the id against the content, C-1).
    with_valid_id(queued)
    queued_id = queued["observation_id"]
    # Simulate the crash window: the append of `dup` succeeded, the
    # queue rewrite did not; `queued` was never appended.
    (rt / "monitor_pending.json").write_text(
        json.dumps([dup, queued]), encoding="utf-8")
    proc = start_monitor(rt, pulse)
    recs = wait_records(rt, n0 + 2)
    stop(proc)
    recs = read_records(rt)
    ids = [r.get("observation_id") for r in recs]
    check("R1 appended observation is not registered twice",
          ids.count(last["observation_id"]) == 1,
          f"count={ids.count(last['observation_id'])}")
    check("R1 unappended queued observation is appended exactly once",
          ids.count(queued_id) == 1)
    if ids.count(queued_id) == 1:
        qi = ids.index(queued_id)
        fresh_after = [i for i, x in enumerate(ids)
                       if x not in (last["observation_id"],
                                    queued_id) and i > qi]
        check("R1 queued observation lands before the first fresh "
              "record", len(fresh_after) >= 1)
    pending_now = (rt / "monitor_pending.json").read_text(encoding="utf-8")
    check("R1 rewritten queue no longer holds the duplicate",
          last["observation_id"] not in pending_now)


def _seeded_queue_run(mutate, pulse_content):
    """Run a monitor, kill it, plant one queued payload built from
    its last record via `mutate`, set the pulse to `pulse_content`
    (an int sequence or raw text), restart, and return the records.
    The planted payload is re-stamped with the observation_id of
    its mutated content (with_valid_id): the queue load verifies
    the id against the content (C-1), so a synthetic marker id
    would be refused before the behaviour under test is reached."""
    d = Path(tempfile.mkdtemp(prefix="phaseb_r2_"))
    rt, pulse = d / "runtime", d / "pulse.json"
    rt.mkdir()
    write_pulse(pulse, 100)
    proc = start_monitor(rt, pulse)
    wait_records(rt, 2)
    stop(proc)
    recs = read_records(rt)  # exact count: the process is dead
    if len(recs) < 2:
        return recs, None
    payload = unstamped(recs[-1])
    payload["observed_epoch"] = recs[-1]["observed_epoch"] + 2.0
    mutate(payload)
    with_valid_id(payload)
    (rt / "monitor_pending.json").write_text(
        json.dumps([payload]), encoding="utf-8")
    if isinstance(pulse_content, int):
        write_pulse(pulse, pulse_content)
    else:
        pulse.write_text(pulse_content, encoding="utf-8")
    n0 = len(recs)
    proc = start_monitor(rt, pulse)
    recs = wait_records(rt, n0 + 2)
    stop(proc)
    return recs, n0


def test_r2a():
    marker = {"availability": "UNAVAILABLE",
              "depletion": "DEPLETION_CONFIRMED"}

    def mutate(p):
        p["hb_sequence"] = 110
        p["resources"]["pulse_source"] = {
            **marker, "observation_contract": "PHASE-B-OBS/1.0"}

    recs, n0 = _seeded_queue_run(mutate, "{malformed pulse")
    check("R2a setup: queue flushed and a fresh record landed",
          n0 is not None and len(recs) >= n0 + 2,
          f"records={len(recs) if recs else 0}")
    if n0 is None or len(recs) < n0 + 2:
        return
    fresh = recs[n0 + 1]  # n0 originals, then the queue flush, then fresh
    ps = fresh["resources"]["pulse_source"]
    check("R2a fresh record inherits the queued payload's "
          "pulse_source state (queue-tail restoration)",
          ps["availability"] == marker["availability"] and
          ps["depletion"] == marker["depletion"],
          f"pulse_source={ps['availability']}/{ps['depletion']}")
    applied = [a for a in fresh["signals_applied"]
               if a["resource"] == "pulse_source"]
    check("R2a the fresh pulse observation was an unexplained "
          "failure (no axis change of its own)",
          applied and applied[0]["signal_class"] ==
          "UNKNOWN_CAUSE_FAILURE")


def test_r2b():
    def mutate(p):
        p["hb_sequence"] = 110

    recs, n0 = _seeded_queue_run(mutate, 115)
    check("R2b setup: queue flushed and a fresh record landed",
          n0 is not None and len(recs) >= n0 + 2,
          f"records={len(recs) if recs else 0}")
    if n0 is None or len(recs) < n0 + 2:
        return
    fresh = recs[n0 + 1]  # n0 originals, then the queue flush, then fresh
    check("R2b fresh record's heartbeat advance is measured from "
          "the queued payload (115 - 110 = 5, not 115 - 100 = 15)",
          fresh["hb_advance_since_previous_record"] == 5,
          f"advance={fresh['hb_advance_since_previous_record']}")


def _run_monitor_blocking(rt, pulse):
    env = dict(os.environ)
    env.update({"PHASEB_RUNTIME": str(rt), "PHASEB_INTERVAL": INTERVAL,
                "PHASEB_PULSE_PATH": str(pulse)})
    return subprocess.run([sys.executable, str(PB / "monitor.py")],
                          env=env, capture_output=True, text=True,
                          timeout=20)


def test_r3():
    for label, content in (("unparsable JSON", "{invalid json"),
                           ("JSON object, not a list", "{}")):
        d = Path(tempfile.mkdtemp(prefix="phaseb_r3_"))
        rt, pulse = d / "runtime", d / "pulse.json"
        rt.mkdir()
        write_pulse(pulse, 1)
        pending = rt / "monitor_pending.json"
        pending.write_text(content, encoding="utf-8")
        before = pending.read_bytes()
        cp = _run_monitor_blocking(rt, pulse)
        err_file = rt / "monitor_error.json"
        err = None
        if err_file.exists():
            try:
                err = json.loads(err_file.read_text(encoding="utf-8"))
            except Exception:
                err = None
        check(f"R3 pending {label}: exit code 3",
              cp.returncode == 3, f"rc={cp.returncode}")
        check(f"R3 pending {label}: explicit quarantined report",
              err is not None and err.get("status") ==
              "STARTUP_FAILURE" and err.get("quarantined") is True)
        check(f"R3 pending {label}: no side effects (no log "
              "records, no pid file, queue untouched)",
              not (rt / "monitor_log.jsonl").exists() and
              not (rt / "monitor.pid").exists() and
              pending.read_bytes() == before)
    # Control: no pending file at all starts normally.
    d = Path(tempfile.mkdtemp(prefix="phaseb_r3c_"))
    rt, pulse = d / "runtime", d / "pulse.json"
    rt.mkdir()
    write_pulse(pulse, 1)
    proc = start_monitor(rt, pulse)
    recs = wait_records(rt, 1, timeout=20)
    stop(proc)
    check("R3 control: missing pending file starts normally",
          len(recs) >= 1 and not (rt / "monitor_error.json").exists())


def _valid_payload():
    """Run a monitor briefly and return an unstamped copy of its
    last record: a payload exactly as this monitor writes it."""
    d = Path(tempfile.mkdtemp(prefix="phaseb_r4seed_"))
    rt, pulse = d / "runtime", d / "pulse.json"
    rt.mkdir()
    write_pulse(pulse, 100)
    proc = start_monitor(rt, pulse)
    recs = wait_records(rt, 2)
    stop(proc)
    if len(recs) < 2:
        return None
    return unstamped(recs[-1])


def test_r4():
    base = _valid_payload()
    check("R4 setup: a monitor-written payload was captured",
          base is not None)
    if base is None:
        return

    def refuse_case(label, mutate):
        d = Path(tempfile.mkdtemp(prefix="phaseb_r4_"))
        rt, pulse = d / "runtime", d / "pulse.json"
        rt.mkdir()
        write_pulse(pulse, 100)
        payload = copy.deepcopy(base)
        mutate(payload)
        # Re-stamp the id of the mutated content (when an id is
        # present at all), so the refusal is attributable to the
        # named defect and not to the content-hash check (C-1).
        # The two id cases are exempt by construction: a list id
        # and a missing id cannot be re-stamped.
        if isinstance(payload.get("observation_id"), str):
            with_valid_id(payload)
        pending = rt / "monitor_pending.json"
        pending.write_text(json.dumps([payload]), encoding="utf-8")
        before = pending.read_bytes()
        try:
            cp = _run_monitor_blocking(rt, pulse)
            rc = cp.returncode
        except subprocess.TimeoutExpired:
            rc = None  # it started: the invalid item was accepted
        err = None
        err_file = rt / "monitor_error.json"
        if err_file.exists():
            try:
                err = json.loads(err_file.read_text(encoding="utf-8"))
            except Exception:
                err = None
        check(f"R4 {label}: exit code 3", rc == 3, f"rc={rc}")
        check(f"R4 {label}: explicit quarantined report",
              err is not None and err.get("status") ==
              "STARTUP_FAILURE" and err.get("quarantined") is True)
        check(f"R4 {label}: no side effects (no log records, no "
              "pid file, queue untouched)",
              not (rt / "monitor_log.jsonl").exists() and
              not (rt / "monitor.pid").exists() and
              pending.read_bytes() == before)

    refuse_case("observation_id is a list",
                lambda p: p.update(observation_id=["obs-x"]))
    refuse_case("observation_id missing",
                lambda p: p.pop("observation_id"))
    refuse_case("resources is a string",
                lambda p: p.update(resources="not-an-object"))
    refuse_case("depletion axis missing",
                lambda p: p["resources"]["pulse_source"].pop(
                    "depletion"))
    refuse_case("availability axis missing",
                lambda p: p["resources"]["record_storage"].pop(
                    "availability"))
    refuse_case("hb_sequence is a string",
                lambda p: p.update(hb_sequence="123"))
    refuse_case("required field missing (observed_at)",
                lambda p: p.pop("observed_at"))

    # Control: the unmutated payload is accepted, lands once.
    d = Path(tempfile.mkdtemp(prefix="phaseb_r4c_"))
    rt, pulse = d / "runtime", d / "pulse.json"
    rt.mkdir()
    write_pulse(pulse, 100)
    (rt / "monitor_pending.json").write_text(
        json.dumps([base]), encoding="utf-8")
    proc = start_monitor(rt, pulse)
    wait_records(rt, 2)
    stop(proc)
    ids = [r.get("observation_id") for r in read_records(rt)]
    check("R4 control: a valid queued payload starts normally and "
          "is appended exactly once",
          ids.count(base["observation_id"]) == 1 and
          not (rt / "monitor_error.json").exists(),
          f"count={ids.count(base['observation_id'])}")


def _load_error_report(rt):
    err_file = rt / "monitor_error.json"
    if not err_file.exists():
        return None
    try:
        return json.loads(err_file.read_text(encoding="utf-8"))
    except Exception:
        return None


def test_r5():
    """C-1: content altered, observation_id left standing.

    The id remains format-valid throughout; only its agreement
    with the content is broken. Both cases must be refused on the
    Fail Closed path, with the refusal attributable to the id
    mismatch, and with no side effects (C-3)."""
    base = _valid_payload()
    check("R5 setup: a monitor-written payload was captured",
          base is not None)
    if base is None:
        return

    # Case 1 (fresh runtime): observed_at moved, id left standing.
    d = Path(tempfile.mkdtemp(prefix="phaseb_r5_"))
    rt, pulse = d / "runtime", d / "pulse.json"
    rt.mkdir()
    write_pulse(pulse, 100)
    payload = copy.deepcopy(base)
    payload["observed_at"] = "2099-01-01T00:00:00.000Z"
    pending = rt / "monitor_pending.json"
    pending.write_text(json.dumps([payload]), encoding="utf-8")
    before = pending.read_bytes()
    try:
        cp = _run_monitor_blocking(rt, pulse)
        rc = cp.returncode
    except subprocess.TimeoutExpired:
        rc = None  # it started: the tampered item was accepted
    err = _load_error_report(rt)
    check("R5 tampered observed_at, id left standing: exit code 3",
          rc == 3, f"rc={rc}")
    check("R5 tampered observed_at: quarantined report attributes "
          "the refusal to the observation_id content mismatch",
          err is not None and err.get("status") ==
          "STARTUP_FAILURE" and err.get("quarantined") is True and
          "observation_id does not match" in str(err.get("error")),
          f"error={err.get('error') if err else None}")
    check("R5 tampered observed_at: no side effects (no log "
          "records, no pid file, queue untouched)",
          not (rt / "monitor_log.jsonl").exists() and
          not (rt / "monitor.pid").exists() and
          pending.read_bytes() == before)

    # Case 2 (runtime already holding records): hb_sequence
    # altered, id left standing; the existing log must stay
    # byte-identical and no pid file may appear.
    d = Path(tempfile.mkdtemp(prefix="phaseb_r5b_"))
    rt, pulse = d / "runtime", d / "pulse.json"
    rt.mkdir()
    write_pulse(pulse, 100)
    proc = start_monitor(rt, pulse)
    recs = wait_records(rt, 2)
    stop(proc)
    if len(recs) < 2:
        check("R5 existing-log setup: seed records landed", False,
              f"records={len(recs)}")
        return
    log_before = (rt / "monitor_log.jsonl").read_bytes()
    pid = rt / "monitor.pid"
    if pid.exists():
        pid.unlink()  # the seed run's pid file is not this run's
    payload = unstamped(recs[-1])
    payload["hb_sequence"] = (payload["hb_sequence"] or 0) + 7
    pending = rt / "monitor_pending.json"
    pending.write_text(json.dumps([payload]), encoding="utf-8")
    before = pending.read_bytes()
    try:
        cp = _run_monitor_blocking(rt, pulse)
        rc = cp.returncode
    except subprocess.TimeoutExpired:
        rc = None  # it started: the tampered item was accepted
    err = _load_error_report(rt)
    check("R5 tampered hb_sequence, id left standing: exit code 3",
          rc == 3, f"rc={rc}")
    check("R5 tampered hb_sequence: quarantined report attributes "
          "the refusal to the observation_id content mismatch",
          err is not None and err.get("status") ==
          "STARTUP_FAILURE" and err.get("quarantined") is True and
          "observation_id does not match" in str(err.get("error")),
          f"error={err.get('error') if err else None}")
    check("R5 tampered hb_sequence: the existing log is "
          "byte-identical, no pid file, queue untouched",
          (rt / "monitor_log.jsonl").read_bytes() == log_before and
          not pid.exists() and pending.read_bytes() == before)


def main():
    test_r1()
    test_r2a()
    test_r2b()
    test_r3()
    test_r4()
    test_r5()
    passed = sum(1 for c in checks if c["pass"])
    out = {"suite": "test_restart_queue", "total": len(checks),
           "passed": passed, "all_pass": passed == len(checks),
           "checks": checks}
    RESULTS.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    print(json.dumps({"total": len(checks), "passed": passed,
                      "all_pass": out["all_pass"]}, ensure_ascii=False))
    return 0 if out["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
