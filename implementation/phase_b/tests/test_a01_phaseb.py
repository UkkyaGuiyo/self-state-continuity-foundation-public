#!/usr/bin/env python3
"""A-01-class tests for the production-form Phase B checker.

Same discipline as the preflight A-01 suite (EVP/1-20261206-140-REPLY
and 141-REPLY, closed by E.L.I.S.): the checker must be Fail Closed
about log integrity. If the monitor log or the gap log cannot be
read, or either hash chain does not verify, the checker makes no
judgment, appends nothing, reports the logs as quarantined, and
exits with code 3 and no traceback.

Each scenario runs a copy of checker.py in an isolated temporary
directory with crafted logs; the real Phase B runtime is never
touched. Controls prove the same setups do produce GAP_OPENED /
GAP_CLOSED when integrity holds.

Tests:
  CONTROL-RUN    valid fresh log, systemd active -> RUNNING, exit 0
  CONTROL-OPEN   valid stale log, systemd inactive -> GAP_OPENED
  CONTROL-CLOSE  valid open gap, monitor resumed -> GAP_CLOSED
  T-B1  tampered monitor log -> exit 3, quarantined, no appends
  T-B2  tampered gap log     -> exit 3, quarantined, logs unchanged
  T-B3  malformed monitor log line -> exit 3, quarantined, no traceback
  T-B4  monitor log permission denied -> exit 3, quarantined,
        no traceback (checker run as nobody, uid/gid 65534; the log
        is a symlink into a root-owned 0700 directory -- the
        configuration with which A-01-2 was reproduced)
  T-B5  gap log permission denied -> same expectations

Writes test_a01_phaseb_results.json next to this file and exits
nonzero if any test fails. Stdlib only.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
PB = BASE.parent
RESULTS = BASE / "test_a01_phaseb_results.json"
INTERVAL = 60.0

cases = []


def iso_of(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(epoch)) + \
        f".{int((epoch % 1) * 1000):03d}Z"


def canon(d):
    return json.dumps(d, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def chain(records):
    prev = "GENESIS"
    for r in records:
        r["prev_hash"] = prev
        r["hash"] = hashlib.sha256(canon(r).encode("utf-8")).hexdigest()
        prev = r["hash"]
    return records


def monitor_record(seq, t_epoch):
    return {
        "record_schema": "PHASE-B-MONITOR-RECORD/1.1",
        "seq": seq,
        "observed_at": iso_of(t_epoch),
        "observed_epoch": round(t_epoch, 3),
        "written_at": iso_of(t_epoch + 0.2),
        "written_epoch": round(t_epoch + 0.2, 3),
        "hb_sequence": 1000 + seq,
        "monitor_pid": 424242,
        "interval_seconds": INTERVAL,
    }


def gap_opened_event(last_rec):
    expected_next = last_rec["observed_epoch"] + INTERVAL
    return {
        "event": "GAP_OPENED",
        "gap_id": "gap-1",
        "status": "OPEN",
        "candidate_gap_id": None,
        "last_record_seq": last_rec["seq"],
        "last_record_at": last_rec["observed_at"],
        "last_record_epoch": last_rec["observed_epoch"],
        "expected_next_at": iso_of(expected_next),
        "gap_start": iso_of(expected_next),
        "gap_start_epoch": round(expected_next, 3),
        "detected_at": iso_of(expected_next + 30),
        "gap_opened_at": iso_of(expected_next + 30),
        "basis": "crafted by test_a01_phaseb.py",
    }


def write_jsonl(path, records):
    path.write_text("".join(canon(r) + "\n" for r in records),
                    encoding="utf-8")


def record(name, ok, detail=""):
    cases.append({"case": name, "pass": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


def setup(active="active", sub="running"):
    d = Path(tempfile.mkdtemp(prefix="phaseb_a01_"))
    rt = d / "runtime"
    rt.mkdir()
    shutil.copy(PB / "checker.py", d / "checker.py")
    state = d / "systemd_state.json"
    state.write_text(json.dumps({"ActiveState": active,
                                 "SubState": sub}), encoding="utf-8")
    return d, rt, state


def run_checker(d, rt, state, as_nobody=False):
    env = dict(os.environ)
    env.update({"PHASEB_RUNTIME": str(rt), "PHASEB_INTERVAL": "60",
                "PHASEB_SYSTEMD_MODE": "file",
                "PHASEB_SYSTEMD_STATE_FILE": str(state)})
    kw = {}
    if as_nobody:
        kw = {"user": 65534, "group": 65534}
    cp = subprocess.run([sys.executable, str(d / "checker.py")],
                        capture_output=True, text=True, env=env,
                        timeout=60, **kw)
    out = None
    try:
        out = json.loads(cp.stdout.strip().splitlines()[-1])
    except Exception:
        pass
    return cp, out


def parse_ok(cp, out):
    return out is not None and "Traceback" not in cp.stderr


def main():
    now = time.time()

    # CONTROL-RUN
    d, rt, state = setup()
    write_jsonl(rt / "monitor_log.jsonl",
                chain([monitor_record(1, now - 10)]))
    cp, out = run_checker(d, rt, state)
    record("CONTROL-RUN fresh log -> RUNNING, exit 0",
           cp.returncode == 0 and out and
           out["monitor_status"] == "RUNNING" and
           not (rt / "gap_log.jsonl").exists(),
           f"rc={cp.returncode}")

    # CONTROL-OPEN
    d, rt, state = setup(active="inactive", sub="dead")
    write_jsonl(rt / "monitor_log.jsonl",
                chain([monitor_record(1, now - 200)]))
    cp, out = run_checker(d, rt, state)
    gaps = []
    if (rt / "gap_log.jsonl").exists():
        gaps = [json.loads(l) for l in
                (rt / "gap_log.jsonl").read_text(encoding="utf-8")
                .splitlines() if l.strip()]
    record("CONTROL-OPEN stale log + systemd inactive -> GAP_OPENED",
           cp.returncode == 0 and out and
           out["monitor_status"] == "STOPPED_CONFIRMED" and
           len(gaps) == 1 and gaps[0]["event"] == "GAP_OPENED",
           f"rc={cp.returncode} gaps={len(gaps)}")

    # CONTROL-CLOSE
    d, rt, state = setup()
    t0 = now - 300
    recs = chain([monitor_record(1, t0), monitor_record(2, t0 + 180)])
    write_jsonl(rt / "monitor_log.jsonl", recs)
    write_jsonl(rt / "gap_log.jsonl", chain([gap_opened_event(recs[0])]))
    cp, out = run_checker(d, rt, state)
    gaps = [json.loads(l) for l in
            (rt / "gap_log.jsonl").read_text(encoding="utf-8")
            .splitlines() if l.strip()]
    closed = [e for e in gaps if e["event"] == "GAP_CLOSED"]
    base_epoch = recs[0]["observed_epoch"]
    record("CONTROL-CLOSE open gap + resumed record -> GAP_CLOSED",
           cp.returncode == 0 and len(closed) == 1 and
           closed[0]["still_missing"] ==
           [iso_of(base_epoch + 60), iso_of(base_epoch + 120)] and
           closed[0]["late_arrivals"] == [],
           f"rc={cp.returncode} closed={len(closed)}")

    # T-B1 tampered monitor log
    d, rt, state = setup(active="inactive", sub="dead")
    recs = chain([monitor_record(1, now - 200)])
    recs[0]["hb_sequence"] = 999999  # tamper without fixing the hash
    write_jsonl(rt / "monitor_log.jsonl", recs)
    before = (rt / "monitor_log.jsonl").read_bytes()
    cp, out = run_checker(d, rt, state)
    record("T-B1 tampered monitor log -> exit 3, quarantined, no appends",
           cp.returncode == 3 and parse_ok(cp, out) and
           out["quarantined"] is True and
           out["monitor_status"] == "UNKNOWN" and
           not (rt / "gap_log.jsonl").exists() and
           (rt / "monitor_log.jsonl").read_bytes() == before,
           f"rc={cp.returncode}")

    # T-B2 tampered gap log
    d, rt, state = setup()
    recs = chain([monitor_record(1, t0), monitor_record(2, t0 + 180)])
    write_jsonl(rt / "monitor_log.jsonl", recs)
    ev = chain([gap_opened_event(recs[0])])
    ev[0]["basis"] = "tampered"  # break the chain
    write_jsonl(rt / "gap_log.jsonl", ev)
    m_before = (rt / "monitor_log.jsonl").read_bytes()
    g_before = (rt / "gap_log.jsonl").read_bytes()
    cp, out = run_checker(d, rt, state)
    record("T-B2 tampered gap log -> exit 3, quarantined, logs unchanged",
           cp.returncode == 3 and parse_ok(cp, out) and
           out["quarantined"] is True and
           (rt / "monitor_log.jsonl").read_bytes() == m_before and
           (rt / "gap_log.jsonl").read_bytes() == g_before,
           f"rc={cp.returncode}")

    # T-B3 malformed monitor log line
    d, rt, state = setup(active="inactive", sub="dead")
    write_jsonl(rt / "monitor_log.jsonl",
                chain([monitor_record(1, now - 200)]))
    with open(rt / "monitor_log.jsonl", "a", encoding="utf-8") as f:
        f.write("{this is not json}\n")
    cp, out = run_checker(d, rt, state)
    record("T-B3 malformed line -> exit 3, quarantined, no traceback",
           cp.returncode == 3 and parse_ok(cp, out) and
           out["quarantined"] is True and
           not (rt / "gap_log.jsonl").exists(),
           f"rc={cp.returncode}")

    # T-B4 / T-B5 permission denied (checker runs as nobody)
    for tag, which in (("T-B4", "monitor_log"), ("T-B5", "gap_log")):
        d, rt, state = setup(active="inactive", sub="dead")
        secret = d / "secret"
        secret.mkdir()
        recs = chain([monitor_record(1, now - 200)])
        write_jsonl(secret / "real_monitor_log.jsonl", recs)
        write_jsonl(secret / "real_gap_log.jsonl", [])
        if which == "monitor_log":
            os.symlink(secret / "real_monitor_log.jsonl",
                       rt / "monitor_log.jsonl")
            write_jsonl(rt / "gap_log.jsonl", [])
        else:
            write_jsonl(rt / "monitor_log.jsonl", recs)
            os.symlink(secret / "real_gap_log.jsonl",
                       rt / "gap_log.jsonl")
        # Permission configuration: everything traversable/readable
        # except the secret directory (0700, root-owned).
        for p in (d, rt):
            os.chmod(p, 0o755)
        for p in (d / "checker.py", state,
                  secret / "real_monitor_log.jsonl",
                  secret / "real_gap_log.jsonl"):
            os.chmod(p, 0o644)
        for p in rt.iterdir():
            if not p.is_symlink():
                os.chmod(p, 0o644)
        os.chmod(secret, 0o700)
        m_target = secret / "real_monitor_log.jsonl"
        g_target = secret / "real_gap_log.jsonl"
        m_before = m_target.read_bytes()
        g_before = g_target.read_bytes()
        cp, out = run_checker(d, rt, state, as_nobody=True)
        record(f"{tag} {which} permission denied -> exit 3, quarantined,"
               " no traceback, no appends",
               cp.returncode == 3 and parse_ok(cp, out) and
               out["quarantined"] is True and
               out["monitor_status"] == "UNKNOWN" and
               m_target.read_bytes() == m_before and
               g_target.read_bytes() == g_before,
               f"rc={cp.returncode} stderr={cp.stderr[:120]!r}")

    passed = sum(1 for c in cases if c["pass"])
    out = {"suite": "test_a01_phaseb", "total": len(cases),
           "passed": passed, "all_pass": passed == len(cases),
           "permission_configuration": {
               "checker_user": "nobody (uid 65534, gid 65534)",
               "denied_target": "symlink in runtime/ into a root-owned "
                                "0700 directory",
               "suite_user": f"uid {os.getuid()}"},
           "cases": cases}
    RESULTS.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    print(json.dumps({"total": len(cases), "passed": passed,
                      "all_pass": out["all_pass"]}, ensure_ascii=False))
    return 0 if out["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
