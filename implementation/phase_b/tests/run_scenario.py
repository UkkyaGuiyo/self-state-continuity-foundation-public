#!/usr/bin/env python3
"""End-to-end scenario test of the production-form Phase B monitor
and checker at the real 60-second record contract.

Phases (relative to monitor start):
  S1 normal operation: records land every 60s; checker says RUNNING.
  S2 append blockage: the scenario holds the monitor log's lock, so
     two records are queued past expected_next_at; the checker
     records a GAP_CANDIDATE (not a stop) while systemd says active.
  S3 late arrival: the lock is released; the queued records land
     with their original observed_at; the checker resolves the
     candidate with late_arrivals filled and still_missing empty.
  S4 stop: the monitor is killed and the systemd state source says
     inactive; the checker confirms the stop and opens a gap whose
     gap_start equals expected_next_at.
  S5 restart: the monitor resumes; the checker closes the gap with
     the killed window's slot still missing and no late arrivals.
  S6 normal operation again: checker says RUNNING.

The systemd state source is the file source (the isolated
environment has no systemd bus); the judgment path is the same code
as the systemctl source. heartbeat-h1's pulse.json is only read.

Writes scenario_results.json next to this file. Exits 0 only if all
assertions pass. Wall time is about 9 minutes.
"""
import fcntl
import json
import os
import subprocess
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
PB = BASE.parent
RT = PB / "runtime"
WORK = BASE / "scenario_work"
STATE_FILE = WORK / "systemd_state.json"
RESULTS = BASE / "scenario_results.json"
PULSE = Path("~/vestard-ops/heartbeat-h1/pulse.json")
INTERVAL = 60.0

checks = []


def check(name, cond, detail=""):
    checks.append({"check": name, "pass": bool(cond), "detail": detail})
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}", flush=True)


def now():
    return time.time()


def read_log():
    p = RT / "monitor_log.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()
            if l.strip()]


def read_gaps():
    p = RT / "gap_log.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()
            if l.strip()]


def wait_records(n, timeout=240):
    t_end = now() + timeout
    while now() < t_end:
        recs = read_log()
        if len(recs) >= n:
            return recs
        time.sleep(2)
    return read_log()


def set_systemd(active_state, sub_state):
    STATE_FILE.write_text(json.dumps(
        {"ActiveState": active_state, "SubState": sub_state}),
        encoding="utf-8")


def run_checker():
    env = dict(os.environ)
    env["PHASEB_RUNTIME"] = str(RT)
    env["PHASEB_INTERVAL"] = "60"
    env["PHASEB_SYSTEMD_MODE"] = "file"
    env["PHASEB_SYSTEMD_STATE_FILE"] = str(STATE_FILE)
    cp = subprocess.run([sys.executable, str(PB / "checker.py")],
                        capture_output=True, text=True, env=env, timeout=60)
    try:
        out = json.loads(cp.stdout.strip().splitlines()[-1])
    except Exception:
        out = {"parse_error": cp.stdout, "stderr": cp.stderr}
    out["_exit"] = cp.returncode
    return out


def start_monitor():
    env = dict(os.environ)
    env["PHASEB_RUNTIME"] = str(RT)
    env["PHASEB_INTERVAL"] = "60"
    log = open(WORK / "monitor_stdout.log", "ab")
    return subprocess.Popen([sys.executable, str(PB / "monitor.py")],
                            env=env, stdout=log, stderr=subprocess.STDOUT)


def verify_chain(records):
    import hashlib
    prev = "GENESIS"
    for r in records:
        if r.get("prev_hash") != prev:
            return False
        body = {k: v for k, v in r.items() if k != "hash"}
        c = json.dumps(body, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"))
        if hashlib.sha256(c.encode("utf-8")).hexdigest() != r.get("hash"):
            return False
        prev = r["hash"]
    return True


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    for f in RT.glob("*"):
        if f.is_file():
            f.unlink()
    set_systemd("active", "running")
    t_start = now()
    proc = start_monitor()
    try:
        # ---- S1: normal operation
        recs = wait_records(3, timeout=200)
        check("S1 three records landed", len(recs) >= 3,
              f"records={len(recs)}")
        if len(recs) >= 3:
            gaps = [recs[i + 1]["observed_epoch"] - recs[i]["observed_epoch"]
                    for i in range(2)]
            check("S1 record spacing is the 60s contract",
                  all(55 <= g <= 65 for g in gaps), f"gaps={gaps}")
            r0 = recs[0]
            check("S1 record schema and versions present",
                  r0["record_schema"] == "PHASE-B-MONITOR-RECORD/1.1" and
                  r0["monitor_version"] == "phaseb-monitor/1.3")
            check("S1 record carries a stable observation_id",
                  isinstance(r0.get("observation_id"), str) and
                  r0["observation_id"].startswith("obs-"))
            check("S1 pulse_source AVAILABLE / NOT_DEPLETED_CONFIRMED "
                  "after successful reads",
                  r0["resources"]["pulse_source"]["availability"] ==
                  "AVAILABLE" and
                  r0["resources"]["pulse_source"]["depletion"] ==
                  "NOT_DEPLETED_CONFIRMED")
            check("S1 ai_quota stays UNKNOWN/UNKNOWN (no contract)",
                  r0["resources"]["ai_quota"]["availability"] == "UNKNOWN"
                  and r0["resources"]["ai_quota"]["depletion"] == "UNKNOWN")
            check("S1 context_capacity stays UNKNOWN/UNKNOWN",
                  r0["resources"]["context_capacity"]["depletion"] ==
                  "UNKNOWN")
            check("S1 evaluator_state NOT_IMPLEMENTED (no evaluator "
                  "exists in Phase B; distinct from NOT_RUN / UNKNOWN "
                  "per addendum 5.1)",
                  r0["evaluator_state"]["status"] == "NOT_IMPLEMENTED")
            hb = [r["hb_sequence"] for r in recs]
            check("S1 hb_sequence present and non-decreasing",
                  all(s is not None for s in hb) and
                  all(hb[i] <= hb[i + 1] for i in range(len(hb) - 1)),
                  f"hb={hb}")
            check("S1 monitor log hash chain verifies",
                  verify_chain(recs))
        c1 = run_checker()
        check("S1 checker RUNNING / NONE",
              c1.get("monitor_status") == "RUNNING" and
              c1.get("action") == "NONE", json.dumps(c1)[:200])

        # ---- S2: append blockage -> candidate
        lock_f = open(RT / "monitor_log.jsonl", "a", encoding="utf-8")
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        time.sleep(85)  # the +60s cycle's record queues behind the lock
        c2 = run_checker()
        check("S2 checker records GAP_CANDIDATE while systemd is active",
              "GAP_CANDIDATE" in (c2.get("action") or "") and
              c2.get("open_candidate") == "cand-1",
              json.dumps(c2)[:200])
        check("S2 candidate is not a stop determination",
              c2.get("monitor_status") == "STALE_UNCONFIRMED",
              c2.get("monitor_status", ""))
        time.sleep(55)  # the +120s cycle queues as well

        # ---- S3: release -> late arrivals resolve the candidate
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
        lock_f.close()
        recs = wait_records(6, timeout=200)
        check("S3 queued records landed after release", len(recs) >= 6,
              f"records={len(recs)}")
        late = [r for r in recs
                if r["written_epoch"] - r["observed_epoch"] > 30]
        check("S3 two records are identifiable as late arrivals",
              len(late) == 2, f"late seqs={[r['seq'] for r in late]}")
        c3 = run_checker()
        gaps = read_gaps()
        resolved = [e for e in gaps
                    if e["event"] == "GAP_CANDIDATE_RESOLVED"]
        check("S3 candidate resolved by appended event",
              c3.get("action") == "GAP_CANDIDATE_RESOLVED" and
              len(resolved) == 1, json.dumps(c3)[:200])
        if resolved:
            check("S3 resolution lists both late arrivals, none missing",
                  resolved[0]["late_arrivals"] ==
                  sorted(r["seq"] for r in late) and
                  resolved[0]["still_missing"] == [],
                  json.dumps(resolved[0])[:250])
        cand = [e for e in gaps if e["event"] == "GAP_CANDIDATE"]
        if cand and recs:
            base = recs[2]
            check("S3 candidate gap_start equals expected_next_at",
                  cand[0]["gap_start_epoch"] ==
                  round(base["observed_epoch"] + INTERVAL, 3),
                  cand[0]["gap_start"])

        # ---- S4: kill + systemd inactive -> stop confirmed, gap opened
        last = read_log()[-1]
        proc.kill()
        proc.wait()
        set_systemd("inactive", "dead")
        wait_until = last["observed_epoch"] + INTERVAL + 15
        while now() < wait_until:
            time.sleep(3)
        c4 = run_checker()
        gaps = read_gaps()
        opened = [e for e in gaps if e["event"] == "GAP_OPENED"]
        check("S4 checker confirms stop via systemd state",
              c4.get("monitor_status") == "STOPPED_CONFIRMED" and
              "GAP_OPENED" in (c4.get("action") or ""),
              json.dumps(c4)[:200])
        if opened:
            check("S4 gap_start equals expected_next_at",
                  opened[0]["gap_start_epoch"] ==
                  round(last["observed_epoch"] + INTERVAL, 3),
                  opened[0]["gap_start"])
            check("S4 gap timestamps are separated (F-07-3)",
                  opened[0]["gap_start"] != opened[0]["detected_at"] and
                  "gap_opened_at" in opened[0])

        # ---- S5: restart -> gap closed, killed slot still missing
        set_systemd("active", "running")
        proc = start_monitor()
        recs = wait_records(7, timeout=200)
        check("S5 monitor resumed recording", len(recs) >= 7,
              f"records={len(recs)}")
        c5 = run_checker()
        gaps = read_gaps()
        closed = [e for e in gaps if e["event"] == "GAP_CLOSED"]
        check("S5 gap closed on resumption",
              "GAP_CLOSED" in (c5.get("action") or "") and
              len(closed) == 1, json.dumps(c5)[:200])
        if closed and opened:
            expect_missing = opened[0]["gap_start"]
            check("S5 killed window's slot remains still_missing, "
                  "no late arrivals",
                  closed[0]["still_missing"] == [expect_missing] and
                  closed[0]["late_arrivals"] == [],
                  json.dumps(closed[0])[:250])
            check("S5 gap_end is the first record after the gap",
                  closed[0]["gap_end_seq"] == recs[6]["seq"])
        check("S5 gap log hash chain verifies", verify_chain(read_gaps()))

        # ---- S6: normal operation again
        recs = wait_records(8, timeout=200)
        c6 = run_checker()
        check("S6 checker RUNNING again",
              c6.get("monitor_status") == "RUNNING",
              json.dumps(c6)[:200])
        check("final monitor log hash chain verifies",
              verify_chain(read_log()))
        pulse_now = json.loads(PULSE.read_text(encoding="utf-8"))
        last_hb = read_log()[-1]["hb_sequence"]
        check("hb_sequence in last record is current (within 2 ticks)",
              last_hb is not None and
              0 <= pulse_now["sequence"] - last_hb <= 2,
              f"last_hb={last_hb} pulse={pulse_now['sequence']}")
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    passed = sum(1 for c in checks if c["pass"])
    out = {"suite": "run_scenario", "total": len(checks),
           "passed": passed, "all_pass": passed == len(checks),
           "wall_seconds": round(now() - t_start, 1), "checks": checks}
    RESULTS.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    print(json.dumps({"total": len(checks), "passed": passed,
                      "all_pass": out["all_pass"],
                      "wall_seconds": out["wall_seconds"]},
                     ensure_ascii=False))
    return 0 if out["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
