#!/usr/bin/env python3
"""Verification of the production checker's systemctl state source
against the real systemd bus (read-only).

The Phase B units are never installed or enabled in this work, so
the checker's stop determination is exercised against the existing
heartbeat-h1 unit, which is a real loaded unit on this VM:

  T-S1  PHASEB_SYSTEMD_MODE=systemctl, unit=heartbeat-h1.service,
        fresh monitor record -> the checker obtains
        ActiveState=active from the real bus and reports RUNNING.
  T-S2  unit=<nonexistent>.service, stale record -> the state
        source reports an error and the stop determination stays
        UNKNOWN (never fabricated), while the absence is still
        recorded as a GAP_CANDIDATE.

Runs a copy of checker.py in a temporary directory with a crafted
monitor log; nothing is installed, enabled, or modified outside the
temporary directory. Writes test_systemd_source_results.json.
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
RESULTS = BASE / "test_systemd_source_results.json"
cases = []


def iso_of(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(epoch)) + \
        f".{int((epoch % 1) * 1000):03d}Z"


def canon(d):
    return json.dumps(d, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def record(name, ok, detail=""):
    cases.append({"case": name, "pass": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)


def monitor_record(seq, t_epoch):
    r = {
        "record_schema": "PHASE-B-MONITOR-RECORD/1.0",
        "seq": seq,
        "observed_at": iso_of(t_epoch),
        "observed_epoch": round(t_epoch, 3),
        "written_at": iso_of(t_epoch + 0.2),
        "written_epoch": round(t_epoch + 0.2, 3),
        "hb_sequence": 1000 + seq,
        "monitor_pid": 424242,
        "interval_seconds": 60.0,
        "prev_hash": "GENESIS",
    }
    r["hash"] = hashlib.sha256(canon(r).encode("utf-8")).hexdigest()
    return r


def run(unit, t_epoch):
    d = Path(tempfile.mkdtemp(prefix="phaseb_sysd_"))
    rt = d / "runtime"
    rt.mkdir()
    shutil.copy(PB / "checker.py", d / "checker.py")
    (rt / "monitor_log.jsonl").write_text(
        canon(monitor_record(1, t_epoch)) + "\n", encoding="utf-8")
    env = dict(os.environ)
    env.update({"PHASEB_RUNTIME": str(rt), "PHASEB_INTERVAL": "60",
                "PHASEB_SYSTEMD_MODE": "systemctl",
                "PHASEB_MONITOR_UNIT": unit})
    cp = subprocess.run([sys.executable, str(d / "checker.py")],
                        capture_output=True, text=True, env=env,
                        timeout=60)
    try:
        out = json.loads(cp.stdout.strip().splitlines()[-1])
    except Exception:
        out = None
    gaps = []
    if (rt / "gap_log.jsonl").exists():
        gaps = [json.loads(l) for l in
                (rt / "gap_log.jsonl").read_text(encoding="utf-8")
                .splitlines() if l.strip()]
    return cp, out, gaps


def main():
    now = time.time()

    cp, out, gaps = run("heartbeat-h1.service", now - 10)
    record("T-S1 real bus: heartbeat-h1 ActiveState obtained, RUNNING",
           cp.returncode == 0 and out is not None and
           out["monitor_status"] == "RUNNING" and
           out["systemd_state"] is not None and
           out["systemd_state"].get("ActiveState") == "active" and
           out["systemd_state"].get("source") == "systemctl",
           json.dumps(out.get("systemd_state"))[:160] if out else
           f"rc={cp.returncode} stderr={cp.stderr[:160]}")

    cp, out, gaps = run("phaseb-no-such-unit.service", now - 300)
    record("T-S2 unknown unit: determination UNKNOWN, candidate kept",
           cp.returncode == 0 and out is not None and
           out["monitor_status"] == "UNKNOWN" and
           out["systemd_state"] is None and
           out["systemd_state_error"] is not None and
           any(e["event"] == "GAP_CANDIDATE" for e in gaps),
           f"rc={cp.returncode} err="
           f"{out.get('systemd_state_error') if out else None!r:.120}")

    passed = sum(1 for c in cases if c["pass"])
    out = {"suite": "test_systemd_source", "total": len(cases),
           "passed": passed, "all_pass": passed == len(cases),
           "cases": cases}
    RESULTS.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    print(json.dumps({"total": len(cases), "passed": passed,
                      "all_pass": out["all_pass"]}, ensure_ascii=False))
    return 0 if out["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
