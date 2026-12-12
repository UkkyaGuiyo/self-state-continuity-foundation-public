#!/usr/bin/env python3
"""Unit placement and service-user permission tests
(EVP/1-20261206-146-REPLY revision item 4).

The systemd units now state the production placement explicitly:
  code destination  ~/vestard-ops/primitive-circuit-monitor/
                    (monitor.py / checker.py / signals.py, the same
                    layout as heartbeat-h1 under ~/vestard-ops/)
  runtime           .../primitive-circuit-monitor/runtime, passed
                    explicitly as PHASEB_RUNTIME (and the pulse path
                    as PHASEB_PULSE_PATH)
  service user      root / root -- the vestard-ops tree and
                    heartbeat-h1's pulse.json (mode 0600) are owned
                    by root, heartbeat-h1's own unit names no other
                    user, and no dedicated service user exists in
                    this environment; the units state root explicitly
                    instead of relying on the default.
The units themselves are NOT installed or enabled by this test.

Checks:
  U1-U6 the unit files carry exactly the decided values.
  U7    in a mirror of the production layout, the monitor running
        as the service user reads the pulse (mode 0600, root-owned)
        and appends records to the runtime directory.
  U8    the checker running as the service user completes a run
        (exit 0, RUNNING) against that runtime.
  U9    control, redesigned on measured values
        (EVP/1-20261206-149-REPLY revision item 4-B): the rev2 form
        of this check described the queue file as "mode 0660" but
        never constructed that condition -- the mode was whatever
        the ambient umask happened to produce. The file mode is
        now a stated property of the implementation (0660, set by
        the program itself; UMask=0007 in the units), so U9 first
        measures the queue file the service user's monitor actually
        generated (mode, owner, group), then has the unprivileged
        user (nobody, uid/gid 65534) attempt the read itself, then
        runs the monitor as nobody and requires the Fail Closed
        refusal the unreadable queue causes (exit 3, quarantined
        report), and finally that the queue file and the record
        log are byte-identical afterwards (U9d).
        The whole suite runs under an explicitly set umask of
        0022 (condition C-4 of EVP/1-20261206-151-REPLY), inherited
        by every child process, so the measured modes are the
        program's own statement and not the launcher's accident.
        U9's refusal report is recorded on its two channels
        separately (condition C-3): the report obtained on standard
        output (U9c) and whether the report was also persisted to
        monitor_error.json (U9e). In this layout the runtime
        directory is not writable by nobody, so the nobody run's
        report is expected on stdout only; persistence is recorded
        as not achieved, distinctly from the stdout channel.
  U10   both units state UMask=0007 explicitly.
  U11   safe temporary-file creation (condition C-2/C-4): under
        the suite's umask 0022, an atomic write's temporary file
        is mode 0600 for the whole time its content is being
        written (observed on the descriptor at the moment the
        final mode is applied), the finished file carries the
        stated 0660, and no temporary file is left behind. The
        rev3 form wrote the content at the umask's mode first and
        chmod'ed afterwards, which left a readable window.

Writes test_unit_permissions_results.json next to this file and
exits nonzero if any check fails. Stdlib only.
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
PB = BASE.parent
RESULTS = BASE / "test_unit_permissions_results.json"

PROD = "~/vestard-ops/primitive-circuit-monitor"
PROD_RT = PROD + "/runtime"
PULSE_PATH = "~/vestard-ops/heartbeat-h1/pulse.json"
SERVICE_UID = 0
SERVICE_GID = 0

checks = []


def check(name, cond, detail=""):
    checks.append({"check": name, "pass": bool(cond), "detail": detail})
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}", flush=True)


def parse_unit(path):
    kv, env = {}, {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("Environment="):
            for pair in line[len("Environment="):].split():
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    env[k] = v
        elif "=" in line and not line.startswith("["):
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv, env


def read_records(rt):
    p = rt / "monitor_log.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()
            if l.strip()]


def main():
    # Suite condition (C-4): umask 0022, set explicitly here and
    # inherited by every child process, so no measured mode in
    # this suite is an accident of the launching shell's umask.
    os.umask(0o022)
    mon_kv, mon_env = parse_unit(PB / "systemd" / "phaseb-monitor.service")
    chk_kv, chk_env = parse_unit(PB / "systemd" / "phaseb-checker.service")

    check("U1 monitor unit states the service user/group (root/root)",
          mon_kv.get("User") == "root" and mon_kv.get("Group") == "root",
          f"User={mon_kv.get('User')} Group={mon_kv.get('Group')}")
    check("U2 checker unit states the service user/group (root/root)",
          chk_kv.get("User") == "root" and chk_kv.get("Group") == "root")
    check("U3 monitor unit points at the decided code destination",
          mon_kv.get("WorkingDirectory") == PROD and
          mon_kv.get("ExecStart") ==
          f"/usr/bin/python3 {PROD}/monitor.py",
          mon_kv.get("ExecStart", ""))
    check("U4 checker unit points at the decided code destination",
          chk_kv.get("WorkingDirectory") == PROD and
          chk_kv.get("ExecStart") ==
          f"/usr/bin/python3 {PROD}/checker.py")
    check("U5 monitor unit states PHASEB_RUNTIME and "
          "PHASEB_PULSE_PATH explicitly",
          mon_env.get("PHASEB_RUNTIME") == PROD_RT and
          mon_env.get("PHASEB_PULSE_PATH") == PULSE_PATH,
          json.dumps(mon_env))
    check("U6 checker unit states PHASEB_RUNTIME explicitly",
          chk_env.get("PHASEB_RUNTIME") == PROD_RT)
    check("U10 both units state UMask=0007 explicitly",
          mon_kv.get("UMask") == "0007" and
          chk_kv.get("UMask") == "0007",
          f"monitor UMask={mon_kv.get('UMask')} "
          f"checker UMask={chk_kv.get('UMask')}")

    # Mirror of the production layout (the units are not installed;
    # the layout is reproduced in a temporary directory with the
    # same ownership and permission shape).
    d = Path(tempfile.mkdtemp(prefix="phaseb_unit_"))
    code = d / "primitive-circuit-monitor"
    rt = code / "runtime"
    rt.mkdir(parents=True)
    for name in ("monitor.py", "checker.py", "signals.py"):
        shutil.copy(PB / name, code / name)
    hb = d / "heartbeat-h1"
    hb.mkdir()
    pulse = hb / "pulse.json"
    pulse.write_text(json.dumps({
        "sequence": 777,
        "emitted_at_utc": "2026-12-06T00:00:00.000000Z",
        "nominal_interval_seconds": 60,
        "source_id": "test", "generation_id": "test",
    }), encoding="utf-8")
    os.chmod(pulse, 0o600)  # same mode as the production pulse.json
    # Production permission shape for the rest of the mirror:
    # directories traversable by all, code readable by all, the
    # runtime writable only by its owner (the service user).
    for p in (d, code, rt, hb):
        os.chmod(p, 0o755)
    for name in ("monitor.py", "checker.py", "signals.py"):
        os.chmod(code / name, 0o644)

    env = dict(os.environ)
    env.update({"PHASEB_RUNTIME": str(rt), "PHASEB_INTERVAL": "2",
                "PHASEB_PULSE_PATH": str(pulse)})
    proc = subprocess.Popen([sys.executable, str(code / "monitor.py")],
                            env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            user=SERVICE_UID, group=SERVICE_GID)
    end = time.time() + 30
    recs = []
    while time.time() < end:
        recs = read_records(rt)
        if len(recs) >= 2:
            break
        time.sleep(0.25)
    proc.terminate()
    proc.wait(timeout=10)
    check("U7 as the service user, the monitor reads the pulse and "
          "appends records in the production layout",
          len(recs) >= 2 and
          all(r["hb_sequence"] == 777 for r in recs),
          f"records={len(recs)}")

    state = d / "systemd_state.json"
    state.write_text(json.dumps({"ActiveState": "active",
                                 "SubState": "running"}),
                     encoding="utf-8")
    env.update({"PHASEB_INTERVAL": "60", "PHASEB_SYSTEMD_MODE": "file",
                "PHASEB_SYSTEMD_STATE_FILE": str(state)})
    cp = subprocess.run([sys.executable, str(code / "checker.py")],
                        env=env, capture_output=True, text=True,
                        timeout=60, user=SERVICE_UID, group=SERVICE_GID)
    out = None
    try:
        out = json.loads(cp.stdout.strip().splitlines()[-1])
    except Exception:
        pass
    check("U8 as the service user, the checker runs to completion "
          "(exit 0, RUNNING)",
          cp.returncode == 0 and out is not None and
          out.get("monitor_status") == "RUNNING",
          f"rc={cp.returncode}")

    # U9 (redesigned, measured): start from the files the service
    # user's monitor actually generated in the mirror layout.
    pending = rt / "monitor_pending.json"
    pst = pending.stat()
    lst = (rt / "monitor_log.jsonl").stat()
    check("U9a the generated queue and log files carry the stated "
          "mode and ownership (0660, root/root)",
          stat.S_IMODE(pst.st_mode) == 0o660 and
          pst.st_uid == SERVICE_UID and pst.st_gid == SERVICE_GID and
          stat.S_IMODE(lst.st_mode) == 0o660,
          f"pending mode={oct(stat.S_IMODE(pst.st_mode))} "
          f"uid={pst.st_uid} gid={pst.st_gid} "
          f"log mode={oct(stat.S_IMODE(lst.st_mode))}")
    cp_read = subprocess.run(
        [sys.executable, "-c",
         "import sys; open(sys.argv[1], 'rb').read()", str(pending)],
        capture_output=True, text=True, timeout=20,
        user=65534, group=65534)
    check("U9b as nobody, reading the queue file itself is refused",
          cp_read.returncode != 0 and
          "PermissionError" in cp_read.stderr,
          f"rc={cp_read.returncode}")
    q_before = pending.read_bytes()
    log_before = (rt / "monitor_log.jsonl").read_bytes()
    err_file = rt / "monitor_error.json"
    err_existed_before = err_file.exists()
    cp = subprocess.run([sys.executable, str(code / "monitor.py")],
                        env={**env, "PHASEB_INTERVAL": "2"},
                        capture_output=True, text=True, timeout=20,
                        user=65534, group=65534)
    # The refusal report is recorded on its two channels
    # separately (C-3): what standard output carried, and whether
    # the report was also persisted to monitor_error.json.
    u9c_stdout_report = False
    try:
        rep = json.loads(cp.stdout.strip().splitlines()[-1])
        u9c_stdout_report = rep.get("status") == "STARTUP_FAILURE" \
            and rep.get("quarantined") is True
    except Exception:
        pass
    u9c_error_file_persisted = err_file.exists() and \
        not err_existed_before
    check("U9c as nobody, the unreadable queue makes the monitor "
          "refuse to start Fail Closed (exit 3, quarantined report "
          "obtained on standard output)",
          cp.returncode == 3 and u9c_stdout_report,
          f"rc={cp.returncode} stdout_report={u9c_stdout_report}")
    check("U9e the nobody run's report persistence is recorded "
          "distinctly from the stdout channel: monitor_error.json "
          "was not persisted (the runtime directory is not "
          "writable by nobody), while the stdout report above was "
          "obtained",
          not u9c_error_file_persisted and u9c_stdout_report,
          f"error_file_persisted={u9c_error_file_persisted} "
          f"stdout_report={u9c_stdout_report}")
    check("U9d the nobody run leaves the queue file and the "
          "record log byte-identical",
          pending.read_bytes() == q_before and
          (rt / "monitor_log.jsonl").read_bytes() == log_before)

    # U11 (C-2/C-4): the temporary file an atomic write passes
    # through is mode 0600 for the whole time its content is being
    # written, even under this suite's umask 0022. The mode is
    # observed on the descriptor at the moment the final mode is
    # applied (the fchmod call inside atomic_write): by then the
    # content is complete, and the file has been 0600 since its
    # creation by mkstemp.
    import importlib.util
    probe_dir = Path(tempfile.mkdtemp(prefix="phaseb_u11_"))
    os.environ["PHASEB_RUNTIME"] = str(probe_dir / "runtime")
    spec = importlib.util.spec_from_file_location(
        "phaseb_monitor_u11", code / "monitor.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    observed = {}
    real_fchmod = os.fchmod

    def spy_fchmod(fd, mode):
        observed.setdefault(
            "during_write_mode",
            stat.S_IMODE(os.fstat(fd).st_mode))
        return real_fchmod(fd, mode)

    probe_target = probe_dir / "probe.json"
    os.fchmod = spy_fchmod
    try:
        mod.atomic_write(probe_target, "{\"probe\": true}")
    finally:
        os.fchmod = real_fchmod
    check("U11 under umask 0022, an atomic write's temporary file "
          "is mode 0600 while its content is written, the finished "
          "file carries the stated 0660, and no temporary file is "
          "left behind",
          observed.get("during_write_mode") == 0o600 and
          stat.S_IMODE(probe_target.stat().st_mode) == 0o660 and
          not list(probe_dir.glob("*.tmp")),
          f"during_write_mode="
          f"{oct(observed.get('during_write_mode', 0))} "
          f"final_mode={oct(stat.S_IMODE(probe_target.stat().st_mode))}")

    passed = sum(1 for c in checks if c["pass"])
    out = {"suite": "test_unit_permissions", "total": len(checks),
           "passed": passed, "all_pass": passed == len(checks),
           "service_user": "root (uid 0) / root (gid 0)",
           "file_mode": "0660, set explicitly by the programs "
                        "(FILE_MODE); UMask=0007 stated in the units",
           "umask": "0022, set explicitly at suite start and "
                    "inherited by every child process (C-4)",
           "u9c_report_channels": {
               "stdout_report_obtained": u9c_stdout_report,
               "monitor_error_json_persisted": u9c_error_file_persisted,
               "note": "the two channels are recorded separately "
                       "(C-3); in this layout the runtime directory "
                       "is not writable by nobody, so the nobody "
                       "run's report is carried by stdout only"},
           "code_destination": PROD, "runtime": PROD_RT,
           "checks": checks}
    RESULTS.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    print(json.dumps({"total": len(checks), "passed": passed,
                      "all_pass": out["all_pass"]}, ensure_ascii=False))
    return 0 if out["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
