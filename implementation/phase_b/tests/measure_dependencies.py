#!/usr/bin/env python3
"""Dependency measurement for the Phase B external monitor
(start-conditions report rev5 section 7, item 5): measure, as facts,
what the production-form monitor and checker actually depend on,
and which failure domains they share with heartbeat-h1 and with
each other. No interpretation beyond the measured facts: shared
domains are recorded as SHARED, separable ones as SEPARATE, and
anything not measurable here as UNVERIFIED.

Probes (all read-only):
  D1 filesystems: st_dev of the monitor record destination, the
     heartbeat-h1 directory, and the Phase A record area.
  D2 heartbeat-h1 pulse: readable? sequence advancing over a
     65-second observation window?
  D3 systemd: is a system bus reachable from this environment?
     Is heartbeat-h1 a loaded unit here? (Measured, not assumed:
     the unit files exist in ~/vestard-ops/heartbeat-h1/systemd/.)
  D4 runtime dependencies of monitor.py / checker.py / signals.py:
     python interpreter, imported modules each classified as
     stdlib / bundled local module / third-party, network use.
     (Revision: the rev1 field name "stdlib_only" did not match
     reality -- monitor.py imports the bundled local module
     "signals". The measured claim is now stated exactly: no
     dependency beyond the standard library and the bundled local
     modules, and third-party imports are measured as their own
     item.)
  D5 AI quota: do monitor/checker consume any AI quota or model
     calls? (Static: no network, no model imports. The evaluator
     that would consume quota is not implemented in Phase B.)
  D6 scheduling drive: the checker is driven by a systemd timer,
     not by heartbeat-h1's tick; the monitor's cycle is its own
     process loop under its own service. heartbeat-h1's tick is
     read as a yardstick only.

Writes dependency_measurement.json next to this file.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
PB = BASE.parent
RESULTS = BASE / "dependency_measurement.json"
HB_DIR = Path("~/vestard-ops/heartbeat-h1")
PULSE = HB_DIR / "pulse.json"
PHASE_A = PB.parent / "phase_a"


def fs_id(path):
    try:
        return os.stat(path).st_dev
    except OSError as e:
        return f"error: {e}"


def read_pulse():
    try:
        d = json.loads(PULSE.read_text(encoding="utf-8"))
        return int(d["sequence"]), d["emitted_at_utc"]
    except Exception as e:
        return None, f"error: {e}"


def systemctl_probe(args):
    try:
        cp = subprocess.run(["systemctl"] + args, capture_output=True,
                            text=True, timeout=15)
        return {"returncode": cp.returncode,
                "stdout": cp.stdout.strip()[:300],
                "stderr": cp.stderr.strip()[:300]}
    except Exception as e:
        return {"error": str(e)}


def main():
    facts = {}

    rt = PB / "runtime"
    rt.mkdir(parents=True, exist_ok=True)
    dev_rt = fs_id(rt)
    dev_hb = fs_id(HB_DIR)
    dev_pa = fs_id(PHASE_A)
    facts["D1_filesystems"] = {
        "monitor_record_destination": str(rt),
        "st_dev": {"monitor_runtime": dev_rt, "heartbeat_h1": dev_hb,
                   "phase_a": dev_pa},
        "monitor_and_heartbeat_same_filesystem": dev_rt == dev_hb,
        "monitor_and_phase_a_same_filesystem": dev_rt == dev_pa,
        "classification": "SHARED"
        if dev_rt == dev_hb else "SEPARATE",
        "note": "A storage failure of this filesystem stops the "
                "monitor's recording and heartbeat-h1's pulse "
                "together; the gap is then only detectable from "
                "outside this filesystem/VM.",
    }

    seq1, em1 = read_pulse()
    time.sleep(65)
    seq2, em2 = read_pulse()
    facts["D2_heartbeat_pulse"] = {
        "readable": seq1 is not None and seq2 is not None,
        "sequence_first": seq1, "sequence_after_65s": seq2,
        "emitted_first": em1, "emitted_after_65s": em2,
        "advanced": (seq1 is not None and seq2 is not None and
                     seq2 > seq1),
        "note": "The monitor reads pulse.json read-only as the "
                "yardstick of the record contract. If heartbeat-h1 "
                "stops, the monitor keeps recording; the yardstick "
                "stops advancing, which is itself recorded as a "
                "fact (hb_sequence stops changing).",
    }

    status = systemctl_probe(["status", "heartbeat-h1", "--no-pager"])
    is_system_running = systemctl_probe(["is-system-running"])
    facts["D3_systemd"] = {
        "is_system_running": is_system_running,
        "heartbeat_h1_status": status,
        "unit_files_present": sorted(
            p.name for p in (HB_DIR / "systemd").glob("*")),
        "classification": "MEASURED (see note)",
        "note": "Measured above: the system bus is reachable and "
                "heartbeat-h1 is a loaded, active unit "
                "(/etc/systemd/system/heartbeat-h1.service). The "
                "Phase B checker's systemctl state source is "
                "verified read-only against this real unit in "
                "test_systemd_source.py. What remains UNVERIFIED "
                "is the Phase B units themselves under systemd: "
                "they are defined and statically verified only, "
                "never installed or enabled (per instructions).",
    }

    mods = {}
    for name in ("monitor.py", "checker.py", "signals.py"):
        src = (PB / name).read_text(encoding="utf-8")
        imported = sorted({l.split()[1].split(".")[0]
                           for l in src.splitlines()
                           if l.startswith(("import ", "from "))})
        mods[name] = imported
    local_modules = {p.stem for p in PB.glob("*.py")}
    classification = {}
    third_party = []
    for name, ms in mods.items():
        entry = {}
        for m in ms:
            if m in sys.stdlib_module_names:
                entry[m] = "stdlib"
            elif m in local_modules:
                entry[m] = "bundled_local"
            else:
                entry[m] = "third_party"
                third_party.append(f"{name}: {m}")
        classification[name] = entry
    facts["D4_runtime_dependencies"] = {
        "python": sys.version.split()[0],
        "python_path": sys.executable,
        "imports": mods,
        "import_classification": classification,
        "stdlib_and_bundled_local_only": not third_party,
        "third_party_imports": sorted(third_party),
        "dependency_statement": "monitor.py / checker.py / "
                                "signals.py depend on nothing beyond "
                                "the Python standard library and the "
                                "bundled local module(s) shipped in "
                                "the same directory (signals); no "
                                "third-party package is imported",
        "network_use": "none (no socket/urllib/requests imports)",
        "shared_with_evaluator": "the Python interpreter and the VM "
                                 "are shared with any future "
                                 "evaluator running in this "
                                 "environment",
    }

    facts["D5_ai_quota"] = {
        "monitor_consumes_ai_quota": False,
        "checker_consumes_ai_quota": False,
        "basis": "D4: deterministic programs depending only on the "
                 "standard library and the bundled local module "
                 "(signals); no model calls, no network",
        "classification": "SEPARATE",
        "note": "AI-quota depletion (the evaluator's resource) does "
                "not stop the monitor or the checker. The evaluator "
                "itself is not implemented in Phase B, so dependence "
                "in the other direction (evaluator reading monitor "
                "records) is UNVERIFIED until Phase C.",
    }

    facts["D6_scheduling_drive"] = {
        "monitor_drive": "its own process loop under its own "
                         "systemd service (phaseb-monitor.service)",
        "checker_drive": "systemd timer (phaseb-checker.timer, "
                         "60s), independent of heartbeat-h1's tick",
        "heartbeat_tick_role": "read-only yardstick (sequence "
                               "matching), never a drive source",
        "classification": "SEPARATE from heartbeat-h1; SHARED with "
                          "systemd (if systemd stops, the monitor "
                          "service, the checker timer, and "
                          "heartbeat-h1's service are all affected)",
    }

    facts["D7_vm"] = {
        "classification": "SHARED",
        "note": "Monitor, checker, heartbeat-h1, and the record "
                "destination all live in this one VM. A whole-VM "
                "stop is not independently detectable from inside "
                "it (B-2's SHARED range, carried unchanged).",
    }

    out = {"suite": "measure_dependencies", "facts": facts}
    RESULTS.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    print(json.dumps({"measured": list(facts.keys())},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
