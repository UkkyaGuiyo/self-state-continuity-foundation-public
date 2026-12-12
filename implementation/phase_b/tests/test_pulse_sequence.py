#!/usr/bin/env python3
"""Boundary tests for the monitor's strict heartbeat-sequence
validation (EVP/1-20261206-146-REPLY revision item 3).

The heartbeat-h1 sequence is the yardstick of the record contract,
so it is accepted only as a JSON integer: booleans (a subclass of
int in Python), floats, numeric strings, negative values, a missing
key, and a null are all rejected. A rejected sequence is an
unexplained failure (section 3.2.2 UNKNOWN_CAUSE_FAILURE): it
changes neither axis and is never recorded as a normal sequence.

Writes test_pulse_sequence_results.json next to this file and exits
nonzero if any check fails. Stdlib only.
"""
import json
import sys
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent
PB = BASE.parent
RESULTS = BASE / "test_pulse_sequence_results.json"

sys.path.insert(0, str(PB))
import monitor  # noqa: E402
import signals  # noqa: E402

checks = []


def check(name, cond, detail=""):
    checks.append({"check": name, "pass": bool(cond), "detail": detail})
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}", flush=True)


def observe(tmp_pulse, content):
    if isinstance(content, str):
        tmp_pulse.write_text(content, encoding="utf-8")
    else:
        tmp_pulse.write_text(json.dumps(content), encoding="utf-8")
    return monitor.observe_pulse()


def main():
    d = Path(tempfile.mkdtemp(prefix="phaseb_pulse_"))
    pulse = d / "pulse.json"
    monitor.PULSE = pulse
    base = {"emitted_at_utc": "2026-12-06T00:00:00.000000Z",
            "nominal_interval_seconds": 60,
            "source_id": "test", "generation_id": "test"}

    # Valid sequences.
    kind, detail = observe(pulse, {**base, "sequence": 123})
    check("integer sequence accepted",
          kind == "explicit_available" and detail["hb_sequence"] == 123,
          f"kind={kind}")
    kind, detail = observe(pulse, {**base, "sequence": 0})
    check("zero sequence accepted (non-negative)",
          kind == "explicit_available" and detail["hb_sequence"] == 0)
    kind, detail = observe(pulse, {**base, "sequence": 2 ** 40})
    check("large integer sequence accepted",
          kind == "explicit_available" and
          detail["hb_sequence"] == 2 ** 40)

    # Invalid sequences: every one must be an unexplained failure
    # carrying no hb_sequence.
    invalid = [
        ("boolean true", True),
        ("boolean false", False),
        ("float 1.0", 1.0),
        ("float 1.5", 1.5),
        ("numeric string", "123"),
        ("negative integer", -1),
        ("null", None),
    ]
    for label, value in invalid:
        kind, detail = observe(pulse, {**base, "sequence": value})
        check(f"sequence rejected: {label}",
              kind == "unexplained_failure" and
              "hb_sequence" not in detail,
              f"kind={kind}")
    kind, detail = observe(pulse, dict(base))
    check("sequence rejected: key missing",
          kind == "unexplained_failure" and "hb_sequence" not in detail)
    kind, detail = observe(pulse, {"sequence": 5})
    check("sequence rejected: emitted_at_utc missing",
          kind == "unexplained_failure" and "hb_sequence" not in detail)
    kind, detail = observe(pulse, [1, 2, 3])
    check("pulse rejected: top level is not an object",
          kind == "unexplained_failure")
    kind, detail = observe(pulse, "{not json")
    check("pulse rejected: unparsable JSON",
          kind == "unexplained_failure")

    # Classification consequences: a rejected sequence is an
    # UNKNOWN_CAUSE_FAILURE (no axis changes, nothing recorded as a
    # sequence); a valid one is a RECOVERY signal.
    kind, detail = observe(pulse, {**base, "sequence": True})
    cls = signals.classify_observation(kind, detail)
    st = signals.apply_signal(signals.initial_state(), cls) \
        if cls is not None else signals.initial_state()
    check("rejected sequence classifies as UNKNOWN_CAUSE_FAILURE "
          "and changes no axis",
          cls == signals.UNKNOWN_CAUSE_FAILURE and
          st == signals.initial_state(),
          f"class={cls}")
    kind, detail = observe(pulse, {**base, "sequence": 7})
    cls = signals.classify_observation(kind, detail)
    check("valid sequence classifies as RECOVERY",
          cls == signals.RECOVERY, f"class={cls}")

    passed = sum(1 for c in checks if c["pass"])
    out = {"suite": "test_pulse_sequence", "total": len(checks),
           "passed": passed, "all_pass": passed == len(checks),
           "checks": checks}
    RESULTS.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    print(json.dumps({"total": len(checks), "passed": passed,
                      "all_pass": out["all_pass"]}, ensure_ascii=False))
    return 0 if out["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
