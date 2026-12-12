#!/usr/bin/env python3
"""Unit tests for signals.py: the section 3.2.3 mapping table,
including the EXPLICIT_DEPLETION row (which no live source in this
environment emits; verified here with synthetic signals only).

Deterministic, stdlib only. Run: python3 test_signals.py
Writes test_signals_results.json next to this file and exits 0 only
if every case passes.
"""
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE.parent))

import signals  # noqa: E402

RESULTS = BASE / "test_signals_results.json"
cases = []


def check(name, got, want):
    ok = got == want
    cases.append({"case": name, "pass": ok, "got": got, "want": want})
    return ok


def main():
    s0 = signals.initial_state()
    check("initial state is UNKNOWN/UNKNOWN", s0,
          {"availability": "UNKNOWN", "depletion": "UNKNOWN"})

    # Section 3.2.3 mapping table, one row at a time.
    s = signals.apply_signal(s0, signals.EXPLICIT_DEPLETION)
    check("explicit depletion -> UNAVAILABLE / DEPLETION_CONFIRMED", s,
          {"availability": "UNAVAILABLE", "depletion": "DEPLETION_CONFIRMED"})

    s = signals.apply_signal(s0, signals.TEMPORARY_UNAVAILABLE)
    check("temporary unavailable -> UNAVAILABLE / depletion unchanged (UNKNOWN)", s,
          {"availability": "UNAVAILABLE", "depletion": "UNKNOWN"})

    s = signals.apply_signal(
        {"availability": "UNAVAILABLE", "depletion": "DEPLETION_CONFIRMED"},
        signals.TEMPORARY_UNAVAILABLE)
    check("temporary unavailable does not clear a confirmed depletion", s,
          {"availability": "UNAVAILABLE", "depletion": "DEPLETION_CONFIRMED"})

    s = signals.apply_signal(
        {"availability": "AVAILABLE", "depletion": "NOT_DEPLETED_CONFIRMED"},
        signals.UNKNOWN_CAUSE_FAILURE)
    check("unknown-cause failure changes neither axis", s,
          {"availability": "AVAILABLE", "depletion": "NOT_DEPLETED_CONFIRMED"})

    s = signals.apply_signal(
        {"availability": "UNAVAILABLE", "depletion": "DEPLETION_CONFIRMED"},
        signals.RECOVERY)
    check("recovery -> AVAILABLE / NOT_DEPLETED_CONFIRMED", s,
          {"availability": "AVAILABLE", "depletion": "NOT_DEPLETED_CONFIRMED"})

    # Repetition never upgrades a classification (section 3.2.2):
    # repeated temporary-unavailable signals must not confirm depletion.
    s = s0
    for _ in range(5):
        s = signals.apply_signal(s, signals.TEMPORARY_UNAVAILABLE)
    check("repeated temporary unavailable never confirms depletion", s,
          {"availability": "UNAVAILABLE", "depletion": "UNKNOWN"})

    # UNKNOWN depletion is not evidence of non-depletion (section 3.1):
    # the only value that records non-depletion is NOT_DEPLETED_CONFIRMED,
    # reachable only via RECOVERY or EXPLICIT_DEPLETION's counterpart.
    s = signals.apply_signal(s0, signals.UNKNOWN_CAUSE_FAILURE)
    check("unknown-cause failure from initial keeps UNKNOWN/UNKNOWN", s,
          {"availability": "UNKNOWN", "depletion": "UNKNOWN"})

    # Input state is never mutated.
    before = dict(s0)
    signals.apply_signal(s0, signals.EXPLICIT_DEPLETION)
    check("apply_signal does not mutate its input", s0, before)

    # classify_observation conventions.
    check("classify explicit_depletion",
          signals.classify_observation("explicit_depletion", {}),
          signals.EXPLICIT_DEPLETION)
    check("classify explicit_error",
          signals.classify_observation("explicit_error", {}),
          signals.TEMPORARY_UNAVAILABLE)
    check("classify explicit_available",
          signals.classify_observation("explicit_available", {}),
          signals.RECOVERY)
    check("classify unexplained_failure",
          signals.classify_observation("unexplained_failure", {}),
          signals.UNKNOWN_CAUSE_FAILURE)
    check("classify fact -> no signal",
          signals.classify_observation("fact", {}), None)

    # Invalid inputs raise instead of being silently classified.
    for name, fn in [
        ("apply_signal rejects an unknown class",
         lambda: signals.apply_signal(s0, "SOMETHING_ELSE")),
        ("classify_observation rejects an unknown kind",
         lambda: signals.classify_observation("guess", {})),
    ]:
        try:
            fn()
            check(name, "no exception", "ValueError")
        except ValueError:
            check(name, "ValueError", "ValueError")

    passed = sum(1 for c in cases if c["pass"])
    out = {"suite": "test_signals", "total": len(cases), "passed": passed,
           "all_pass": passed == len(cases), "cases": cases}
    RESULTS.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    print(json.dumps({"total": len(cases), "passed": passed,
                      "all_pass": out["all_pass"]}, ensure_ascii=False))
    return 0 if out["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
