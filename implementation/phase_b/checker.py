#!/usr/bin/env python3
"""Liveness checker, production form (Phase B).

Deterministic, stdlib only. One checker run:
1. Reads the monitor unit's systemd state (the stop determination
   authority; addendum v10 F-07 item 2: stop is determined by the
   systemd state, never by counting missed records).
2. Verifies both logs strictly (Fail Closed, A-01 / A-01-2): if
   either log cannot be read or its hash chain does not verify, no
   judgment is made, nothing is appended, the logs are reported as
   quarantined, and the exit code is 3.
3. Otherwise applies the record contract:
   - absence past expected_next_at is first recorded as a gap
     CANDIDATE (GAP_CANDIDATE), which is not a stop determination;
   - STOPPED_CONFIRMED requires the systemd state to be inactive or
     failed in addition to the absence; it opens a gap
     (GAP_OPENED, OPEN_GAP method);
   - late arrivals never rewrite a candidate or gap record: the
     resolution/closing events carry the late-arrival record list
     and the still-missing slots, so filled and unfilled parts of a
     window stay distinguishable from the appended records.

Timestamp definitions (carried from the preflight, F-07-3):
- expected_next_at: last normal record time + expected interval.
- gap_start: the logical start of a gap; equals expected_next_at.
- detected_at: when this checker detected the absence.
- gap_opened_at: when the append processing for the GAP_OPENED
  event begins (captured immediately before the append call; not
  the time the write to storage completed).
- gap_end: the observed_at of the first normal record after a gap.
  A normal record is one written on time; records that were
  observed inside the window but landed late (flushed from the
  monitor's queue) are late arrivals, not the gap end, and a
  candidate or gap is not resolved/closed until a normal record
  has landed.

A record is a late arrival when written_at - observed_at exceeds
half the expected interval: it was observed inside a window but
landed in the log afterwards. Expected record slots inside a window
are the base record's observed_at + k * interval; a slot is filled
when a record observed inside the window falls within half an
interval of it (the record that ends the window does not fill it).

Files this program creates (the gap log, the result file) carry an
explicit mode (FILE_MODE, 0660) set by the program itself, the same
statement the monitor makes -- the mode is not left to the process
umask, and the systemd unit additionally states UMask=0007.

Revision 1.2 (EVP/1-20261206-151-REPLY, REVISE condition C-2):
the result file is written through the same safe atomic_write as
the monitor's -- the temporary file is created by mkstemp at mode
0600 with the descriptor held for the whole write, the final mode
is set only once the content is complete, then fsync, then the
rename -- instead of writing at the umask's mode and chmod'ing
afterwards. The gap log is likewise created at 0600 on open and
raised to FILE_MODE before any event is written.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
RT = Path(os.environ.get("PHASEB_RUNTIME", str(BASE / "runtime")))
LOG = RT / "monitor_log.jsonl"
GAPLOG = RT / "gap_log.jsonl"
RESULT = RT / "checker_last.json"

INTERVAL = float(os.environ.get("PHASEB_INTERVAL", "60"))
# Detection grace: the checker itself runs on a 60-second timer, so
# detection inherently lags; the grace only avoids recording a
# candidate for a record that is landing at the boundary. It is a
# detection parameter, not a stop threshold (no count-based stop
# determination exists anywhere in this program).
GRACE = float(os.environ.get("PHASEB_DETECTION_GRACE", "10"))
UNIT = os.environ.get("PHASEB_MONITOR_UNIT", "phaseb-monitor.service")
CHECKER_VERSION = "phaseb-checker/1.2"
# Mode of every file this program creates; see the module docstring.
FILE_MODE = 0o660

EXIT_INTEGRITY_FAILURE = 3


class IntegrityError(Exception):
    """A log failed to load or its hash chain did not verify."""


def now_iso(epoch=None):
    t = time.time() if epoch is None else epoch
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + \
        f".{int((t % 1) * 1000):03d}Z"


def canon(d):
    return json.dumps(d, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def atomic_write(path, data):
    """Write `data` to `path` atomically, with no readable window.

    The temporary file is created by mkstemp, which makes it mode
    0600 regardless of the process umask, and the descriptor is
    held for the whole write: while the content is being written
    the file stays 0600, so there is no window in which another
    user can read a partially written file. The final mode
    (FILE_MODE) is set only once the content is complete, the
    file is fsync'ed, and then it is renamed over the target. On
    any failure the target is left untouched and the temporary
    file is removed. Identical in form to the monitor's.
    """
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                    prefix=path.name + ".",
                                    suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), FILE_MODE)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def load_records(path):
    """Strict loader (A-01-2 form): existence and reading in a single
    try. A missing file is an empty log. Any read or parse failure
    returns (None, description): the log is quarantined."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return [], None
    except (OSError, UnicodeDecodeError) as e:
        return None, f"read failure: {e}"
    records = []
    for i, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as e:
            return None, f"parse failure at line {i}: {e}"
        if not isinstance(rec, dict):
            return None, f"line {i} is not a JSON object"
        records.append(rec)
    return records, None


def chain_error(records):
    prev = "GENESIS"
    for i, r in enumerate(records, 1):
        if r.get("prev_hash") != prev:
            return f"record {i}: prev_hash mismatch"
        body = {k: v for k, v in r.items() if k != "hash"}
        if hashlib.sha256(canon(body).encode("utf-8")).hexdigest() != \
                r.get("hash"):
            return f"record {i}: hash mismatch"
        prev = r["hash"]
    return None


def append_gap_event(ev):
    """Append one gap event, Fail Closed: the gap history is
    re-loaded and re-verified at the point of use; an event is never
    chained onto an unverified history."""
    existing, err = load_records(GAPLOG)
    if err is not None:
        raise IntegrityError(f"gap_log: {err}")
    cerr = chain_error(existing)
    if cerr is not None:
        raise IntegrityError(f"gap_log chain: {cerr}")
    prev = existing[-1]["hash"] if existing else "GENESIS"
    ev["prev_hash"] = prev
    ev["hash"] = hashlib.sha256(canon(ev).encode("utf-8")).hexdigest()
    RT.mkdir(parents=True, exist_ok=True)
    # Created at 0600 on open (not at the umask's mode) and raised
    # to FILE_MODE before any content is written.
    fd = os.open(GAPLOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        os.fchmod(f.fileno(), FILE_MODE)
        f.write(canon(ev) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return ev


def read_systemd_state():
    """Return (state_dict_or_None, error_or_None).

    Production source: `systemctl show` (read-only). Lab source:
    PHASEB_SYSTEMD_MODE=file with PHASEB_SYSTEMD_STATE_FILE holding
    a JSON object with ActiveState/SubState, standing in for the
    same query result so the identical judgment path is exercised.
    A source failure is reported, never silently replaced: stop
    determination then stays UNKNOWN.
    """
    mode = os.environ.get("PHASEB_SYSTEMD_MODE", "systemctl")
    if mode == "file":
        p = os.environ.get("PHASEB_SYSTEMD_STATE_FILE")
        if not p:
            return None, "PHASEB_SYSTEMD_STATE_FILE is not set"
        try:
            d = json.loads(Path(p).read_text(encoding="utf-8"))
            return {"ActiveState": d.get("ActiveState"),
                    "SubState": d.get("SubState"),
                    "source": "file"}, None
        except Exception as e:
            return None, f"state file read failure: {e}"
    try:
        cp = subprocess.run(
            ["systemctl", "show", UNIT,
             "--property=ActiveState,SubState,LoadState"],
            capture_output=True, text=True, timeout=15)
    except Exception as e:
        return None, f"systemctl invocation failure: {e}"
    if cp.returncode != 0:
        return None, ("systemctl show failed: " +
                      (cp.stderr or cp.stdout).strip()[:200])
    state = {"source": "systemctl"}
    for line in cp.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            state[k] = v
    if state.get("LoadState") == "not-found":
        return None, f"unit {UNIT} not found via systemctl"
    return state, None


def open_items(events):
    """Return (open_gap, open_candidate): the unresolved GAP_OPENED
    event and the unresolved, unabsorbed GAP_CANDIDATE event."""
    opened_gap = None
    opened_cand = None
    absorbed = set()
    for e in events:
        ev = e.get("event")
        if ev == "GAP_OPENED":
            opened_gap = e
            if e.get("candidate_gap_id"):
                absorbed.add(e["candidate_gap_id"])
        elif ev == "GAP_CLOSED":
            if opened_gap and e["gap_id"] == opened_gap["gap_id"]:
                opened_gap = None
        elif ev == "GAP_CANDIDATE":
            opened_cand = e
        elif ev == "GAP_CANDIDATE_RESOLVED":
            if opened_cand and e["gap_id"] == opened_cand["gap_id"]:
                opened_cand = None
    if opened_cand is not None and opened_cand["gap_id"] in absorbed:
        opened_cand = None
    return opened_gap, opened_cand


def window_analysis(base_epoch, window_start, window_end, records):
    """Slot coverage of [window_start, window_end).

    Expected slots: base_epoch + k*INTERVAL (k >= 1) strictly inside
    the window. A slot is filled when a record's observed_epoch is
    within INTERVAL/2 of it. Returns (late_arrivals, still_missing):
    late arrivals are the seqs of records observed inside the window
    whose append lagged observation by more than INTERVAL/2;
    still_missing are the unfilled slots' ISO times.
    """
    in_window = [r for r in records
                 if window_start <= r["observed_epoch"] < window_end]
    late = [r["seq"] for r in in_window
            if r["written_epoch"] - r["observed_epoch"] > INTERVAL / 2]
    slots = []
    t = base_epoch + INTERVAL
    while t < window_end:
        slots.append(t)
        t += INTERVAL
    missing = []
    for s in slots:
        if not any(abs(r["observed_epoch"] - s) < INTERVAL / 2
                   for r in in_window):
            missing.append(now_iso(s))
    return late, missing


def first_resumption(records, base_seq):
    """The first record after base_seq that was written on time
    (append lag within half the interval), or None when every new
    record so far is a late arrival still flushing from the
    monitor's queue. Resolution/closing waits for a normal record:
    a late arrival observed at a window's first slot would
    otherwise collapse the window to zero length."""
    for r in records:
        if r["seq"] > base_seq and \
                r["written_epoch"] - r["observed_epoch"] <= INTERVAL / 2:
            return r
    return None


def integrity_failure_result(now, problems, m_ok, g_ok, n_records):
    return {
        "checker_version": CHECKER_VERSION,
        "checked_at": now_iso(now),
        "monitor_status": "UNKNOWN",
        "integrity_ok": False,
        "quarantined": True,
        "integrity_error": "; ".join(problems),
        "monitor_chain_ok": m_ok,
        "gap_chain_ok": g_ok,
        "records": n_records,
        "systemd_state": None,
        "action": "NONE",
        "open_gap": None,
        "open_candidate": None,
    }


def main():
    now = time.time()
    systemd_state, systemd_err = read_systemd_state()

    records, m_err = load_records(LOG)
    events, g_err = load_records(GAPLOG)
    m_chain_err = chain_error(records) if records is not None else None
    g_chain_err = chain_error(events) if events is not None else None
    m_ok = records is not None and m_chain_err is None
    g_ok = events is not None and g_chain_err is None
    problems = []
    if m_err is not None:
        problems.append(f"monitor_log: {m_err}")
    elif m_chain_err is not None:
        problems.append(f"monitor_log chain: {m_chain_err}")
    if g_err is not None:
        problems.append(f"gap_log: {g_err}")
    elif g_chain_err is not None:
        problems.append(f"gap_log chain: {g_chain_err}")
    if problems:
        result = integrity_failure_result(
            now, problems, m_ok, g_ok,
            len(records) if records is not None else 0)
        print(json.dumps(result, ensure_ascii=False))
        return EXIT_INTEGRITY_FAILURE

    actions = []
    og, oc = open_items(events)
    last = records[-1] if records else None

    def systemd_stopped():
        return (systemd_state is not None and
                systemd_state.get("ActiveState") in ("inactive", "failed"))

    try:
        # --- Close an open gap when a normal record has resumed.
        first = first_resumption(records, og["last_record_seq"]) \
            if og is not None else None
        if og is not None and first is not None:
            base_epoch = og["last_record_epoch"]
            late, missing = window_analysis(
                base_epoch, og["gap_start_epoch"], first["observed_epoch"],
                records)
            ev = {
                "event": "GAP_CLOSED",
                "gap_id": og["gap_id"],
                "status": "CLOSED",
                "candidate_gap_id": og.get("candidate_gap_id"),
                "expected_next_at": og["expected_next_at"],
                "gap_start": og["gap_start"],
                "gap_start_epoch": og["gap_start_epoch"],
                "gap_end": first["observed_at"],
                "gap_end_epoch": first["observed_epoch"],
                "gap_end_seq": first["seq"],
                "closed_at": now_iso(now),
                "detected_at": og["detected_at"],
                "gap_opened_at": og.get("gap_opened_at"),
                "late_arrivals": late,
                "still_missing": missing,
            }
            append_gap_event(ev)
            actions.append("GAP_CLOSED")
            if og.get("candidate_gap_id"):
                ev2 = {
                    "event": "GAP_CANDIDATE_RESOLVED",
                    "gap_id": og["candidate_gap_id"],
                    "status": "RESOLVED_BY_GAP_CLOSE",
                    "resolved_at": now_iso(now),
                    "late_arrivals": late,
                    "still_missing": missing,
                }
                append_gap_event(ev2)
                actions.append("GAP_CANDIDATE_RESOLVED")
            og = None
            oc = None
            events, _ = load_records(GAPLOG)

        # --- Resolve an open candidate when a normal record lands.
        first = first_resumption(records, oc["last_record_seq"]) \
            if (og is None and oc is not None) else None
        if og is None and oc is not None and first is not None:
            late, missing = window_analysis(
                oc["last_record_epoch"], oc["gap_start_epoch"],
                first["observed_epoch"], records)
            ev = {
                "event": "GAP_CANDIDATE_RESOLVED",
                "gap_id": oc["gap_id"],
                "status": "RESOLVED",
                "resolved_at": now_iso(now),
                "resolved_by_seq": first["seq"],
                "late_arrivals": late,
                "still_missing": missing,
            }
            append_gap_event(ev)
            actions.append("GAP_CANDIDATE_RESOLVED")
            oc = None
            events, _ = load_records(GAPLOG)

        # --- Fresh assessment against the current last record.
        if og is None and last is not None:
            expected_next = last["observed_epoch"] + INTERVAL
            absent = now > expected_next + GRACE
            if absent and systemd_stopped():
                n_opened = len([e for e in events
                                if e["event"] == "GAP_OPENED"])
                ev = {
                    "event": "GAP_OPENED",
                    "gap_id": f"gap-{n_opened + 1}",
                    "status": "OPEN",
                    "candidate_gap_id": oc["gap_id"] if oc else None,
                    "last_record_seq": last["seq"],
                    "last_record_at": last["observed_at"],
                    "last_record_epoch": last["observed_epoch"],
                    "expected_next_at": now_iso(expected_next),
                    "gap_start": now_iso(expected_next),
                    "gap_start_epoch": round(expected_next, 3),
                    "detected_at": now_iso(now),
                    "basis": "systemd ActiveState is "
                             f"{systemd_state.get('ActiveState')} and no "
                             "record past expected_next_at",
                    "systemd_state": systemd_state,
                }
                ev["gap_opened_at"] = now_iso()
                append_gap_event(ev)
                actions.append("GAP_OPENED")
                og = ev
                oc = None
            elif absent and oc is None:
                n_cand = len([e for e in events
                              if e["event"] == "GAP_CANDIDATE"])
                ev = {
                    "event": "GAP_CANDIDATE",
                    "gap_id": f"cand-{n_cand + 1}",
                    "status": "CANDIDATE",
                    "last_record_seq": last["seq"],
                    "last_record_at": last["observed_at"],
                    "last_record_epoch": last["observed_epoch"],
                    "expected_next_at": now_iso(expected_next),
                    "gap_start": now_iso(expected_next),
                    "gap_start_epoch": round(expected_next, 3),
                    "detected_at": now_iso(now),
                    "basis": "no record past expected_next_at; this is "
                             "a candidate, not a stop determination",
                    "systemd_state": systemd_state,
                }
                append_gap_event(ev)
                actions.append("GAP_CANDIDATE")
                oc = ev
    except IntegrityError as e:
        result = integrity_failure_result(
            now, [f"gap_log at append: {e}"], m_ok, False, len(records))
        print(json.dumps(result, ensure_ascii=False))
        return EXIT_INTEGRITY_FAILURE

    if last is None:
        monitor_status = "UNKNOWN"
        age = None
    else:
        expected_next = last["observed_epoch"] + INTERVAL
        age = round(now - last["observed_epoch"], 3)
        if og is not None:
            monitor_status = "STOPPED_CONFIRMED"
        elif now <= expected_next + GRACE:
            monitor_status = "RUNNING"
        elif systemd_err is not None:
            monitor_status = "UNKNOWN"
        else:
            monitor_status = "STALE_UNCONFIRMED"

    result = {
        "checker_version": CHECKER_VERSION,
        "checked_at": now_iso(now),
        "monitor_status": monitor_status,
        "integrity_ok": True,
        "quarantined": False,
        "integrity_error": None,
        "monitor_chain_ok": m_ok,
        "gap_chain_ok": g_ok,
        "records": len(records) if records else 0,
        "last_record_seq": last["seq"] if last else None,
        "last_record_at": last["observed_at"] if last else None,
        "last_record_age_seconds": age,
        "last_hb_sequence": last["hb_sequence"] if last else None,
        "systemd_state": systemd_state,
        "systemd_state_error": systemd_err,
        "open_gap": og["gap_id"] if og else None,
        "open_candidate": oc["gap_id"] if oc else None,
        "action": ",".join(actions) if actions else "NONE",
    }
    RT.mkdir(parents=True, exist_ok=True)
    atomic_write(RESULT, canon(result))
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
