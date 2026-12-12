#!/usr/bin/env python3
"""External monitor, production form (Phase B: resource observation).

Implements addendum v10 section 3.6: an observation/recording-only
mechanism independent of the evaluator. It performs no evaluation,
no candidate selection, and no derivation. It records only observed
facts: resource-state observations (signals classified per section
3.2.2, state kept on the two axes of section 3.2.3), the observed
heartbeat-h1 progression (the yardstick of the record contract), and
record continuity of its own log.

Record contract (fixed in Phase B): expected interval 60 seconds;
each record carries the heartbeat-h1 sequence it observed. Records
are append-only and hash-chained; past records are never modified.
seq / prev_hash / hash / written_at are stamped at append time, so a
record whose append was delayed (log lock held, process suspended)
keeps its original observed_at and is identifiable as a late arrival
by written_at - observed_at.

Revision 1.1 (EVP/1-20261206-146-REPLY, REVISE items):
- Every observation payload carries a stable observation_id,
  computed once when the payload is built and carried unchanged in
  the queue and in the appended record. On restart, queued payloads
  whose observation_id is already in the log are dropped, never
  re-appended: a crash after a successful append but before the
  queue file was rewritten cannot register the same observation
  twice.
- Restart restoration covers the unappended queue as well as the
  log tail: the resource states and the heartbeat-sequence baseline
  are restored through the last queued observation, in queue order,
  so the next record's advance and states continue from the true
  last observation (appended or not).
- The pending-queue load is Fail Closed: a read, parse, or shape
  failure is reported as an explicit startup failure (exit code 3,
  quarantined report in monitor_error.json, the queue file left
  untouched). It is never silently treated as an empty queue.
- The heartbeat sequence is validated strictly: it must be a JSON
  integer (booleans, floats, strings, and negative values are
  rejected). An invalid sequence is an unexplained failure and is
  never recorded as a normal sequence.
- evaluator_state is recorded as NOT_IMPLEMENTED in Phase B (see
  build_payload): per addendum section 5.1, UNKNOWN means an
  evaluation ran but reached no confirmed conclusion, and NOT_RUN
  (section 1.7, layer 2) is the episode-level state for an existing
  evaluator whose run never started. Neither applies when no
  evaluator exists.

Revision 1.2 (EVP/1-20261206-149-REPLY, REVISE items 2-B and 4-B):
- The pending-queue load validates every item's full structure
  (validate_pending_item): the observation_id's type and format,
  the presence of every required field, the resources structure,
  each resource's two-axis values and their consistency as a pair,
  the hb_sequence type and range, and consistency with the record
  schema. Revision 1.1 checked only the outer shape (a JSON list of
  objects carrying an observation_id), so an item with a malformed
  interior was accepted at load and could fail later, inside state
  restoration. Any structurally invalid item now takes the same
  Fail Closed path as a read or parse failure.
- Files the monitor creates carry an explicit mode (FILE_MODE,
  0660) set by the program itself, not left to the process umask;
  the systemd units additionally state UMask=0007. The mode is a
  property of the implementation, so it holds however the process
  was launched.

Revision 1.3 (EVP/1-20261206-151-REPLY, REVISE conditions C-1/C-2):
- The queue validation now also verifies the observation_id
  against the payload's content: the id is recomputed from the
  item with the id field removed, under the same canonicalisation
  build_payload uses, and a mismatch is refused on the Fail
  Closed path. Revision 1.2 checked only the id's format, so an
  item whose content had been altered while its id was left
  standing passed validation although no monitor wrote it.
- atomic_write no longer writes the content first and chmods
  afterwards (under a permissive umask the temporary file sat at
  the umask's mode, readable, until the chmod landed). The
  temporary file is created by mkstemp at mode 0600 with the
  descriptor held for the whole write; the final mode is set only
  once the content is complete, the file is fsync'ed, and then it
  is renamed over the target. A failure removes the temporary
  file. The pid file likewise has its mode set before any content
  is written, and the log is created at 0600 on open.

Deterministic; depends on nothing beyond the standard library and
the bundled local module signals. No network, no model usage, no
LLM. State updates are mechanical application of the 3.2.3 table.
"""
import fcntl
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import signals  # noqa: E402

BASE = Path(__file__).resolve().parent
RT = Path(os.environ.get("PHASEB_RUNTIME", str(BASE / "runtime")))
LOG = RT / "monitor_log.jsonl"
LATEST = RT / "monitor_latest.json"
PIDF = RT / "monitor.pid"
PENDING = RT / "monitor_pending.json"
PULSE = Path(os.environ.get(
    "PHASEB_PULSE_PATH", "~/vestard-ops/heartbeat-h1/pulse.json"))

INTERVAL = float(os.environ.get("PHASEB_INTERVAL", "60"))
MONITOR_VERSION = "phaseb-monitor/1.3"
# Mode of every file this program creates (the log, the pending
# queue, the latest-record copy, the error report, the pid file).
# Stated explicitly and applied by the program itself: left to the
# process umask, the same build would create differently-shaped
# files under different launchers. 0660 keeps the runtime records
# to the service user and its group. The systemd units also state
# UMask=0007 as a second, launcher-side statement of the same shape.
FILE_MODE = 0o660
RECORD_SCHEMA = "PHASE-B-MONITOR-RECORD/1.1"
OBS_CONTRACT = "PHASE-B-OBS/1.0"
ADDENDUM = "design_addendum_v10"
ERRORF = RT / "monitor_error.json"
EXIT_PENDING_FAILURE = 3

# Resources with no observation contract in this environment
# (addendum sections 3.2 and 3.2.1). They are recorded every cycle as
# UNKNOWN on both axes, with the reason, and are never collected.
NO_CONTRACT_RESOURCES = {
    "ai_quota": "no platform-side explicit signal is obtainable from "
                "this environment; no observation contract",
    "context_capacity": "no observation contract (addendum 3.2.1)",
    "money": "no connection to budget/balance records in Phase B",
    "user_confirmation": "no source of pending-confirmation facts in "
                         "the isolated environment; facts-only resource, "
                         "excluded from depletion judgment (addendum 3.2)",
}
COLLECTED_RESOURCES = ("pulse_source", "record_storage")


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
    user can read a partially written file. (The rev3 form wrote
    the file at the umask's mode and chmod'ed it afterwards; under
    umask 0022 the temporary file was world-readable until the
    chmod landed.) The final mode (FILE_MODE) is set only once
    the content is complete, the file is fsync'ed, and then it is
    renamed over the target. On any failure the target is left
    untouched and the temporary file is removed.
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


def compute_observation_id(payload):
    """The stable observation identity of a payload: 'obs-' plus
    the SHA-256 of the canonical form of the payload with the
    observation_id field itself removed. build_payload stamps it
    at build time; validate_pending_item recomputes it, so an id
    is accepted only when it is the id of this exact content."""
    body = {k: v for k, v in payload.items() if k != "observation_id"}
    return "obs-" + hashlib.sha256(canon(body).encode("utf-8")).hexdigest()


OBSERVATION_ID_RE = re.compile(r"^obs-[0-9a-f]{64}$")
AVAILABILITY_VALUES = (signals.AVAILABLE, signals.UNAVAILABLE,
                       signals.UNKNOWN)
DEPLETION_VALUES = (signals.DEPLETION_CONFIRMED,
                    signals.NOT_DEPLETED_CONFIRMED, signals.UNKNOWN)
ALL_RESOURCES = COLLECTED_RESOURCES + tuple(NO_CONTRACT_RESOURCES)
PENDING_REQUIRED_FIELDS = (
    "record_schema", "monitor_version", "addendum",
    "observation_contract", "observed_at", "observed_epoch",
    "monitor_pid", "interval_seconds", "hb_sequence",
    "hb_advance_since_previous_record", "signals_applied",
    "resources", "evaluator_state", "observation_id",
)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def validate_pending_item(item):
    """Full structural validation of one queued payload.

    Returns None when the item is a payload this monitor could
    have written (the shape build_payload produces), else a
    description of the first defect. The queue is the restoration
    baseline: an item whose interior is malformed must be refused
    here, at load, not discovered later as an exception inside
    state restoration (initial_states reads resources and
    hb_sequence out of every queued item). The checks mirror the
    record contract: the observation_id's type and format, and --
    since revision 1.3 -- its agreement with the item's content
    (the id recomputed from the payload with the id field removed
    must equal the stored id, so an item whose content was altered
    while its id was left standing is refused here, not trusted),
    every required field present, consistency with the record schema and
    the observation contract, the hb_sequence held to the same
    strict integer rule as the pulse itself, the signals list's
    shape, and the resources structure -- every resource present,
    both axes present, each axis value in its section 3.2.3 set,
    and the pair consistent (a pair the 3.2.3 mapping can never
    produce is not a state this monitor recorded: AVAILABLE arises
    only together with NOT_DEPLETED_CONFIRMED, and while the
    availability axis is UNKNOWN the depletion axis cannot have
    moved). Resources without an observation contract must still
    sit at UNKNOWN on both axes, with their reason.
    """
    oid = item.get("observation_id")
    if not isinstance(oid, str) or not OBSERVATION_ID_RE.match(oid):
        return "observation_id is missing or not of the form " \
               "obs-<64 lowercase hex>"
    if compute_observation_id(item) != oid:
        return "observation_id does not match the payload content " \
               "hash (content altered, or id not computed from " \
               "this content)"
    for field in PENDING_REQUIRED_FIELDS:
        if field not in item:
            return f"required field missing: {field}"
    if item["record_schema"] != RECORD_SCHEMA:
        return f"record_schema mismatch: {item['record_schema']!r}"
    if item["observation_contract"] != OBS_CONTRACT:
        return "observation_contract mismatch: " \
               f"{item['observation_contract']!r}"
    if not isinstance(item["monitor_version"], str):
        return "monitor_version is not a string"
    if not isinstance(item["addendum"], str):
        return "addendum is not a string"
    if not isinstance(item["observed_at"], str):
        return "observed_at is not a string"
    if not _is_num(item["observed_epoch"]):
        return "observed_epoch is not a number"
    if not _is_int(item["monitor_pid"]):
        return "monitor_pid is not an integer"
    if not _is_num(item["interval_seconds"]):
        return "interval_seconds is not a number"
    hb = item["hb_sequence"]
    if hb is not None and (not _is_int(hb) or hb < 0):
        return f"hb_sequence is not a non-negative integer: {hb!r}"
    adv = item["hb_advance_since_previous_record"]
    if adv is not None and not _is_int(adv):
        return "hb_advance_since_previous_record is not an " \
               f"integer: {adv!r}"
    applied = item["signals_applied"]
    if not isinstance(applied, list):
        return "signals_applied is not a list"
    for entry in applied:
        if not isinstance(entry, dict):
            return "signals_applied entry is not an object"
        if not isinstance(entry.get("resource"), str):
            return "signals_applied entry resource is not a string"
        if not isinstance(entry.get("kind"), str):
            return "signals_applied entry kind is not a string"
        cls = entry.get("signal_class")
        if cls is not None and cls not in signals.SIGNAL_CLASSES:
            return f"signals_applied entry signal_class unknown: " \
                   f"{cls!r}"
        if not isinstance(entry.get("detail"), dict):
            return "signals_applied entry detail is not an object"
    resources = item["resources"]
    if not isinstance(resources, dict):
        return "resources is not an object"
    if set(resources) != set(ALL_RESOURCES):
        return "resources keys do not match the resource set"
    for name in ALL_RESOURCES:
        r = resources[name]
        if not isinstance(r, dict):
            return f"resources.{name} is not an object"
        if "availability" not in r or "depletion" not in r:
            return f"resources.{name} lacks one of the two axes"
        av, de = r["availability"], r["depletion"]
        if av not in AVAILABILITY_VALUES:
            return f"resources.{name}.availability unknown: {av!r}"
        if de not in DEPLETION_VALUES:
            return f"resources.{name}.depletion unknown: {de!r}"
        if av == signals.AVAILABLE and \
                de != signals.NOT_DEPLETED_CONFIRMED:
            return f"resources.{name}: AVAILABLE without " \
                   "NOT_DEPLETED_CONFIRMED is not a state the " \
                   "3.2.3 mapping produces"
        if av == signals.UNKNOWN and de != signals.UNKNOWN:
            return f"resources.{name}: depletion moved while " \
                   "availability is UNKNOWN is not a state the " \
                   "3.2.3 mapping produces"
        if name in COLLECTED_RESOURCES:
            if r.get("observation_contract") != OBS_CONTRACT:
                return f"resources.{name}.observation_contract " \
                       "mismatch"
        else:
            if r.get("observation_contract") is not None:
                return f"resources.{name} has an observation " \
                       "contract but is a no-contract resource"
            if not isinstance(r.get("not_collected_reason"), str):
                return f"resources.{name}.not_collected_reason " \
                       "is not a string"
            if av != signals.UNKNOWN or de != signals.UNKNOWN:
                return f"resources.{name} is a no-contract " \
                       "resource but is not UNKNOWN on both axes"
    es = item["evaluator_state"]
    if not isinstance(es, dict) or \
            not isinstance(es.get("status"), str) or \
            not isinstance(es.get("reason"), str):
        return "evaluator_state is not an object with string " \
               "status and reason"
    return None


def load_pending():
    """Load the unappended-observation queue, Fail Closed.

    Returns (items, None) on success; a missing file is an empty
    queue. Any read, parse, or structural failure returns
    (None, description): the caller must treat the queue as
    quarantined and refuse to start, never as an empty queue --
    silently dropping queued observations would lose records and
    corrupt the restoration baseline. Every queued item is fully
    validated (validate_pending_item); an item that could not have
    been written by this monitor -- including one without a usable
    observation_id, which could not be deduplicated -- is a
    failure of the whole queue.
    """
    try:
        text = PENDING.read_text(encoding="utf-8")
    except FileNotFoundError:
        return [], None
    except (OSError, UnicodeDecodeError) as e:
        return None, f"pending queue read failure: {e}"
    try:
        d = json.loads(text)
    except json.JSONDecodeError as e:
        return None, f"pending queue parse failure: {e}"
    if not isinstance(d, list) or \
            any(not isinstance(x, dict) for x in d):
        return None, "pending queue is not a list of objects"
    for i, item in enumerate(d):
        err = validate_pending_item(item)
        if err is not None:
            return None, f"pending queue item {i}: {err}"
    return d, None


def load_appended_ids():
    """The observation_ids already registered in the log.

    Used at startup to drop queued payloads that were appended by a
    previous process instance whose queue-file rewrite never
    happened (crash between the append and save_pending)."""
    ids = set()
    try:
        text = LOG.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ids
    for line in text.splitlines():
        if line.strip():
            oid = json.loads(line).get("observation_id")
            if oid is not None:
                ids.add(oid)
    return ids


def save_pending(items):
    atomic_write(PENDING, json.dumps(items, ensure_ascii=False))


def last_log_state():
    """(seq, hash) of the log tail; (0, 'GENESIS') when empty."""
    try:
        text = LOG.read_text(encoding="utf-8")
    except FileNotFoundError:
        return 0, "GENESIS"
    last = None
    for line in text.splitlines():
        if line.strip():
            last = json.loads(line)
    if last is None:
        return 0, "GENESIS"
    return int(last["seq"]), last["hash"]


def last_record():
    try:
        text = LOG.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    last = None
    for line in text.splitlines():
        if line.strip():
            last = json.loads(line)
    return last


def observe_pulse():
    """One observation of the heartbeat-h1 pulse source.

    Returns (kind, detail): kind follows the signals.classify_observation
    conventions. A readable, well-formed pulse is an availability
    signal from the source (section 3.2.2: an explicit signal that
    the tool path responds). A read failure is an explicit error.
    Malformed content is a failure of unknown cause: it changes no
    axis, and the fact is recorded.
    """
    try:
        text = PULSE.read_text(encoding="utf-8")
    except OSError as e:
        return "explicit_error", {"error": f"{type(e).__name__}: {e}"}
    try:
        d = json.loads(text)
    except json.JSONDecodeError as e:
        return "unexplained_failure", {"error": f"malformed pulse: {e}"}
    if not isinstance(d, dict):
        return "unexplained_failure", {
            "error": "malformed pulse: not a JSON object"}
    # Strict sequence validation: the sequence must be a JSON
    # integer. Booleans (a subclass of int in Python), floats,
    # numeric strings, and negative values are all rejected; an
    # invalid sequence is an unexplained failure and is never
    # recorded as a normal sequence value.
    seq = d.get("sequence")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        return "unexplained_failure", {
            "error": "malformed pulse: sequence is not a "
                     f"non-negative JSON integer: {seq!r}"}
    emitted = d.get("emitted_at_utc")
    if not isinstance(emitted, str):
        return "unexplained_failure", {
            "error": "malformed pulse: emitted_at_utc is not a string"}
    nominal = d.get("nominal_interval_seconds")
    return "explicit_available", {
        "hb_sequence": seq,
        "hb_emitted_at_utc": emitted,
        "hb_nominal_interval_seconds": nominal,
        "hb_source_id": d.get("source_id"),
        "hb_generation_id": d.get("generation_id"),
    }


def observe_storage():
    """Availability observation of the record destination."""
    try:
        st = os.statvfs(RT)
    except OSError as e:
        return "explicit_error", {"error": f"{type(e).__name__}: {e}"}
    return "explicit_available", {
        "fs_free_bytes": st.f_bavail * st.f_frsize,
        "fs_total_bytes": st.f_blocks * st.f_frsize,
    }


def try_append(payload):
    """Append one record, stamping seq/prev_hash/hash/written_at.

    Returns True when appended. Returns False when the log lock is
    held elsewhere (the record stays queued and keeps its original
    observed_at; it will be a late arrival when it lands).
    """
    RT.mkdir(parents=True, exist_ok=True)
    # Created at 0600 on open (not at the umask's mode) and raised
    # to FILE_MODE before any content is written: no readable
    # window for a newly created log either.
    fd = os.open(LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    f = os.fdopen(fd, "a", encoding="utf-8")
    try:
        os.fchmod(f.fileno(), FILE_MODE)
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
        seq, prev_hash = last_log_state()
        rec = dict(payload)
        rec["seq"] = seq + 1
        rec["written_at"] = now_iso()
        rec["written_epoch"] = round(time.time(), 3)
        rec["prev_hash"] = prev_hash
        rec["hash"] = hashlib.sha256(canon(rec).encode("utf-8")).hexdigest()
        f.write(canon(rec) + "\n")
        f.flush()
        os.fsync(f.fileno())
        atomic_write(LATEST, canon(rec))
        return True
    finally:
        f.close()


def build_payload(t0, states, applied, hb_detail_prev):
    """Assemble one cycle's observation payload (unstamped)."""
    applied = list(applied)
    pulse_kind, pulse_detail = observe_pulse()
    cls = signals.classify_observation(pulse_kind, pulse_detail)
    if cls is not None:
        states["pulse_source"] = signals.apply_signal(
            states["pulse_source"], cls)
    applied.append({"resource": "pulse_source", "kind": pulse_kind,
                    "signal_class": cls, "detail": pulse_detail})

    stor_kind, stor_detail = observe_storage()
    cls = signals.classify_observation(stor_kind, stor_detail)
    if cls is not None:
        states["record_storage"] = signals.apply_signal(
            states["record_storage"], cls)
    applied.append({"resource": "record_storage", "kind": stor_kind,
                    "signal_class": cls, "detail": stor_detail})

    hb_seq = pulse_detail.get("hb_sequence") if pulse_kind == \
        "explicit_available" else None
    hb_advance = None
    if hb_seq is not None and hb_detail_prev is not None:
        hb_advance = hb_seq - hb_detail_prev

    resources = {}
    for name in COLLECTED_RESOURCES:
        resources[name] = {
            "availability": states[name]["availability"],
            "depletion": states[name]["depletion"],
            "observation_contract": OBS_CONTRACT,
        }
    for name, reason in NO_CONTRACT_RESOURCES.items():
        resources[name] = {
            "availability": signals.UNKNOWN,
            "depletion": signals.UNKNOWN,
            "observation_contract": None,
            "not_collected_reason": reason,
        }

    payload = {
        "record_schema": RECORD_SCHEMA,
        "monitor_version": MONITOR_VERSION,
        "addendum": ADDENDUM,
        "observation_contract": OBS_CONTRACT,
        "observed_at": now_iso(t0),
        "observed_epoch": round(t0, 3),
        "monitor_pid": os.getpid(),
        "interval_seconds": INTERVAL,
        "hb_sequence": hb_seq,
        "hb_advance_since_previous_record": hb_advance,
        "signals_applied": applied,
        "resources": resources,
        "evaluator_state": {
            "status": "NOT_IMPLEMENTED",
            "reason": "no evaluator exists in Phase B (Phase C "
                      "scope). The three states are distinct "
                      "(addendum 5.1 and 1.7): NOT_IMPLEMENTED -- "
                      "no evaluator exists; NOT_RUN -- an evaluator "
                      "exists but the evaluation episode itself "
                      "never started (an episode-level state, "
                      "1.7 layer 2); UNKNOWN -- an evaluation ran "
                      "but its result could not be confirmed. "
                      "Neither NOT_RUN nor UNKNOWN applies here, "
                      "and the absence of an evaluator is not "
                      "recorded as an evaluator stop",
        },
    }
    # The stable observation identity: computed once, here, from the
    # unstamped payload, and carried unchanged through the queue into
    # the appended record. It is what makes re-append after a crash
    # detectable (see load_appended_ids), and the queue load
    # recomputes it to prove the content was not altered afterwards
    # (see validate_pending_item).
    payload["observation_id"] = compute_observation_id(payload)
    return payload, (hb_seq if hb_seq is not None else hb_detail_prev)


def initial_states(queue):
    """Restore (resource states, heartbeat-sequence baseline).

    The baseline is the last observation, whether or not it has been
    appended yet: start from the log tail, then apply, in queue
    order, the resulting states each queued payload recorded for
    itself. Restoring from the log tail alone would misstate the
    next record's heartbeat advance and lose the queued
    observations' state transitions. Applying a queued payload that
    turns out to be a duplicate of the log tail is harmless: it
    re-applies exactly the states that observation recorded.
    """
    prev = last_record()
    states = {name: signals.initial_state() for name in COLLECTED_RESOURCES}
    hb_prev = None
    chain = ([prev] if prev is not None else []) + list(queue)
    for rec in chain:
        for name in COLLECTED_RESOURCES:
            r = rec.get("resources", {}).get(name, {})
            if r.get("availability") is not None:
                states[name] = {"availability": r["availability"],
                                "depletion": r["depletion"]}
        if rec.get("hb_sequence") is not None:
            hb_prev = rec["hb_sequence"]
    return states, hb_prev


def startup_failure(error):
    """Report a Fail Closed startup refusal and return the exit
    code. The pending queue is left untouched (quarantined)."""
    report = {
        "monitor_version": MONITOR_VERSION,
        "status": "STARTUP_FAILURE",
        "integrity_ok": False,
        "quarantined": True,
        "error": error,
        "failed_at": now_iso(),
        "action": "NONE",
    }
    try:
        atomic_write(ERRORF, canon(report))
    except OSError:
        pass
    print(json.dumps(report, ensure_ascii=False))
    return EXIT_PENDING_FAILURE


def main():
    RT.mkdir(parents=True, exist_ok=True)
    queue, q_err = load_pending()
    if q_err is not None:
        return startup_failure(q_err)
    # The pid file's mode is set before any content is written:
    # created at 0600 on open, raised to FILE_MODE on the
    # descriptor, and only then is the pid written.
    pfd = os.open(PIDF, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(pfd, FILE_MODE)
        os.write(pfd, str(os.getpid()).encode("utf-8"))
        os.fsync(pfd)
    finally:
        os.close(pfd)
    appended_ids = load_appended_ids()
    states, hb_prev = initial_states(queue)
    while True:
        t0 = time.time()
        # Queued (late) records land before the new cycle's record,
        # preserving observation order in the append-only log. A
        # queued payload whose observation_id is already in the log
        # was appended by a previous instance that crashed before
        # rewriting the queue file: drop it, never re-append.
        still_queued = []
        for payload in queue:
            if payload["observation_id"] in appended_ids:
                continue
            if try_append(payload):
                appended_ids.add(payload["observation_id"])
            else:
                still_queued.append(payload)
        queue = still_queued

        payload, hb_prev = build_payload(t0, states, [], hb_prev)
        appended_now = False
        if not queue and payload["observation_id"] not in appended_ids:
            if try_append(payload):
                appended_ids.add(payload["observation_id"])
                appended_now = True
        if not appended_now:
            queue.append(payload)
        save_pending(queue)

        elapsed = time.time() - t0
        time.sleep(max(0.05, INTERVAL - elapsed))


if __name__ == "__main__":
    sys.exit(main())
