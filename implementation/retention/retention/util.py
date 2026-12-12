"""Shared low-level helpers: canonical JSON, hashing, durable file
operations (contract section 9.1: persistence = write + fsync +
read-back confirmation; file creation/replacement/deletion includes a
parent-directory fsync), and time handling (contract sections 3.1, 6.1:
instants are recorded in UTC and in the retention timezone, both at
second precision).
"""
from . import _phasea  # noqa: F401  (sys.path bootstrap for phase_a)

import hashlib
import os
import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from phase_a.schema import canonical_json  # noqa: E402  re-exported

__all__ = [
    "canonical_json",
    "sha256_hex",
    "sha256_file",
    "fsync_file",
    "fsync_dir",
    "durable_write_bytes",
    "durable_append_bytes",
    "durable_delete",
    "assert_dir_boundary",
    "read_bytes",
    "parse_utc",
    "format_utc",
    "dual_time",
    "month_bounds_utc",
    "period_id_for",
    "iter_months",
    "month_end_utc",
    "GENESIS_HASH",
]

GENESIS_HASH = "0" * 64

_UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_bytes(path) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def fsync_file(path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def fsync_dir(path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_write_bytes(path, data: bytes) -> None:
    """Write data to path atomically-ish: temp file in the same
    directory, fsync, replace, fsync of the parent directory, then a
    read-back comparison (contract 9.1 persistence definition).

    The temp file is part of the write path and is held to the same
    boundary standard as the destination (contract audit 184-REPLY
    R-28-B). A symbolic link pre-planted at the temp path is refused,
    never followed: with a plain open() it would silently redirect
    the write outside the store, and the callers' boundary checks --
    which cover the destination, checkpoint and lock paths -- would
    never see it. The temp file is therefore created exclusively
    (O_CREAT | O_EXCL, plus O_NOFOLLOW where the platform provides
    it, so a link planted between the check and the open cannot
    redirect the write either), and the created file is verified to
    be a regular file directly inside the intended parent directory
    before the replace. Every write in this package -- chained-log
    checkpoints and initialisation, summaries, compressed bundles,
    recovery evidence fragments -- funnels through this function, so
    hardening it here covers all of them at once."""
    from .errors import FailClosedError
    path = os.fspath(path)
    parent = os.path.dirname(os.path.abspath(path))
    tmp = os.path.join(parent, ".tmp-" + os.path.basename(path))
    if os.path.islink(tmp):
        raise FailClosedError(
            f"temp file of a durable write is a symbolic link: {tmp}")
    if os.path.lexists(tmp):
        # A leftover of an interrupted write of our own. It is a
        # regular file (a link was refused above); remove it so the
        # exclusive creation below can proceed. Anything else at the
        # temp path is not ours to overwrite.
        if not os.path.isfile(tmp):
            raise FailClosedError(
                f"temp path of a durable write is not a regular "
                f"file: {tmp}")
        os.unlink(tmp)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(tmp, flags, 0o644)
    except FileExistsError:
        raise FailClosedError(
            f"temp file of a durable write appeared concurrently: "
            f"{tmp}")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if os.path.islink(tmp) or not os.path.isfile(tmp) \
                or os.path.dirname(os.path.realpath(tmp)) \
                != os.path.realpath(parent):
            raise FailClosedError(
                f"temp file of a durable write is not a regular "
                f"file inside its parent directory: {tmp}")
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    fsync_dir(parent)
    if read_bytes(path) != data:
        raise IOError(f"read-back mismatch after durable write: {path}")


def durable_append_bytes(path, data: bytes) -> None:
    """Append data and fsync the file and its parent directory, then
    confirm by reading back the appended tail. The append target
    itself is never a symbolic link (184-REPLY R-28-B: the common
    write paths refuse links rather than following them; the chained
    log's boundary check reaches the same conclusion earlier, this
    is the defence in depth at the shared function)."""
    from .errors import FailClosedError
    path = os.fspath(path)
    if os.path.islink(path):
        raise FailClosedError(
            f"append target is a symbolic link: {path}")
    parent = os.path.dirname(os.path.abspath(path))
    before = os.path.getsize(path) if os.path.exists(path) else 0
    with open(path, "ab") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    fsync_dir(parent)
    with open(path, "rb") as fh:
        fh.seek(before)
        tail = fh.read()
    if tail != data:
        raise IOError(f"read-back mismatch after durable append: {path}")


def durable_delete(path) -> bool:
    """Delete a file and fsync the parent directory; returns True when
    the file is confirmed absent afterwards."""
    path = os.fspath(path)
    parent = os.path.dirname(os.path.abspath(path))
    if os.path.exists(path):
        os.unlink(path)
    fsync_dir(parent)
    return not os.path.exists(path)


def assert_dir_boundary(root_dir, path):
    """Directory/path boundary check (contract audit 181-REPLY R-28,
    182-REPLY R-28-A): every path component of `path` below `root_dir`
    must be a real directory or file, never a symbolic link, and the
    resolved real path must stay inside the resolved root. String-level
    containment of the final path is not sufficient: when an
    intermediate component is a symlink, realpath containment alone
    accepts the link target as the legitimate location, so the
    components are checked one by one. This is the single canonical
    implementation; the segment manager and the chained log both use
    it, so no call site can be missed by divergence. Raises
    FailClosedError (imported lazily to avoid a cycle)."""
    from .errors import FailClosedError
    root_abs = os.path.abspath(os.fspath(root_dir))
    path_abs = os.path.abspath(os.fspath(path))
    rel = os.path.relpath(path_abs, root_abs)
    if rel == ".." or rel.startswith(".." + os.sep):
        raise FailClosedError(
            f"path escapes its permitted root: {path!r}")
    cur = root_abs
    for part in rel.split(os.sep):
        if part in ("", "."):
            continue
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise FailClosedError(
                f"symbolic link refused inside the store: {cur}")
    root_real = os.path.realpath(root_abs)
    real = os.path.realpath(path_abs)
    if os.path.commonpath([root_real, real]) != root_real:
        raise FailClosedError(
            f"path escapes its permitted root: {path!r}")
    return path


# ---------------------------------------------------------------- time

def parse_utc(text: str) -> datetime:
    if not isinstance(text, str) or not _UTC_RE.match(text):
        raise ValueError(f"not a second-precision UTC timestamp: {text!r}")
    return datetime.strptime(text, _UTC_FORMAT).replace(tzinfo=timezone.utc)


def format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(_UTC_FORMAT)


def dual_time(dt_utc: datetime, tz_name: str) -> dict:
    """Contract 6.1: an instant recorded in both representations."""
    tz = ZoneInfo(tz_name)
    local = dt_utc.astimezone(tz)
    return {"utc": format_utc(dt_utc), "tz": local.isoformat(timespec="seconds")}


def _month_start_local(year: int, month: int, tz: ZoneInfo) -> datetime:
    return datetime(year, month, 1, tzinfo=tz)


def month_bounds_utc(period_id: str, tz_name: str):
    """[start, end) of a calendar month in the retention timezone, as
    aware UTC datetimes (contract 3.1: half-open interval)."""
    tz = ZoneInfo(tz_name)
    year, month = (int(p) for p in period_id.split("-"))
    start_local = _month_start_local(year, month, tz)
    if month == 12:
        end_local = _month_start_local(year + 1, 1, tz)
    else:
        end_local = _month_start_local(year, month + 1, tz)
    return (start_local.astimezone(timezone.utc),
            end_local.astimezone(timezone.utc))


def month_end_utc(period_id: str, tz_name: str) -> datetime:
    return month_bounds_utc(period_id, tz_name)[1]


def period_id_for(instant_utc: datetime, tz_name: str) -> str:
    local = instant_utc.astimezone(ZoneInfo(tz_name))
    return f"{local.year:04d}-{local.month:02d}"


def iter_months(first_period: str, last_period: str):
    """Yield period ids from first_period to last_period inclusive,
    ascending. Both must be YYYY-MM."""
    y, m = (int(p) for p in first_period.split("-"))
    ly, lm = (int(p) for p in last_period.split("-"))
    while (y, m) <= (ly, lm):
        yield f"{y:04d}-{m:02d}"
        m += 1
        if m == 13:
            y, m = y + 1, 1


def add_seconds(dt: datetime, seconds: int) -> datetime:
    return dt + timedelta(seconds=seconds)


def add_months(dt_utc: datetime, months: int, tz_name: str) -> datetime:
    """Add calendar months to an instant, in the retention timezone
    (contract 4.5: the elapsed times are calendar months). The local
    day is clamped to the target month's last day when needed."""
    tz = ZoneInfo(tz_name)
    local = dt_utc.astimezone(tz)
    total = (local.year * 12 + (local.month - 1)) + months
    year, month0 = divmod(total, 12)
    month = month0 + 1
    if month == 12:
        next_first = datetime(year + 1, 1, 1, tzinfo=tz)
    else:
        next_first = datetime(year, month + 1, 1, tzinfo=tz)
    last_day = (next_first - timedelta(days=1)).day
    day = min(local.day, last_day)
    out = local.replace(year=year, month=month, day=day)
    return out.astimezone(timezone.utc)
