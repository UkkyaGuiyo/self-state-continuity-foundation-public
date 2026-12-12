"""Append-only record store with a SHA-256 hash chain and an external
checkpoint (addendum sections 5.1, 5.2; D8/C32-C33 recording side).

Rev2 hardening (audit finding F-09):

- A hash chain alone cannot detect deletion of the LAST record: the
  remaining prefix still verifies. The store therefore keeps a trusted
  checkpoint OUTSIDE the log file (record count + hash of the last
  record). verify() and append() both compare the log against the
  checkpoint, so tail truncation, mid-log tampering and checkpoint
  loss are all detected (Fail Closed).
- append() re-verifies the entire existing chain AND the checkpoint
  before writing anything: appending to a tampered or truncated log is
  refused.
- Appends and verifies run under an exclusive file lock, so concurrent
  writers cannot interleave a record and its checkpoint update.

Rev3 hardening (audit findings F-15, F-17; F-09/F-14 residuals):

- Transactional append (F-15). Rev2 updated the checkpoint with
  write-temp / fsync / os.replace / fsync-directory, and rolled back
  only the LOG when the update failed. If the failure happened after
  os.replace (e.g. the directory fsync), the checkpoint already held
  the new state while the log was rolled back: a permanent,
  self-inflicted inconsistency. Rev3 snapshots the previous
  checkpoint bytes before writing; ANY failure after the record write
  (including inside the checkpoint update and its read-back check)
  rolls back BOTH the log (truncate to the pre-append size) and the
  checkpoint (restore the snapshot). The rollback is only treated as
  successful after the restored state is re-read and re-verified;
  the append failure is finalized only then. If the rollback cannot
  restore a consistent state, the store writes a quarantine marker
  and refuses all further appends and verifies: the state is
  explicitly indeterminate, never silently half-restored.
- The checkpoint update verifies itself: after the atomic replace and
  the directory fsync, the checkpoint is read back and compared with
  the intended values; a mismatch is an update failure and takes the
  rollback path.
- Isolation of every write path (F-17). Rev2's temporary checkpoint
  file was ``checkpoint_path + ".tmp"`` opened with a plain open():
  unchecked against the root, it followed a pre-planted symlink out
  of the root, and a name collision could make it coincide with the
  log file itself. Rev3 creates temporary files only via
  isolation.make_temp_file (mkstemp with O_EXCL inside a verified
  directory), opens the log / checkpoint / lock / quarantine files
  with O_NOFOLLOW, and refuses at construction time if any two of
  the store's paths (log, checkpoint, lock, quarantine) resolve to
  the same file.

Rev4 hardening (audit EVP/1-20261206-114-REPLY, findings F-17, F-15,
F-18; F-14 residual). The audit's common cause: rev3 verified state
at CONSTRUCTION time and trusted it at use time. Rev4 moves the
checks to the point of use:

- Directory pinning (F-17/F-14). Rev3's O_NOFOLLOW covered only the
  final path component; a parent directory swapped for a symlink
  after construction redirected reads and writes outside the root
  (audit reproduction: verify() returned True over a log outside the
  root, and a lock file was created outside). Rev4 pins the store's
  directories by file descriptor (isolation.PinnedDirectory: the
  walk from the root fd refuses a symlink at every component), and
  every file operation -- log, checkpoint, lock, quarantine marker,
  temporary files -- runs relative to the pinned fd. At the start of
  append() and verify(), the pinned directory's identity is
  re-checked against its path (device + inode): a directory that was
  renamed away or replaced is refused, and no operation can be
  redirected outside the pinned directory in between.
- Same-file collisions by inode (F-17). Rev3 compared resolved path
  STRINGS; two different paths that are hardlinks to one inode (e.g.
  the checkpoint planted as a hardlink to the log) passed. Rev4
  compares (device, inode) of the store's four files, at construction
  AND at use time (append/verify).
- Quarantine marker detection (F-15). Rev3's os.path.exists() follows
  the final component, so a dangling symlink at the marker position
  (link present, target missing) read as "no marker" and the
  quarantine was bypassed. Rev4 checks existence with lstat
  semantics via the pinned directory: anything present at the marker
  position -- file, link, dangling link -- counts as a marker, and
  unless it reads as a well-formed marker it is treated as an
  unreadable marker, i.e. quarantined (Fail Closed). Checkpoint
  existence is checked the same way.
- Verification-event semantics (F-18). append() validates an
  EVIDENCE_VERIFICATION record against the records already in the
  log (schema.validate_verification_event): the reference must be
  registered, and a correction link must point at an existing earlier
  verification event of the same reference. This holds no matter
  which code path built the record.

Rev5 hardening (audit EVP/1-20261206-117-REPLY, findings F-17/F-14,
F-18; F-16 is handled in evidence.py):

- External hardlink aliases (F-17). Rev4 compared the store's files
  against EACH OTHER by inode, but a hardlink planted OUTSIDE the
  root -- a second name, in a directory the store never looks at,
  for the log itself -- was invisible to it: appends through the
  pinned fd were then readable (and the file writable) from outside
  the isolation root. Rev5 requires every one of the store's files
  to have link count exactly 1, checked at construction and at use
  time (append / verify): a file with an external alias is refused
  before anything is read or written through it.
- Identity before ANY file creation (F-17). Rev4 checked the pinned
  directory's identity only after acquiring the lock -- but acquiring
  the lock CREATES the lock file through the pinned fd, so when the
  pinned directory had been moved outside the root beforehand, that
  creation already wrote outside the root before the refusal. Rev5
  asserts directory identity BEFORE the lock is taken (and again
  inside the lock, and once more at the end of append / verify: a
  directory relocated DURING an operation is reported as an
  isolation breach, never silently accepted). The honest limit of
  this ordering is stated in the rev5 implementation report: a
  same-privilege adversary who renames the directory in the narrow
  window between the final identity check and the file operation
  cannot be prevented by ordering alone; what is guaranteed is that
  no operation follows a substituted path, that a move completed
  before the call is refused before any file is created, and that a
  move racing an operation is detected at that operation's end.
- Internal-verification capability (F-18). An EVIDENCE_VERIFICATION
  claiming origin INTERNAL_RESOLUTION was accepted only when the
  caller presented the resolution path's capability token; a record
  built by hand or with the public record builder and appended
  directly was refused, whatever its content. The token was an
  append() argument only: it was never part of the record, so it
  could not leak from, or be replayed out of, the log.

Rev6 hardening (audit EVP/1-20261206-119-REPLY, findings F-17, F-18;
F-16 closed with a note):

- Resolution receipt instead of a capability token (F-18). The
  audit bypassed rev5's token twice: the evidence layer's internal
  helper -- callable from outside its module -- attached the token
  automatically, and the token object itself could be grabbed and
  presented directly. Possessing a token is not performing a
  resolution. Rev6 removes the token and requires every
  INTERNAL_RESOLUTION + VERIFIED event to carry a resolution
  receipt (schema.resolution_receipt): a digest over the registered
  entry, the hash measured from the target's bytes, the event's
  fields, and the log state immediately before the event. append()
  verifies it in two ways (schema.validate_resolution_receipt):
  the receipt must recompute against the log state the event is
  being appended to, and the target is RE-MEASURED at append time
  -- the store reads the registered locator and requires its
  current bytes to hash to both the registered SHA-256 and the
  event's observed hash. An internal VERIFIED therefore enters the
  log only when the verification it claims is true of the actual
  target at append time, whichever code path built the record; a
  receipt minted for another log state (a replayed genuine event,
  a reused receipt) does not recompute and is refused. The evidence
  layer's internal helper additionally refuses to carry an internal
  VERIFIED at all: internal VERIFIED events are minted by the
  evidence layer's _mint_internal_verified, with a fresh receipt --
  normally called by resolve_and_record after an actual resolution.
  (Rev7 fixed the trust boundary as the auditor's "case A":
  in-process callers, the minting helper included, are inside the
  trusted computing base, so the guarantee stated here is the
  truth of the recorded claim at append time, established by this
  store's re-verification -- not the exclusivity of the path that
  carried the record. See the rev7 statement in evidence.py.)
- Parent-directory premises (F-17). The audit corrected rev5's
  claim that whoever can rename the store's directory can rewrite
  its files anyway: under POSIX, renaming needs write + execute on
  the PARENT directory, a different permission from writing the
  files. Rev6 states the operating premise explicitly and enforces
  it (isolation.check_parent_directory_premises): the store's
  directory and every ancestor up to the allowed root must be
  owned by the user running the store, not writable by others, and
  not group-writable by a group with another member. It is checked
  at construction and at use time (append / verify). Under the
  premise, only the store's own user can move the directory, and
  that user is inside the trust boundary; the residual races below
  are stated against that premise, not assumed away.
- Initial-log creation (F-17). Rev5 asserted directory identity in
  append / verify but the CONSTRUCTOR's initial creation of the log
  file had no identity assertion around it: a directory moved in
  the window after the existence stat received the initial log
  outside the root. Rev6 asserts identity immediately before the
  creation and again immediately after; if the post-creation
  assertion fails, the file just created is removed through the
  pinned fd before the refusal, so the moved directory is left
  without the store's log.
- Post-append alias detection (F-17). Rev5 checked link counts
  before the write; an alias planted BETWEEN that check and the
  write was then written through. Rev6 re-checks the link counts
  after the write (and after the checkpoint update): if an alias
  appeared during the append, the log is quarantined as
  indeterminate and the append is reported as refused. The write
  itself cannot be un-happened -- an alias that exists at the
  instant of the write can read what was written -- but it is
  detected at once, the log stops, and no later operation proceeds
  as if isolation had held.

Rev8 hardening (audit EVP/1-20261206-122-REPLY, finding F-19;
F-17 and F-18 accepted as PASS in that audit):

- Existing-log schema version enforcement (F-19). Rev7 validated
  the schema version of a record being appended, but never of the
  records already in the log: read_all() parsed without a version
  check, verify() checked the chain and the checkpoint only, and
  append() checked only the new record. A log whose records were
  rewritten to a superseded schema version -- with the hash chain
  and checkpoint recomputed to match, as the audit reproduced --
  therefore read back, verified as sound, and accepted a
  current-version record on top, mixing two versions in one log
  despite the rev7 policy that superseded versions are neither
  migrated nor mixed. Rev8 validates the version of EVERY existing
  record (and the version an episode header declares) at read time
  (_validate_log_schema_versions, called from read_all), so
  verify() refuses an old or mixed log, append() refuses before
  writing anything (a refused log and its checkpoint are left
  byte-for-byte untouched), and no read path can consume unchecked
  records.
- Documentation alignment (F-18 condition). The same audit found
  pre-case-A explanations left in this module, schema.py and
  evidence.py -- text claiming that hand-built records are refused
  as such, or that one named function is the only path that can
  mint an internal VERIFIED. Those statements described the rev5 /
  rev6 path-exclusivity model, which rev7 replaced with case A.
  Rev8 rewrites them to state the actual guarantee (the store
  re-verifies the claim's truth at append time) wherever they
  remain as current description; the per-revision paragraphs above
  are kept as the history they are, corrected by the later
  paragraphs that follow them.

Trust note: the checkpoint lives in a separate file next to the log.
It detects any tampering that touches the log alone (including tail
truncation and accidental loss of the checkpoint itself). Rewriting
BOTH the log and the checkpoint consistently is outside this threat
model; the checkpoint is not a signature.

Durability note: if the filesystem refuses a directory fsync during
a rollback, the restored state is confirmed by read-back, but its
durability across a power loss cannot be guaranteed. An append that
was reported as failed may therefore, after a power loss and
restart, turn out to be physically present (or a rollback may not
have persisted); any inconsistency that appears afterwards is
detected by verify() (checkpoint mismatch) and fails closed -- it is
never accepted silently.

Isolation (finding F-14): every path the store writes (log,
checkpoint, lock, quarantine marker, temporary files) must resolve
inside the allowed write root (see isolation.py), and the
directories holding them are pinned by fd; anything outside is
refused before a file is touched, and any later path swap is refused
at use time.

Other properties are unchanged:

- Records are only ever appended. There is no update or delete API.
- Each stored record carries a monotonically increasing ``seq``, the
  ``prev_hash`` of the previous record, and its own ``record_hash``
  computed over the canonical JSON of the record (including prev_hash).
- Re-evaluation or correction is expressed by appending a new record,
  never by rewriting history (C32).
"""

import fcntl
import hashlib
import json
import os
import threading
from datetime import datetime, timezone

from .errors import FailClosedError
from .isolation import (
    PinnedDirectory,
    check_parent_directory_premises,
    require_within_root,
)
from .schema import (
    RECORD_SCHEMA_VERSION,
    canonical_json,
    is_sha256,
    validate_record,
    validate_resolution_receipt,
    validate_verification_event,
)

GENESIS_HASH = "0" * 64
CHECKPOINT_FORMAT = "PHASE-A-CHECKPOINT/1"
QUARANTINE_FORMAT = "PHASE-A-QUARANTINE/1"


def _record_hash(record_without_hash, prev_hash):
    material = prev_hash + "\n" + canonical_json(record_without_hash)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _validate_log_schema_versions(records):
    """Require an existing log to live under the current schema version.

    Finding F-19 (rev8; audit EVP/1-20261206-122-REPLY): rev7 checked
    the schema version only of records being APPENDED
    (schema.validate_record). The records already in a log were read,
    verified and extended without any version check, so a log written
    under a superseded version -- its version fields rewritten and its
    hash chain and checkpoint recomputed, exactly as the audit
    reproduced -- verified as sound and accepted current-version
    records on top, mixing two schema versions in one log. The rev7
    policy (superseded versions are neither migrated nor mixed) was
    therefore unenforced on the read side.

    This check closes that: every existing record must carry the
    current RECORD_SCHEMA_VERSION, an EPISODE_HEADER must also
    declare it in its payload, and the log as a whole must carry
    exactly one version. It runs in read_all(), so it holds at every
    point the log's records enter the process: verify(), append()'s
    pre-append verification, and the evidence layer's reads. A log
    under any other version is refused (Fail Closed) before any of
    its records are used, and append() refuses before writing, so a
    refused log is left byte-for-byte untouched.
    """
    versions = set()
    for record in records:
        if not isinstance(record, dict):
            raise FailClosedError(
                "existing log contains a record that is not an "
                "object: the log is malformed")
        versions.add(record.get("schema_version"))
    if len(versions) > 1:
        raise FailClosedError(
            "existing log mixes schema versions %s: a log is written "
            "and read under exactly one schema version (finding F-19)"
            % sorted(repr(version) for version in versions))
    if versions and versions != {RECORD_SCHEMA_VERSION}:
        raise FailClosedError(
            "existing log is written under schema version %r, not "
            "the current %r: logs under a superseded schema version "
            "are neither migrated nor mixed, and are refused here "
            "(finding F-19)"
            % (next(iter(versions)), RECORD_SCHEMA_VERSION))
    for record in records:
        if record.get("record_kind") == "EPISODE_HEADER":
            payload = record.get("payload")
            declared = (
                payload.get("record_schema_version")
                if isinstance(payload, dict) else None)
            if declared != RECORD_SCHEMA_VERSION:
                raise FailClosedError(
                    "existing log's episode header declares record "
                    "schema version %r, not the current %r "
                    "(finding F-19)" % (declared, RECORD_SCHEMA_VERSION))


def _parse_log_bytes(data):
    """Parse raw log bytes into records (the parse step of read_all).

    A line that is not valid JSON, or bytes that are not valid
    UTF-8, are normalized to FailClosedError (audit
    EVP/1-20261207-194-REPLY, R9-04): a parse failure is a refusal
    of the log, expressed in the store's own error vocabulary, so a
    bare JSONDecodeError never escapes to callers that handle only
    FailClosedError (the retention tick, above all). The parsed
    records still pass through the schema-version validation, so
    this parse is exactly read_all()'s contract.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FailClosedError(
            "log is not valid UTF-8: %s" % exc) from exc
    records = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise FailClosedError(
                    "log contains a line that is not valid JSON: %s"
                    % exc) from exc
    _validate_log_schema_versions(records)
    return records


def _verify_chain(records):
    """Recompute the hash chain over ``records``. Returns the tip hash.

    Raises FailClosedError identifying the first broken record.
    """
    prev_hash = GENESIS_HASH
    for expected_seq, record in enumerate(records, start=1):
        if record.get("seq") != expected_seq:
            raise FailClosedError(
                "seq discontinuity at record %d (found %r)"
                % (expected_seq, record.get("seq"))
            )
        if record.get("prev_hash") != prev_hash:
            raise FailClosedError("prev_hash mismatch at seq %d" % expected_seq)
        body = {k: v for k, v in record.items() if k != "record_hash"}
        if _record_hash(body, prev_hash) != record.get("record_hash"):
            raise FailClosedError(
                "record_hash mismatch at seq %d: past record was modified"
                % expected_seq
            )
        prev_hash = record["record_hash"]
    return prev_hash


def _parse_checkpoint_bytes(data):
    """Parse raw checkpoint bytes into the validated checkpoint
    dict. This is the byte-level counterpart of _load_checkpoint's
    validation, for callers that hold the checkpoint as bytes (a
    bundle member) rather than as a file: the format, the record
    count and the tip hash are validated exactly as there, and
    malformed content is FailClosedError, never a bare parse
    error."""
    try:
        checkpoint = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise FailClosedError("checkpoint is unreadable: %s" % exc) from exc
    if not isinstance(checkpoint, dict):
        raise FailClosedError("checkpoint is not an object")
    if checkpoint.get("format") != CHECKPOINT_FORMAT:
        raise FailClosedError("checkpoint format mismatch")
    count = checkpoint.get("record_count")
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise FailClosedError("checkpoint record_count is invalid")
    if not is_sha256(checkpoint.get("last_record_hash")):
        raise FailClosedError("checkpoint last_record_hash is invalid")
    return checkpoint


def _check_snapshot_against_checkpoint(records, tip_hash, checkpoint):
    """The comparisons of _check_against_checkpoint, over a
    checkpoint supplied by the caller (None = no checkpoint):
    an empty log tolerates only a zero-count checkpoint, a
    non-empty log requires the checkpoint, and count and tip must
    match exactly."""
    if not records:
        if checkpoint is not None and checkpoint["record_count"] != 0:
            raise FailClosedError(
                "log is empty but the checkpoint records %d record(s): "
                "the log was truncated or replaced"
                % checkpoint["record_count"]
            )
        return
    if checkpoint is None:
        raise FailClosedError(
            "checkpoint is missing for a non-empty log: tail integrity "
            "cannot be confirmed"
        )
    if checkpoint["record_count"] != len(records):
        raise FailClosedError(
            "record count mismatch: log has %d, checkpoint has %d "
            "(tail deletion or truncation)"
            % (len(records), checkpoint["record_count"])
        )
    if checkpoint["last_record_hash"] != tip_hash:
        raise FailClosedError(
            "checkpoint tip mismatch: the last record does not match "
            "the checkpoint"
        )


class AppendOnlyLog:
    def __init__(self, path, checkpoint_path=None):
        # Isolation first: refuse before touching any file (F-14).
        self.path = require_within_root(path, "log")
        if checkpoint_path is None:
            checkpoint_path = self.path + ".checkpoint.json"
        self.checkpoint_path = require_within_root(checkpoint_path, "checkpoint")
        self.lock_path = require_within_root(self.path + ".lock", "lock")
        self.quarantine_path = require_within_root(
            self.path + ".quarantine.json", "quarantine marker")
        # Path distinctness (F-17): the store's own files must never
        # coincide -- in rev2 a checkpoint temporary path could be
        # made to equal the log path, and an append then destroyed
        # the log while reporting success.
        seen = {}
        for purpose, candidate in (
            ("log", self.path),
            ("checkpoint", self.checkpoint_path),
            ("lock", self.lock_path),
            ("quarantine marker", self.quarantine_path),
        ):
            if candidate in seen:
                raise FailClosedError(
                    "path collision: the %s path and the %s path resolve "
                    "to the same file (%s); the store's files must be "
                    "distinct" % (seen[candidate], purpose, candidate)
                )
            seen[candidate] = purpose
        # Parent-directory premises (F-17, rev6): before anything is
        # pinned or created, the directories that will hold the
        # store's files must satisfy the stated operating premise
        # (owned by the user running the store; no principal other
        # than that user can write to them, hence none can rename
        # or replace the store's directory).
        check_parent_directory_premises(os.path.dirname(self.path))
        if os.path.dirname(self.checkpoint_path) != os.path.dirname(self.path):
            check_parent_directory_premises(
                os.path.dirname(self.checkpoint_path))
        # Directory pinning (F-17, rev4): pin the directories holding
        # the store's files by file descriptor. Every operation below
        # is relative to these fds, so a path component swapped after
        # construction cannot redirect the store outside the root.
        self._log_pin = PinnedDirectory(os.path.dirname(self.path))
        if os.path.dirname(self.checkpoint_path) == os.path.dirname(self.path):
            self._checkpoint_pin = self._log_pin
        else:
            self._checkpoint_pin = PinnedDirectory(
                os.path.dirname(self.checkpoint_path))
        self._log_name = os.path.basename(self.path)
        self._checkpoint_name = os.path.basename(self.checkpoint_path)
        self._lock_name = os.path.basename(self.lock_path)
        self._quarantine_name = os.path.basename(self.quarantine_path)
        # Initial-log creation (F-17, rev6): the identity of the
        # pinned directory is asserted immediately before the
        # creation and again immediately after it. Rev5 asserted
        # identity in append / verify only, so a directory moved in
        # the window after the existence stat below received the
        # initial log outside the root (audit reproduction). If the
        # post-creation assertion fails, the file just created is
        # removed through the pinned fd before the refusal, so the
        # moved directory is left without the store's log.
        self._assert_directory_identity()
        if self._log_pin.stat(self._log_name) is None:
            self._assert_directory_identity()
            try:
                fd = self._log_pin.open_file(
                    self._log_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                )
                os.close(fd)
            except FailClosedError:
                # Includes the race where the file appeared meanwhile
                # as something we must not write through (e.g. a
                # symlink): Fail Closed either way.
                raise
            try:
                self._assert_directory_identity()
            except FailClosedError:
                try:
                    self._log_pin.unlink(self._log_name)
                except OSError:
                    pass
                raise
        # Same-file distinctness by inode (F-17, rev4): distinct path
        # strings can still be one file via hardlinks.
        self._check_file_distinctness()
        # External aliases (F-17, rev5): no store file may have a
        # second name anywhere, inside or outside the root.
        self._check_link_counts()

    # -- use-time structural checks (F-17, rev4) ---------------------------
    def _pins(self):
        if self._checkpoint_pin is self._log_pin:
            return (self._log_pin,)
        return (self._log_pin, self._checkpoint_pin)

    def _assert_directory_identity(self):
        """Require the pinned directories to still be at their paths.

        A directory renamed away, replaced by another directory, or
        replaced by a symlink after construction is refused here,
        before any read or write (use-time verification, F-17).
        """
        for pin in self._pins():
            pin.assert_identity()

    def _check_parent_premises(self):
        """Re-check the parent-directory premises at use time (F-17, rev6).

        The premise is part of the operating conditions, not a
        construction-time snapshot: a parent directory whose owner
        or permissions stop satisfying it after construction (e.g.
        it is made world-writable) is refused at the next append /
        verify, before the lock is taken and before anything is
        created.
        """
        check_parent_directory_premises(os.path.dirname(self.path))
        if os.path.dirname(self.checkpoint_path) != os.path.dirname(self.path):
            check_parent_directory_premises(
                os.path.dirname(self.checkpoint_path))

    def _check_file_distinctness(self):
        """Require the store's files to be distinct FILES, by inode.

        Two of the store's paths must never name the same underlying
        file (hardlink): e.g. a checkpoint planted as a hardlink to
        the log would make checkpoint updates overwrite the log.
        Checked at construction and again at use time (append /
        verify), because the collision can also be planted later.
        """
        seen = {}
        for purpose, pin, name in (
            ("log", self._log_pin, self._log_name),
            ("checkpoint", self._checkpoint_pin, self._checkpoint_name),
            ("lock", self._log_pin, self._lock_name),
            ("quarantine marker", self._log_pin, self._quarantine_name),
        ):
            entry = pin.stat(name)
            if entry is None:
                continue
            key = (entry.st_dev, entry.st_ino)
            if key in seen:
                raise FailClosedError(
                    "path collision: the %s file and the %s file are "
                    "the same underlying file (hardlink or alias); "
                    "the store's files must be distinct"
                    % (seen[key], purpose)
                )
            seen[key] = purpose

    def _check_link_counts(self):
        """Require every store file to have exactly one name (F-17, rev5).

        _check_file_distinctness compares the store's files against
        each other; it cannot see a hardlink planted OUTSIDE the
        store's directory -- a second name for, say, the log, held in
        a directory outside the allowed root. Through such an alias
        the appended content is readable (and the file writable)
        from outside the isolation boundary, even though every
        operation of the store itself is fd-relative. A regular file
        the store created has link count 1; anything else means an
        external alias exists, and the store refuses (Fail Closed)
        before reading or writing through the aliased file. Checked
        at construction and at use time (append / verify), because
        an alias can be planted at any moment.
        """
        for purpose, pin, name in (
            ("log", self._log_pin, self._log_name),
            ("checkpoint", self._checkpoint_pin, self._checkpoint_name),
            ("lock", self._log_pin, self._lock_name),
            ("quarantine marker", self._log_pin, self._quarantine_name),
        ):
            entry = pin.stat(name)
            if entry is None:
                continue
            if entry.st_nlink != 1:
                raise FailClosedError(
                    "the %s file has link count %d, not 1: an external "
                    "alias (hardlink) exists for it, so its content "
                    "is reachable from outside the store's directory; "
                    "refusing until the alias is removed"
                    % (purpose, entry.st_nlink)
                )

    # -- locking ----------------------------------------------------------
    def _locked(self):
        return _LockContext(self)

    def locked(self):
        """Hold this log's exclusive lock across several store
        operations, as one critical section (audit
        EVP/1-20261207-200-REPLY, R10-02).

        append(), verify() and verify_and_read() each acquire the
        log's lock for their own duration. A caller that judges a
        state and then acts on that judgement in a second call --
        the retention layer's handoff is the case at hand: judge
        the last record against the handoff boundary, then close
        the segment over the judged records -- leaves a window
        between the two acquisitions in which another writer's
        append() lands, and the act then covers records the
        judgement never saw. Holding the lock across the whole
        sequence closes that window: append() on the writer side
        takes the same lock, so no append interleaves between the
        judgement and the act. Within the holding thread, nested
        acquisitions through _locked() are no-ops (see
        _LockContext): flock is per open file description, so a
        second acquisition from the same process would block
        against the first even though both belong to the holder.

        The parent-premises and directory-identity checks run
        before the flock is taken, mirroring verify()'s ordering
        (F-17): a store directory moved outside the root
        beforehand is refused before the lock file is created
        anywhere. The lock is advisory, as everywhere in this
        store: it binds writers that follow the store's
        discipline, which is every writer through this API.
        """
        return _LockContext(self, precheck=True)

    # -- quarantine ---------------------------------------------------------
    def _quarantine_reason(self):
        """Return the quarantine reason, or None when not quarantined.

        Existence is checked with lstat semantics (F-15, rev4): a
        dangling symlink at the marker position still counts as a
        marker. A marker that exists but cannot be read or parsed
        still means quarantined (Fail Closed): an unreadable marker
        is never treated as no marker.
        """
        if self._log_pin.stat(self._quarantine_name) is None:
            return None
        try:
            fd = self._log_pin.open_file(self._quarantine_name, os.O_RDONLY)
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                marker = json.load(fh)
        except (FailClosedError, OSError, ValueError):
            return "quarantine marker is present but unreadable"
        if isinstance(marker, dict) and marker.get("format") == QUARANTINE_FORMAT:
            return str(marker.get("reason", "unspecified"))
        return "quarantine marker has an unexpected format"

    def _check_quarantine(self):
        reason = self._quarantine_reason()
        if reason is not None:
            raise FailClosedError(
                "log is quarantined as indeterminate and refuses "
                "append/verify until the state is repaired and the "
                "marker removed by an operator: %s" % reason
            )

    def _write_quarantine_marker(self, reason):
        marker = {
            "format": QUARANTINE_FORMAT,
            "reason": reason,
            "log_path": self.path,
            "checkpoint_path": self.checkpoint_path,
            "marked_at_utc": datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
        }
        fd = self._log_pin.open_file(
            self._quarantine_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        )
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(canonical_json(marker) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._log_pin.fsync()

    def quarantine_status(self):
        """None when the log is not quarantined, else a status dict."""
        reason = self._quarantine_reason()
        if reason is None:
            return None
        return {
            "quarantined": True,
            "reason": reason,
            "marker_path": self.quarantine_path,
        }

    # -- checkpoint ---------------------------------------------------------
    def _load_checkpoint(self):
        """Return the checkpoint dict, or None when no checkpoint exists.

        Raises FailClosedError when a checkpoint exists but is malformed.
        Existence uses lstat semantics (F-15, rev4): a dangling symlink
        at the checkpoint position is an unreadable checkpoint, not a
        missing one.
        """
        if self._checkpoint_pin.stat(self._checkpoint_name) is None:
            return None
        try:
            fd = self._checkpoint_pin.open_file(
                self._checkpoint_name, os.O_RDONLY)
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                checkpoint = json.load(fh)
        except FailClosedError:
            raise
        except (OSError, ValueError) as exc:
            raise FailClosedError("checkpoint is unreadable: %s" % exc)
        if not isinstance(checkpoint, dict):
            raise FailClosedError("checkpoint is not an object")
        if checkpoint.get("format") != CHECKPOINT_FORMAT:
            raise FailClosedError("checkpoint format mismatch")
        count = checkpoint.get("record_count")
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise FailClosedError("checkpoint record_count is invalid")
        if not is_sha256(checkpoint.get("last_record_hash")):
            raise FailClosedError("checkpoint last_record_hash is invalid")
        return checkpoint

    def _read_checkpoint_bytes(self):
        """Raw bytes of the current checkpoint file, or None."""
        if self._checkpoint_pin.stat(self._checkpoint_name) is None:
            return None
        fd = self._checkpoint_pin.open_file(self._checkpoint_name, os.O_RDONLY)
        with os.fdopen(fd, "rb") as fh:
            return fh.read()

    def _check_against_checkpoint(self, records, tip_hash):
        """Require the log state to match the external checkpoint."""
        checkpoint = self._load_checkpoint()
        if not records:
            if checkpoint is not None and checkpoint["record_count"] != 0:
                raise FailClosedError(
                    "log is empty but the checkpoint records %d record(s): "
                    "the log was truncated or replaced"
                    % checkpoint["record_count"]
                )
            return
        if checkpoint is None:
            raise FailClosedError(
                "checkpoint is missing for a non-empty log: tail integrity "
                "cannot be confirmed"
            )
        if checkpoint["record_count"] != len(records):
            raise FailClosedError(
                "record count mismatch: log has %d, checkpoint has %d "
                "(tail deletion or truncation)"
                % (len(records), checkpoint["record_count"])
            )
        if checkpoint["last_record_hash"] != tip_hash:
            raise FailClosedError(
                "checkpoint tip mismatch: the last record does not match "
                "the checkpoint"
            )

    def _write_checkpoint(self, record_count, last_record_hash):
        """Atomically replace the checkpoint and read it back.

        The temporary file is created safely inside the pinned
        directory (F-17). After the replace and the directory fsync,
        the checkpoint is re-read and compared with the intended
        values: an update is only complete when the durable state is
        confirmed to be the intended one. Raises on any failure.
        """
        checkpoint = {
            "format": CHECKPOINT_FORMAT,
            "record_count": record_count,
            "last_record_hash": last_record_hash,
        }
        data = (canonical_json(checkpoint) + "\n").encode("utf-8")
        pin = self._checkpoint_pin
        fd, tmp_name = pin.make_temp(
            prefix=os.path.basename(self.checkpoint_path) + ".")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            pin.replace(tmp_name, self._checkpoint_name)
        except BaseException:
            try:
                pin.unlink(tmp_name)
            except OSError:
                pass
            raise
        pin.fsync()
        loaded = self._load_checkpoint()
        if (
            loaded is None
            or loaded["record_count"] != record_count
            or loaded["last_record_hash"] != last_record_hash
        ):
            raise FailClosedError(
                "checkpoint read-back does not match the intended update"
            )

    def _restore_checkpoint(self, data):
        """Restore checkpoint bytes snapshotted before an append.

        ``data`` is the previous content, or None when there was no
        checkpoint (in which case the file is removed). The directory
        fsync here is best-effort: whether the rollback as a whole
        succeeded is decided by the caller's read-back consistency
        check, not by this function alone.
        """
        pin = self._checkpoint_pin
        if data is None:
            if pin.stat(self._checkpoint_name) is not None:
                pin.unlink(self._checkpoint_name)
        else:
            fd, tmp_name = pin.make_temp(
                prefix=os.path.basename(self.checkpoint_path) + ".")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                pin.replace(tmp_name, self._checkpoint_name)
            except BaseException:
                try:
                    pin.unlink(tmp_name)
                except OSError:
                    pass
                raise
        try:
            pin.fsync()
        except OSError:
            pass

    # -- writing ---------------------------------------------------------
    def append(self, record):
        """Validate and append one record. Returns the stored record.

        Refuses (FailClosedError) when the record is invalid, when the
        existing log or checkpoint fails verification, or when the
        append cannot be completed transactionally. A failed append
        rolls back BOTH the log and the checkpoint; the failure is
        finalized only after the restored pre-append state has been
        re-verified. When rollback cannot restore a consistent state,
        the log is quarantined as indeterminate instead (F-15).

        An EVIDENCE_VERIFICATION claiming an internal VERIFIED is
        additionally bound to the truth of its claim at append time
        (finding F-18, rev6; boundary fixed as case A in rev7): its
        resolution receipt must recompute against the existing log
        state, and the evidence target is re-measured at append
        time (schema.validate_resolution_receipt). There is no
        capability argument: the rev5 token was removed after the
        audit showed that possessing it did not prove a resolution
        had been performed. Nor is the carrying path policed --
        in-process callers are inside the trusted computing base;
        what this store guarantees is that the claim is true of the
        actual target at the moment it is recorded.

        The existing records are read through read_all(), which
        validates their schema version (finding F-19, rev8): an
        append to a log written under a superseded schema version,
        or mixing versions, is refused before anything is written.
        """
        validate_record(record)
        # Premises and identity BEFORE any file creation (F-17,
        # rev5/rev6): acquiring the lock creates the lock file
        # through the pinned fd, so a directory whose premises no
        # longer hold, or that was moved outside the root
        # beforehand, must be refused here -- before the lock, and
        # therefore before anything is created anywhere.
        self._check_parent_premises()
        self._assert_directory_identity()
        with self._locked():
            self._check_quarantine()
            # Use-time structural checks (F-17, rev4/rev5): the pinned
            # directories must still be the directories at their
            # paths, and the store's files must still be distinct
            # files with no external alias, before anything is read
            # or written.
            self._assert_directory_identity()
            self._check_file_distinctness()
            self._check_link_counts()
            existing = self.read_all()
            # Pre-append verification (F-09): never extend a log whose
            # existing history does not verify against its checkpoint.
            tip_hash = _verify_chain(existing)
            self._check_against_checkpoint(existing, tip_hash)
            seq = len(existing) + 1
            if record["record_kind"] == "EVIDENCE_VERIFICATION":
                # Cross-record semantics (F-18, rev4): a verification
                # event must reference a registered evidence reference
                # and a valid correction target, whatever code path
                # built the record.
                validate_verification_event(record["payload"], existing, seq)
                # Binding to the truth of the claim (F-18, rev6;
                # boundary fixed as case A in rev7): an event
                # claiming an internal VERIFIED must carry a
                # resolution receipt that recomputes against THIS
                # log state, and its target is re-measured now. A
                # receipt minted for an earlier log state (a replayed
                # genuine event, a reused receipt) does not
                # recompute and is refused, and a claim whose target
                # does not actually hash to the registered value at
                # this moment is refused -- whichever code path built
                # the record. The store does not police the path
                # (in-process callers are inside the trusted
                # computing base); it establishes, itself and at
                # append time, that the verification the event claims
                # is true of the actual target.
                if (
                    record["payload"].get("verification_origin")
                    == "INTERNAL_RESOLUTION"
                    and record["payload"].get("result") == "VERIFIED"
                ):
                    validate_resolution_receipt(record, existing)
            prev_hash = existing[-1]["record_hash"] if existing else GENESIS_HASH
            stored = dict(record)
            stored["seq"] = seq
            stored["prev_hash"] = prev_hash
            stored["record_hash"] = _record_hash(stored, prev_hash)
            size_before = self._log_pin.stat(self._log_name).st_size
            old_checkpoint_bytes = self._read_checkpoint_bytes()
            try:
                fd = self._log_pin.open_file(
                    self._log_name, os.O_WRONLY | os.O_APPEND)
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    fh.write(canonical_json(stored) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                self._write_checkpoint(seq, stored["record_hash"])
            except Exception as exc:
                # Always raises FailClosedError (rolled back, or
                # quarantined when rollback could not be confirmed).
                self._rollback_append(size_before, old_checkpoint_bytes, exc)
            # Post-append alias re-check (F-17, rev6): the link
            # counts are re-checked AFTER the write. An alias planted
            # between the pre-write check and the write was written
            # through before anyone could refuse; that exposure
            # cannot be un-happened, but it is detected here at once:
            # the log is quarantined as indeterminate and the append
            # is reported as refused, so no later operation proceeds
            # as if isolation had held for this append.
            try:
                self._check_link_counts()
            except FailClosedError as exc:
                reason = (
                    "an external alias appeared during the append: "
                    "%s" % exc)
                try:
                    self._write_quarantine_marker(reason)
                except Exception:  # noqa: BLE001
                    pass
                raise FailClosedError(
                    "%s; the append is reported as refused and the "
                    "log is quarantined as indeterminate" % reason)
            # Post-operation identity re-check (F-17, rev5): if the
            # pinned directory was relocated WHILE this append ran,
            # the record and the checkpoint were still written
            # consistently into the pinned directory itself (every
            # operation is fd-relative, so the pair cannot be split),
            # but the operation spanned an isolation-boundary change
            # and is reported as refused rather than silently
            # accepted. Subsequent appends and verifies will keep
            # refusing until the directory is back at its path.
            try:
                self._assert_directory_identity()
            except FailClosedError as exc:
                raise FailClosedError(
                    "the store's directory was relocated during the "
                    "append; the record was written consistently to "
                    "the pinned directory, but the append is reported "
                    "as refused because isolation could not be "
                    "confirmed for the whole operation: %s" % exc
                )
            return stored

    def _rollback_append(self, size_before, old_checkpoint_bytes, cause):
        """Roll a failed append back and finalize its failure.

        Restores the log (truncate) and the checkpoint (snapshot).
        Whether the rollback succeeded is decided by re-reading and
        re-verifying the restored state: only when log and checkpoint
        agree again is the failure finalized as a clean refusal.
        Rollback-step errors (e.g. an fsync the storage layer refuses
        even during rollback) are reported with the failure, but they
        do not by themselves make the state indeterminate when the
        restored state verifiably agrees -- durability limits of that
        kind are stated in the module docstring, and any inconsistency
        that appears later is detected by verify(), never accepted
        silently. When the restored state does NOT agree, the log is
        marked quarantined-indeterminate. Always raises FailClosedError.
        """
        problems = []
        try:
            fd = self._log_pin.open_file(self._log_name, os.O_RDWR)
            with os.fdopen(fd, "r+b") as fh:
                fh.truncate(size_before)
                fh.flush()
                os.fsync(fh.fileno())
        except Exception as exc:  # noqa: BLE001
            problems.append("log rollback step error: %s" % exc)
        try:
            self._restore_checkpoint(old_checkpoint_bytes)
        except Exception as exc:  # noqa: BLE001
            problems.append("checkpoint rollback step error: %s" % exc)
        try:
            records = self.read_all()
            tip_hash = _verify_chain(records)
            self._check_against_checkpoint(records, tip_hash)
            consistent = True
        except Exception:  # noqa: BLE001
            consistent = False
        if consistent:
            message = (
                "append failed and was rolled back; the pre-append "
                "state was confirmed restored: %s" % cause
            )
            if problems:
                message += " (rollback step errors: %s)" % "; ".join(problems)
            raise FailClosedError(message)
        reason = (
            "append failed (%s) and the rollback could not restore a "
            "consistent log/checkpoint state (%s)"
            % (cause, "; ".join(problems) or "post-rollback state is inconsistent")
        )
        try:
            self._write_quarantine_marker(reason)
        except Exception as exc:  # noqa: BLE001
            raise FailClosedError(
                "%s; additionally, the quarantine marker could not be "
                "written: %s" % (reason, exc)
            )
        raise FailClosedError(
            "%s; the log is quarantined as indeterminate" % reason
        )

    # -- reading ---------------------------------------------------------
    def _read_log_bytes(self):
        """Raw bytes of the log file, read through the pinned
        directory. The single byte source behind read_all() and
        verify_and_read(), so both parse exactly what was read."""
        fd = self._log_pin.open_file(self._log_name, os.O_RDONLY)
        with os.fdopen(fd, "rb") as fh:
            return fh.read()

    def read_all(self):
        """Read every record in the log.

        The schema version of the EXISTING records is validated on
        the way in (finding F-19, rev8): a log written under a
        superseded schema version, or mixing versions, is refused
        here, so no caller -- verify(), append(), the evidence
        layer -- ever operates over records whose version was never
        checked. (Append-time validation of a NEW record is
        schema.validate_record, in append().) A line that is not
        valid JSON is refused as FailClosedError, not propagated as
        a bare JSONDecodeError (R9-04, 194-REPLY): see
        _parse_log_bytes.
        """
        return _parse_log_bytes(self._read_log_bytes())

    # -- integrity -------------------------------------------------------
    def verify(self):
        """Verify the whole log: hash chain AND external checkpoint.

        Returns True if intact. Raises FailClosedError identifying the
        first problem (chain break, tail truncation, checkpoint loss),
        or refusing outright while the log is quarantined. The records
        are read through read_all(), so their schema version is
        validated too (finding F-19, rev8): a log written under a
        superseded schema version, or mixing versions, never verifies
        as sound, however consistent its chain and checkpoint are.
        The pinned
        directories' identity, the store files' distinctness, and
        their link counts are re-checked at use time (F-17, rev4/rev5);
        the parent-directory premises are re-checked too (F-17, rev6).
        The identity check runs BEFORE the lock is taken, so a
        directory moved outside the root beforehand is refused before
        the lock file is created anywhere (F-17, rev5), and again at
        the end, so a relocation during the verify is reported rather
        than silently accepted.
        """
        self._check_parent_premises()
        self._assert_directory_identity()
        with self._locked():
            self._check_quarantine()
            self._assert_directory_identity()
            self._check_file_distinctness()
            self._check_link_counts()
            records = self.read_all()
            tip_hash = _verify_chain(records)
            self._check_against_checkpoint(records, tip_hash)
            self._assert_directory_identity()
        return True

    def verify_and_read(self):
        """Verify the whole log AND return its records, as one
        atomic operation (audit EVP/1-20261207-194-REPLY, R9-01).

        verify() followed by read_all() as two separate calls does
        NOT establish that the records a caller then uses are the
        records that were verified: each call re-reads the file,
        and the file can be replaced between them (the audit did
        exactly that and received the replaced records from a
        nominally "verified" read). This method performs ONE read
        of the log bytes under the lock, verifies the hash chain
        and the external checkpoint against exactly the records
        parsed from those bytes, and returns those same records --
        there is no second acquisition for a replacement to slip
        into. Before returning, the log bytes are read once more
        and compared with the verified snapshot: if the file
        changed during the operation, the read refuses rather than
        returning a snapshot whose on-disk counterpart has already
        moved (the same refuse-on-change discipline append()
        applies to the directory identity at the end of an
        operation). The use-time structural checks are verify()'s:
        parent premises, directory identity, quarantine, file
        distinctness and link counts. A caller that acts on "the
        verified records" must use this method, not a
        verify()/read_all() pair.
        """
        self._check_parent_premises()
        self._assert_directory_identity()
        with self._locked():
            self._check_quarantine()
            self._assert_directory_identity()
            self._check_file_distinctness()
            self._check_link_counts()
            raw = self._read_log_bytes()
            records = _parse_log_bytes(raw)
            tip_hash = _verify_chain(records)
            self._check_against_checkpoint(records, tip_hash)
            if self._read_log_bytes() != raw:
                raise FailClosedError(
                    "the log changed during the verified read; the "
                    "snapshot is refused rather than returned, "
                    "because the records that were verified are no "
                    "longer the records on disk (R9-01)")
            self._assert_directory_identity()
        return records

    @staticmethod
    def verify_snapshot(log_bytes, checkpoint_bytes):
        """Verify a log held entirely in memory and return its
        records (audit EVP/1-20261207-200-REPLY, R10-01).

        The records are parsed from ``log_bytes`` itself, the hash
        chain is recomputed over exactly those records, and the
        checkpoint parsed from ``checkpoint_bytes`` (None = the
        snapshot carries no checkpoint) must match them in count
        and tip -- the same guarantees verify() establishes,
        established over the given bytes. No file is read: a
        caller that has already authenticated the bytes (the
        retention layer, over a bundle whose SHA-256 matches its
        seal) gets records bound to those bytes, and nothing that
        happens to any file afterwards -- above all to a scratch
        restore of the same content -- can substitute other
        records for them. Verification failures are
        FailClosedError, as everywhere in this store.
        """
        records = _parse_log_bytes(log_bytes)
        tip_hash = _verify_chain(records)
        checkpoint = None
        if checkpoint_bytes is not None:
            checkpoint = _parse_checkpoint_bytes(checkpoint_bytes)
        _check_snapshot_against_checkpoint(records, tip_hash, checkpoint)
        return records


# Holdings of the store lock, per thread and per lock path. flock
# is per open file description: a process that already holds a
# log's lock (through locked()) would block against itself if a
# nested operation acquired the same lock file again on a new
# descriptor. _LockContext therefore records the holding and makes
# nested acquisitions in the holding thread no-ops; acquisitions
# from other threads or processes take the real flock and wait, as
# before.
_lock_holdings = threading.local()


class _LockContext:
    """One acquisition of a log's exclusive lock, reentrant within
    the holding thread. With no outer holding this is exactly the
    _FileLock acquisition the store has always made; under
    locked(), the store operations called inside the holding see
    the existing holding and neither re-acquire nor release it."""

    def __init__(self, log, precheck=False):
        self._log = log
        self._precheck = precheck
        self._inner = None

    def __enter__(self):
        holdings = getattr(_lock_holdings, "by_path", None)
        if holdings is None:
            holdings = _lock_holdings.by_path = {}
        key = self._log.lock_path
        if key in holdings:
            holdings[key] += 1
            return self
        if self._precheck:
            self._log._check_parent_premises()
            self._log._assert_directory_identity()
        inner = _FileLock(self._log._log_pin, self._log._lock_name)
        inner.__enter__()
        holdings[key] = 1
        self._inner = inner
        return self

    def __exit__(self, exc_type, exc, tb):
        holdings = _lock_holdings.by_path
        key = self._log.lock_path
        holdings[key] -= 1
        if holdings[key] > 0:
            return False
        del holdings[key]
        if self._inner is not None:
            return self._inner.__exit__(exc_type, exc, tb)
        return False


class _FileLock:
    """Exclusive advisory lock on a sibling lock file (fcntl.flock).

    The lock file is opened through the pinned directory with
    O_NOFOLLOW (F-17): a swapped-in symlink is refused rather than
    followed out of the root, and the lock always lands in the pinned
    directory itself, never in a directory substituted later.
    """

    def __init__(self, pin, lock_name):
        self._pin = pin
        self._lock_name = lock_name
        self._fh = None

    def __enter__(self):
        fd = self._pin.open_file(
            self._lock_name, os.O_CREAT | os.O_RDWR)
        self._fh = os.fdopen(fd, "a+")
        fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        finally:
            self._fh.close()
            self._fh = None
        return False
