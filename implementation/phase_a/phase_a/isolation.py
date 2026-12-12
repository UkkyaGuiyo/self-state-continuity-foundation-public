"""Write-isolation enforcement for Phase A (audit findings F-14, F-17).

The record foundation may only write inside one fixed root: the
implementation/phase_a/ directory of this isolated lab. The root can
be overridden only explicitly, through the PHASE_A_ALLOWED_ROOT
environment variable, so the isolation target is always stated in the
runtime configuration rather than implied by the caller.

Every write path used by the store (log file, checkpoint file, lock
file, quarantine marker) is checked against the resolved root before
any file is created or modified. A path that resolves outside the
root (including via symlinks or ``..`` segments) is refused with
FailClosedError.

Rev3 hardening (finding F-17): rev2 derived the checkpoint temporary
file by string concatenation (``checkpoint_path + ".tmp"``) and
opened it with a plain ``open(..., "w")``. That path was never
checked against the root, and a pre-planted symlink at that name made
the store overwrite a file OUTSIDE the root; a name collision could
also make the "temporary" path coincide with the log itself.
Temporary files are therefore now created only through
:func:`make_temp_file`, which uses ``tempfile.mkstemp`` (O_CREAT |
O_EXCL: an existing file or symlink at a candidate name is never
followed) inside a directory that is itself verified to lie within
the root, and re-verifies the created path before returning it.

Rev4 hardening (audit EVP/1-20261206-114-REPLY, findings F-17/F-14):
rev3 checked the FINAL path component with O_NOFOLLOW, but a symlink
in a PARENT directory component was still followed: swapping a parent
directory for a symlink after construction redirected the store's
reads and writes outside the root. :class:`PinnedDirectory` therefore
pins a directory by file descriptor: it walks from the allowed
root's own fd component by component, opening every element with
O_NOFOLLOW relative to its parent's fd, and keeps the final fd.
Every file operation then runs relative to that pinned fd, so
renaming or replacing any path component afterwards cannot redirect
an operation outside the pinned directory. assert_identity()
re-walks the path at use time and compares (device, inode) with the
pinned fd, so a replaced directory is refused rather than silently
followed or silently abandoned.

Rev5 note (audit EVP/1-20261206-117-REPLY, finding F-17): pinning
alone did not order the checks safely -- the store acquired its lock
(which CREATES the lock file through the pinned fd) before asserting
identity, so a directory moved outside the root beforehand received
the lock creation before the refusal. The ordering fix lives in the
store (identity is asserted before the lock is taken, and again at
the end of each operation); this module's part is unchanged, except
that the store now also refuses store files whose link count is not
exactly 1, closing the external-hardlink alias path that inode
comparison among the store's own files could not see.

Rev6 addition (audit EVP/1-20261206-119-REPLY, finding F-17): the
audit corrected the rev5 report's claim that "whoever can rename
the store's directory can rewrite its files anyway" -- under POSIX
that does not hold in general: renaming a directory requires write
+ execute on its PARENT, which is a different permission from
writing the files inside it. The store therefore states and
enforces an explicit operating premise about its parent
directories (check_parent_directory_premises): the store's
directory and every ancestor up to and including the allowed root
must be owned by the user running the store, must not be writable
by "others", and must not be group-writable by a group held by any
other code-executing account (the lab tree's group ``nogroup`` is
held only by non-login system accounts, which cannot run arbitrary
code; see check_parent_directory_premises). Under that premise, no
principal other than the store's own user can rename, replace or
move the store's directory, so the move races that ordering alone
cannot close are outside the operating conditions rather than
silently assumed away. The store checks the premise at
construction and at every append / verify.

Rev7 addition (audit EVP/1-20261206-121-REPLY, finding F-17): the
rev6 premise read only owner, mode bits and group membership, and
the audit walked through it three ways. (1) A POSIX ACL granting
write+execute on a parent to another uid is invisible to mode
bits: the premise now refuses any directory carrying an extended
ACL outright (see _extended_acl_present) instead of growing an
ACL parser. (2) The group-holder lookup was cached per gid with
no invalidation, so the use-time re-check never saw accounts
added after the first lookup: the cache is gone and the account
databases are re-read on every check. (3) Rev6 trusted EVERY
non-login account by shell heuristic, wider than its own report
described: trust is now the explicit allowlist
TRUSTED_SYSTEM_ACCOUNTS, and any other holder of the group --
login or not -- fails the premise.
"""

import errno
import grp
import os
import pwd
import secrets
import stat
import tempfile

from .errors import FailClosedError

ENV_VAR = "PHASE_A_ALLOWED_ROOT"


def package_root():
    """The implementation/phase_a/ directory (parent of this package)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def allowed_root():
    """The resolved write root: explicit env override or the lab default."""
    override = os.environ.get(ENV_VAR)
    root = override if override else package_root()
    return os.path.realpath(root)


def require_within_root(path, purpose="write"):
    """Resolve ``path`` and require it to lie inside the allowed root.

    Returns the resolved absolute path. Raises FailClosedError when the
    path escapes the root.
    """
    root = allowed_root()
    resolved = os.path.realpath(path)
    if resolved != root and not resolved.startswith(root + os.sep):
        raise FailClosedError(
            "isolation violation: %s path %s resolves outside the allowed "
            "root %s" % (purpose, path, root)
        )
    return resolved


# System accounts trusted to hold a group of the store's ancestor
# directories without counting as "other writers" (finding F-17,
# rev7). The audit (EVP/1-20261206-121-REPLY) rejected rev6's rule,
# under which EVERY non-login account was silently trusted because
# its shell was nologin/false: a non-login account can still run
# code through its fixed service, so shell-based classification
# made the trust boundary wider than the report described. Trust
# is therefore an explicit allowlist, not a shell heuristic. These
# four are the only system accounts in this operating environment
# that hold a lab-tree group (they hold ``nogroup`` as their
# primary group); each runs only its fixed host service (package
# management helper, DHCP client, the unprivileged nobody uid,
# sync) and is part of the host's trusted computing base. ANY other
# account holding the group -- login or non-login -- counts as an
# other writer and the premise fails (Fail Closed). Extending this
# list is an operating decision to be recorded in the
# implementation report, never a code-side convenience.
TRUSTED_SYSTEM_ACCOUNTS = frozenset({"_apt", "dhcpcd", "nobody", "sync"})

_ACL_XATTR_NAMES = ("system.posix_acl_access", "system.posix_acl_default")


def _extended_acl_present(path):
    """Whether ``path`` carries an extended POSIX ACL (F-17, rev7).

    Detection point, deliberately a single replaceable function:
    an extended ACL exists when the POSIX ACL xattr (access or
    default) is present on the path. The kernel stores that xattr
    only when ACL entries beyond the file's mode exist, and removes
    it when the ACL is equivalent to the mode, so xattr presence
    is the presence of an extended ACL. ENODATA / ENOTSUP mean no
    extended ACL is held for the path; any other read failure is
    itself a premise failure and raises FailClosedError (the store
    does not guess about a directory whose ACL state it cannot
    read).

    The premise check REJECTS any directory carrying an extended
    ACL outright (the audit's recommended approach): Phase A does
    not parse ACL entries to decide whether a named user or group
    grant is acceptable, because mode bits alone cannot see those
    grants (rev6 checked only owner / mode bits / group members,
    and an ACL grant of write+execute on a parent to another uid
    passed the premise -- the audit reproduced the rename that
    then becomes possible).
    """
    for name in _ACL_XATTR_NAMES:
        try:
            os.getxattr(path, name)
        except OSError as exc:
            if exc.errno in (errno.ENODATA, errno.ENOTSUP):
                continue
            raise FailClosedError(
                "parent directory premise: cannot read the ACL "
                "state of %s: %s" % (path, exc))
        return True
    return False


def _other_group_writers(gid, owner_name):
    """Users other than ``owner_name`` who hold ``gid`` untrusted.

    A group grants its write bit to its listed members AND to every
    user whose primary group it is; both are counted here. A holder
    counts as an other writer unless it is on the explicit
    allowlist of trusted system accounts (see
    TRUSTED_SYSTEM_ACCOUNTS): in this operating environment the
    group ``nogroup`` is held, as a primary group, only by those
    four accounts, which run only their fixed host services and
    belong to the host's trusted computing base -- they are not
    principals who could rename the store's directory on their own
    behalf. Any other holder, including a non-login account that
    is not on the allowlist, is returned here and the premise
    fails (Fail Closed).

    The account databases are re-read on EVERY call (rev7): rev6
    cached the result per gid with no invalidation, so an account
    added to the group after the first check was never seen by the
    use-time re-check the premise promises (audit
    EVP/1-20261206-121-REPLY). Freshness is worth more than the
    saved lookups: the premise is only as good as its latest read.
    Returns a frozenset of user names.
    """
    by_name = {entry.pw_name: entry for entry in pwd.getpwall()}
    holders = set()
    try:
        holders.update(grp.getgrgid(gid).gr_mem)
    except KeyError:
        pass
    for entry in by_name.values():
        if entry.pw_gid == gid:
            holders.add(entry.pw_name)
    holders.discard(owner_name)
    return frozenset(
        name for name in holders
        if name not in TRUSTED_SYSTEM_ACCOUNTS)


def check_parent_directory_premises(dir_path):
    """Enforce the operating premise for a store directory (F-17, rev6).

    The premise, checked for ``dir_path`` itself and every ancestor
    up to and including the allowed root:

    - the directory is owned by the user running this process;
    - it is not writable by "others" (no o+w bit);
    - it carries no extended POSIX ACL (rev7): mode bits cannot
      see ACL grants, so a directory with an extended ACL is
      refused outright rather than parsed (see
      _extended_acl_present);
    - if it is group-writable, the group is held (as a listed
      member or as a primary group) by no account other than that
      user and the explicitly trusted system accounts (see
      _other_group_writers and TRUSTED_SYSTEM_ACCOUNTS).

    Under this premise no other principal can rename, replace or
    move the store's directory: the directory-move races that a
    check-then-act ordering cannot fully close are then performable
    only by the store's own user, who is inside the trust boundary
    (see the threat model in the rev6 implementation report).
    Raises FailClosedError when any part of the premise fails,
    including when the directory cannot be stat'ed at all.
    """
    root = allowed_root()
    target = os.path.realpath(dir_path)
    if target != root and not target.startswith(root + os.sep):
        raise FailClosedError(
            "parent directory premise: %s is outside the allowed "
            "root %s" % (dir_path, root))
    euid = os.geteuid()
    try:
        owner_name = pwd.getpwuid(euid).pw_name
    except KeyError:
        owner_name = None
    current = target
    while True:
        try:
            entry = os.stat(current)
        except OSError as exc:
            raise FailClosedError(
                "parent directory premise: cannot stat %s: %s"
                % (current, exc))
        if entry.st_uid != euid:
            raise FailClosedError(
                "parent directory premise: %s is owned by uid %d, "
                "not by the user running the store (uid %d): its "
                "owner could rename or replace the store's directory"
                % (current, entry.st_uid, euid))
        if entry.st_mode & stat.S_IWOTH:
            raise FailClosedError(
                "parent directory premise: %s is writable by others "
                "(mode %o): anyone could rename or replace the "
                "store's directory" % (current, stat.S_IMODE(entry.st_mode)))
        if _extended_acl_present(current):
            raise FailClosedError(
                "parent directory premise: %s carries an extended "
                "POSIX ACL: ACL grants are invisible to the mode "
                "bits this premise checks, so the directory is "
                "refused outright rather than parsed" % current)
        if entry.st_mode & stat.S_IWGRP:
            writers = _other_group_writers(entry.st_gid, owner_name)
            if writers:
                raise FailClosedError(
                    "parent directory premise: %s is group-writable "
                    "and group %d has other member(s) %s who could "
                    "rename or replace the store's directory"
                    % (current, entry.st_gid, sorted(writers)))
        if current == root:
            break
        current = os.path.dirname(current)


def make_temp_file(directory, prefix, suffix=".tmp"):
    """Create a new temporary file inside the allowed root, safely.

    The directory must itself resolve inside the root. The file is
    created with ``tempfile.mkstemp`` (O_CREAT | O_EXCL), so an
    existing file or symlink is never followed or overwritten, and
    the unpredictable name cannot collide with the log, checkpoint,
    lock or quarantine paths. The created path is re-verified against
    the root before it is returned.

    Returns ``(fd, path)`` with the file open for writing. Raises
    FailClosedError when the directory or the created path escapes
    the root.
    """
    directory = require_within_root(directory, "temporary file directory")
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=prefix, suffix=suffix)
    try:
        require_within_root(tmp_path, "temporary file")
    except BaseException:
        os.close(fd)
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise
    return fd, tmp_path


class PinnedDirectory:
    """A directory inside the allowed root, pinned by file descriptor.

    Construction checks ``path`` against the root (string level,
    via require_within_root) and then walks from the root's fd down
    to the directory, opening each component with O_NOFOLLOW relative
    to its parent fd: a symlink at ANY component -- including a
    parent directory swapped in before construction -- makes the walk
    fail instead of being followed. The resulting fd refers to the
    directory inode itself, so later renames or replacements of path
    components cannot redirect operations performed through this
    object; they can only make assert_identity() refuse.

    The walk uses the path AS GIVEN (absolute, normalized, but never
    symlink-resolved): resolving the path first would silently follow
    a swapped-in symlink to the same inode and defeat the identity
    check, so require_within_root's resolved form is used only for
    the containment check and messages, never for the walk itself.

    All operations take a bare file NAME (no directory part) and run
    relative to the pinned fd, opening files with O_NOFOLLOW.
    """

    def __init__(self, path):
        self.path = require_within_root(path, "directory")
        self._given_path = os.path.abspath(path)
        self._fd = self._walk()

    def _walk(self):
        root = allowed_root()
        try:
            fd = os.open(
                root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as exc:
            raise FailClosedError(
                "allowed root cannot be opened safely: %s" % exc)
        relative = os.path.relpath(self._given_path, root)
        if relative.startswith(".." + os.sep) or relative == "..":
            os.close(fd)
            raise FailClosedError(
                "directory %s does not literally descend from the "
                "allowed root %s and cannot be pinned"
                % (self._given_path, root))
        if relative == ".":
            return fd
        try:
            for part in relative.split(os.sep):
                next_fd = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=fd,
                )
                os.close(fd)
                fd = next_fd
        except OSError as exc:
            os.close(fd)
            raise FailClosedError(
                "directory %s cannot be pinned without following "
                "symlinks: %s" % (self.path, exc))
        return fd

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def identity(self):
        """(device, inode) of the pinned directory itself."""
        st = os.fstat(self._fd)
        return (st.st_dev, st.st_ino)

    def assert_identity(self):
        """Re-walk the path and require it to still be this directory.

        Called at use time (finding F-17): a directory that was
        renamed away, replaced by another directory, or replaced by
        a symlink after pinning is refused, never followed.
        """
        try:
            fresh = PinnedDirectory(self._given_path)
        except FailClosedError:
            raise
        except OSError as exc:  # defensive; _walk already wraps OSError
            raise FailClosedError(
                "directory identity cannot be confirmed for %s: %s"
                % (self.path, exc))
        try:
            if fresh.identity() != self.identity():
                raise FailClosedError(
                    "directory was replaced after it was pinned: %s"
                    % self.path)
        finally:
            fresh.close()

    def open_file(self, name, flags):
        """Open ``name`` relative to the pinned directory.

        O_NOFOLLOW is always added: a final component that is (or has
        become) a symlink is refused, never followed.
        """
        try:
            return os.open(name, flags | os.O_NOFOLLOW, dir_fd=self._fd)
        except OSError as exc:
            raise FailClosedError(
                "cannot open %s in pinned directory %s without "
                "following symlinks: %s" % (name, self.path, exc))

    def stat(self, name):
        """lstat of ``name`` relative to the pin, or None when absent.

        lstat semantics: a dangling symlink still counts as present
        (its own entry exists), which is what existence checks for
        markers and checkpoints require (finding F-15).
        """
        try:
            return os.stat(name, dir_fd=self._fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise FailClosedError(
                "cannot stat %s in pinned directory %s: %s"
                % (name, self.path, exc))

    def exists(self, name):
        return self.stat(name) is not None

    def unlink(self, name):
        os.unlink(name, dir_fd=self._fd)

    def replace(self, src_name, dst_name):
        os.replace(src_name, dst_name,
                   src_dir_fd=self._fd, dst_dir_fd=self._fd)

    def fsync(self):
        os.fsync(self._fd)

    def make_temp(self, prefix):
        """Create a new file in the pinned directory, safely.

        O_CREAT | O_EXCL with an unpredictable name: an existing file
        or symlink at a candidate name is never followed or
        overwritten, and the name cannot collide with the store's own
        files. Returns ``(fd, name)``.
        """
        for _ in range(100):
            name = "%s%s.tmp" % (prefix, secrets.token_hex(8))
            try:
                fd = os.open(
                    name,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=self._fd,
                )
            except FileExistsError:
                continue
            return fd, name
        raise FailClosedError(
            "cannot allocate a temporary file name in %s" % self.path)
