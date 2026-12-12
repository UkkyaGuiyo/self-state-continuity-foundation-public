"""Evidence reference management (addendum section 5.1; D7/C30 recording side).

Evidence references are registered as EVIDENCE_REF records inside the
append-only log itself, so the registry is part of the immutable history.

Rev2 hardening (audit finding F-10):

- The expected SHA-256 is mandatory. The schema refuses to register a
  reference without one, and resolve() independently refuses to return
  a verified result for any entry whose recorded hash is missing or
  malformed: a reference that was never hash-checked is never reported
  as verified.
- Duplicate evidence_ref_id registrations are refused when the
  registry is built (rev1 silently let the later registration
  overwrite the earlier one).

Rev3 hardening (audit findings F-16, F-18):

- Provenance binding (F-16). In rev2 the source log argument of
  resolve() was optional, and nothing checked that the registry being
  resolved was actually built from the log being verified: passing no
  log, or an unrelated intact log, returned VERIFIED even for a
  registry built from a tampered log. Rev3 makes the source log
  mandatory, and build_registry() binds the registry to the exact
  record list it was built from (a digest over the canonical form of
  every record, in order). resolve() verifies the log's integrity
  (hash chain + external checkpoint), then requires the registry's
  bound digest to equal the digest of the log's current records: a
  registry built from any other record list -- tampered, older, or
  unrelated -- is refused, and a hand-assembled registry without a
  binding never resolves as verified.
- Persisted verification history (F-18). Verification outcomes are
  appended to the log as EVIDENCE_VERIFICATION records (via
  record_verification / resolve_and_record), carrying the reference
  id, the verification time, the observed hash, the result, and an
  optional link (corrects_record_seq) to an earlier verification
  event that the event corrects or supersedes. The verification
  history of a reference can therefore be reconstructed from the log
  afterwards (verification_history), instead of existing only as a
  return value.

Rev4 hardening (audit EVP/1-20261206-114-REPLY, findings F-16, F-18):

- Registry immutability and rebuild-at-resolve (F-16). Rev3 bound the
  registry to its source records by digest, but the registry itself
  remained a mutable dict: after construction, an entry's locator and
  expected hash could be rewritten, and resolve() then verified an
  UNREGISTERED target. Rev4 makes the built registry immutable
  (entries are deep-frozen; the mapping refuses every mutation), and
  -- decisively -- resolve() no longer trusts the passed registry's
  entries at all: after verifying the log and the digest binding, it
  REBUILDS the registry from the log's current records and resolves
  against the rebuilt entries. Values inside a caller-supplied
  registry object are never the basis of a VERIFIED result.
- Verification-event integrity (F-18). An internal VERIFIED event can
  only be minted by resolve_and_record, from an actual resolution:
  the public record_verification() refuses
  VERIFIED + INTERNAL_RESOLUTION, so no caller can record an
  unperformed internal verification. Verifications reported from
  outside are recorded with origin EXTERNAL_OBSERVATION, distinctly.
  A hash-mismatch refusal now carries the actually observed hash, and
  resolve_and_record persists it in the REJECTED event's structured
  observed_sha256 field (rev3 kept it only inside the reason text).
  Correction links are validated against the log at append time (see
  schema.validate_verification_event) and again when a history is
  read back (verification_history).

Rev5 hardening (audit EVP/1-20261206-117-REPLY, findings F-16, F-18):

- Registry immutability, strictly (F-16). Rev4's report claimed the
  registry "refuses every mutation", but two routes still went
  through: the in-place union assignment (``registry |= {...}``,
  which dict implements without consulting the overridden update())
  and plain attribute assignment (``registry.records_digest = ...``
  rewrote the provenance binding itself). Rev5 refuses both:
  __ior__ is refused like every other mutator, and attribute
  assignment / deletion is refused once the registry is built
  (sealed). The report wording is corrected accordingly in the rev5
  implementation report: what is claimed is exactly what the class
  now enforces for the mapping and attribute surface. (An explicit
  unbound call such as dict.__setitem__(registry, ...) bypasses any
  Python-level guard by construction; resolution safety does not
  depend on it, because resolve() rebuilds the entries from the
  verified log and never trusts this object's values.)
- Internal-verification capability (F-18). Rev4 stopped the public
  recording function from minting an internal VERIFIED, but a record
  built by hand -- or with the public record builder -- and appended
  directly to the log still could. Rev5 bound the minting right to
  the resolution path via a capability token presented to the store
  by this module's _append_verification_event.

Rev6 hardening (audit EVP/1-20261206-119-REPLY, finding F-18):

- Resolution receipt instead of a capability token (F-18). The
  audit bypassed rev5's token twice over: _append_verification_event
  is callable from outside this module and attached the token
  automatically (so calling the helper directly minted an internal
  VERIFIED without any resolution), and the token object itself
  could be grabbed from the schema module and presented to append()
  directly. The audit's point stands: possessing a token is not
  performing a resolution, and correct code is not the same as code
  used via the correct path. Rev6 removes the token entirely and
  replaces the binding with a resolution receipt
  (schema.resolution_receipt): resolve_and_record, after an actual
  resolution, computes a receipt over the registered entry, the
  hash measured from the target's bytes, and the log state
  immediately before the event, and records it IN the event. The
  store verifies the receipt at append time and re-measures the
  target at append time, so the event's claim is established by the
  recording path itself, not by who carried it. As defence in
  depth, _append_verification_event now refuses to carry an
  internal VERIFIED at all -- it serves only REJECTED events and
  external observations; internal VERIFIED events are minted solely
  by _mint_internal_verified, from resolve_and_record. Read-back
  (verification_history) revalidates each internal VERIFIED event's
  receipt against the records preceding it.

Rev7 trust-boundary statement (audit EVP/1-20261206-121-REPLY,
finding F-18; the auditor's recommended "case A"):

- The rev6 report contradicted itself: its threat model listed
  direct calls to internal helpers as an adversary, while its
  trust-boundary section excluded same-process code from the
  adversary set. Rev7 fixes the boundary in ONE place, here:
  code running inside this process -- including this module's
  internal helpers such as _mint_internal_verified -- is INSIDE
  the trusted computing base. No claim of path exclusivity within
  the process is made: a direct call to _mint_internal_verified
  from in-process code can mint an event, exactly as
  resolve_and_record does.
- What F-18 guarantees is therefore defined by the STORE, not by
  the calling path: an internal VERIFIED enters the log only when
  the verification it claims is true of the actual target at
  append time, because append recomputes the resolution receipt
  against the log state and re-measures the target's bytes
  against its registration (schema.validate_resolution_receipt).
  A direct mint carrying a hash the target does not actually have
  is refused by the store; a direct mint whose claim is true
  records a true event. "The code is correct" and "the code was
  used via the correct path" are different statements; this
  foundation guarantees the first kind of truth (the recorded
  claim is true when recorded), and treats the second as a
  property of the trusted in-process caller, not something the
  record layer can enforce from inside the same process. If
  in-process code must ever be treated as an adversary, the
  boundary has to move to a process separation -- a design
  decision outside Phase A, recorded as such in the rev7 report.

Resolution is Fail Closed:
- an unregistered reference cannot be resolved,
- a reference whose locator target does not exist cannot be resolved,
- a reference whose recorded SHA-256 does not match the target's actual
  bytes cannot be resolved,
- a resolution without its source log, or with a registry not bound
  to that log, cannot be resolved.
"""

import hashlib
import os
from types import MappingProxyType

from .errors import FailClosedError
from .records import evidence_verification as _verification_record
from .schema import (
    check_resolution_receipt,
    is_sha256,
    resolution_receipt,
)
from .store import canonical_json

ORIGIN_INTERNAL = "INTERNAL_RESOLUTION"
ORIGIN_EXTERNAL = "EXTERNAL_OBSERVATION"


class _ResolutionRefusal(FailClosedError):
    """A resolution refusal that may carry the observed target hash.

    When a target exists but its bytes do not match the recorded
    SHA-256, the hash that WAS observed is evidence about the target's
    actual state; resolve_and_record persists it in the REJECTED
    event's structured observed_sha256 field instead of leaving it
    only inside the refusal text (finding F-18, rev4).
    """

    def __init__(self, message, observed_sha256=None):
        super().__init__(message)
        self.observed_sha256 = observed_sha256


def _records_digest(records):
    """Digest binding a registry to one exact record list.

    Covers every record's canonical form, in order, so any change to
    the underlying records (tampering, truncation, substitution)
    changes the digest.
    """
    digest = hashlib.sha256()
    for record in records:
        digest.update(canonical_json(record).encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def _freeze(value):
    """Deep-freeze a registration payload (finding F-16, rev4).

    Dicts become mapping proxies and lists become tuples, recursively,
    so neither the entry itself nor anything nested inside it can be
    rewritten after the registry is built.
    """
    if isinstance(value, dict):
        return MappingProxyType(
            {key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def _mutation_refused(self, *args, **kwargs):
    raise FailClosedError(
        "an evidence registry is immutable once built: build a new "
        "registry from the log instead of modifying this one")


class EvidenceRegistry(dict):
    """A registry of evidence references bound to its source records.

    Behaves as a read-only dict of evidence_ref_id -> registration
    payload, and additionally carries ``records_digest``: the digest
    of the exact record list it was built from. resolve() requires
    this binding to match the source log it is given (finding F-16).

    Rev4: the registry is immutable. Entries are deep-frozen at build
    time and every mutating mapping operation is refused: a registry
    that could be rewritten after construction would let a caller
    substitute an unregistered target for a registered one (the
    rev3 bypass). resolve() additionally rebuilds the entries from
    the verified log, so even a foreign object carrying a digest is
    never trusted for its values.

    Rev5: the immutability is made strict (finding F-16). Rev4 left
    two routes open: the in-place union assignment (``|=``), which
    dict implements in C without consulting the overridden update(),
    and attribute assignment, which could rewrite ``records_digest``
    -- the provenance binding itself. Both are refused now: __ior__
    joins the refused mutators, and once construction finishes the
    instance is sealed, so attribute assignment and deletion raise
    FailClosedError as well.
    """

    def __init__(self, entries, records_digest):
        super().__init__(
            {key: _freeze(value) for key, value in entries.items()})
        self.records_digest = records_digest
        object.__setattr__(self, "_sealed", True)

    def __setattr__(self, name, value):
        if self.__dict__.get("_sealed", False):
            raise FailClosedError(
                "an evidence registry is immutable once built: "
                "attribute %r cannot be (re)assigned; build a new "
                "registry from the log instead" % name)
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        if self.__dict__.get("_sealed", False):
            raise FailClosedError(
                "an evidence registry is immutable once built: "
                "attribute %r cannot be deleted" % name)
        object.__delattr__(self, name)

    __setitem__ = _mutation_refused
    __delitem__ = _mutation_refused
    __ior__ = _mutation_refused
    pop = _mutation_refused
    popitem = _mutation_refused
    clear = _mutation_refused
    update = _mutation_refused
    setdefault = _mutation_refused


def build_registry(records):
    """Index EVIDENCE_REF records from a log's record list.

    The returned registry is bound to this exact record list (see
    EvidenceRegistry). Raises FailClosedError on a duplicate
    evidence_ref_id: two registrations under one id would make every
    later resolution ambiguous, so the registry itself is refused.
    """
    registry = {}
    for record in records:
        if record.get("record_kind") == "EVIDENCE_REF":
            payload = record["payload"]
            evidence_ref_id = payload["evidence_ref_id"]
            if evidence_ref_id in registry:
                raise FailClosedError(
                    "duplicate evidence_ref_id registered: %s" % evidence_ref_id
                )
            registry[evidence_ref_id] = payload
    return EvidenceRegistry(registry, _records_digest(records))


def resolve(registry, evidence_ref_id, log=None):
    """Resolve one registered evidence reference against its source log.

    The source log is mandatory (finding F-16): its integrity is
    verified first (hash chain + external checkpoint), and the
    registry must be bound to that log's current records. Returns a
    dict describing the verified target. Raises FailClosedError when
    the log is missing, when the registry is not bound to the log,
    when the reference is unknown, when its expected hash is missing
    or malformed, or when its target cannot be verified.
    """
    if log is None:
        raise FailClosedError(
            "a source log is required to resolve evidence reference %s: "
            "resolution without the log it was registered in is refused"
            % evidence_ref_id
        )
    log.verify()
    records_digest = getattr(registry, "records_digest", None)
    if records_digest is None:
        raise FailClosedError(
            "registry is not bound to a source log: an unverified "
            "registry never resolves as verified"
        )
    records = log.read_all()
    if _records_digest(records) != records_digest:
        raise FailClosedError(
            "registry was not built from the given log: provenance "
            "mismatch for evidence reference %s" % evidence_ref_id
        )
    # Rebuild at resolve time (finding F-16, rev4): the entries that
    # are actually resolved come from the verified log's records,
    # never from the caller-supplied registry object. The passed
    # registry contributes only its provenance binding (the digest);
    # its values are not trusted, so a registry whose entries were
    # substituted -- or a foreign object carrying a digest -- cannot
    # redirect a resolution to an unregistered target.
    entry = build_registry(records).get(evidence_ref_id)
    if entry is None:
        raise FailClosedError("unregistered evidence reference: %s" % evidence_ref_id)
    recorded_sha256 = entry.get("recorded_sha256")
    if recorded_sha256 is None:
        raise FailClosedError(
            "evidence reference %s has no recorded SHA-256: an unverified "
            "reference is never resolved as verified" % evidence_ref_id
        )
    if not is_sha256(recorded_sha256):
        raise FailClosedError(
            "evidence reference %s has a malformed recorded SHA-256"
            % evidence_ref_id
        )
    locator = entry["locator"]
    if not os.path.isfile(locator):
        raise FailClosedError(
            "evidence target does not exist for %s: %s" % (evidence_ref_id, locator)
        )
    with open(locator, "rb") as fh:
        data = fh.read()
    actual_sha256 = hashlib.sha256(data).hexdigest()
    if recorded_sha256 != actual_sha256:
        raise _ResolutionRefusal(
            "evidence hash mismatch for %s: recorded %s, actual %s"
            % (evidence_ref_id, recorded_sha256, actual_sha256),
            observed_sha256=actual_sha256,
        )
    return {
        "evidence_ref_id": evidence_ref_id,
        "locator": locator,
        "target_version": entry["target_version"],
        "size_bytes": len(data),
        "sha256": actual_sha256,
        "verified": True,
    }


def _append_verification_event(
    log,
    episode_ref,
    recorded_at_utc,
    evidence_ref_id,
    result,
    verified_at_utc,
    verification_origin,
    observed_sha256=None,
    note=None,
    corrects_record_seq=None,
):
    """Build and append one EVIDENCE_VERIFICATION record.

    Internal: callers go through record_verification (which enforces
    the origin discipline) or resolve_and_record (which records the
    outcome of an actual resolution).

    This helper does NOT carry internal VERIFIED events (finding
    F-18, rev6): it refuses them outright, as defence in depth. In
    rev5 this helper was the place that presented the capability
    token to the store, and the audit minted an internal VERIFIED
    by calling the helper directly -- the helper itself had become
    the forgery path. Internal VERIFIED events are therefore minted
    by _mint_internal_verified, which binds the event to the
    measured hash with a resolution receipt; its normal caller is
    resolve_and_record, with the outcome of a resolution it
    actually performed. Under the rev7 trust boundary (case A; see
    the module docstring) the minting helper itself is inside the
    trusted computing base and may be called directly by in-process
    code -- the guarantee is not the path but the store's
    append-time re-verification of the event's claim. This helper
    still refuses to carry one, because it attaches no receipt:
    routing every internal VERIFIED through the one minting helper
    keeps the receipt discipline in exactly one place.
    """
    if result == "VERIFIED" and verification_origin == ORIGIN_INTERNAL:
        raise FailClosedError(
            "this helper does not carry an internal VERIFIED event: "
            "internal VERIFIED events are minted by "
            "_mint_internal_verified with a resolution receipt "
            "(normally from resolve_and_record)")
    record = _verification_record(
        episode_ref,
        recorded_at_utc,
        evidence_ref_id,
        result,
        verified_at_utc,
        verification_origin=verification_origin,
        observed_sha256=observed_sha256,
        note=note,
        corrects_record_seq=corrects_record_seq,
    )
    return log.append(record)


def _mint_internal_verified(
    log,
    episode_ref,
    recorded_at_utc,
    evidence_ref_id,
    observed_sha256,
    corrects_record_seq=None,
):
    """Mint an internal VERIFIED event bound to a measured hash.

    The normal caller is resolve_and_record, with the hash its
    resolution actually measured. Under the rev7 trust boundary
    (case A; see the module docstring), in-process callers are
    inside the trusted computing base, so a direct call to this
    helper is not treated as an attack and is not refused for its
    path: what the foundation enforces is that the event can only
    be RECORDED when its claim is true at append time. The event
    carries a resolution receipt computed over the registered
    entry, the claimed measured hash, and the log state
    immediately before the event (finding F-18, rev6). The store
    re-verifies the receipt -- and re-measures the target -- at
    append time; a claimed hash the target does not actually have,
    or a log that has moved on since the receipt was computed,
    makes the append fail (Fail Closed) rather than recording an
    untrue or stale-bound event.
    """
    record = _verification_record(
        episode_ref,
        recorded_at_utc,
        evidence_ref_id,
        "VERIFIED",
        recorded_at_utc,
        verification_origin=ORIGIN_INTERNAL,
        observed_sha256=observed_sha256,
        corrects_record_seq=corrects_record_seq,
    )
    receipt = resolution_receipt(record, log.read_all())
    record["payload"]["resolution_receipt"] = receipt
    return log.append(record)


def record_verification(
    log,
    episode_ref,
    recorded_at_utc,
    evidence_ref_id,
    result,
    verified_at_utc,
    *,
    verification_origin,
    observed_sha256=None,
    note=None,
    corrects_record_seq=None,
):
    """Append one EVIDENCE_VERIFICATION event to the log (F-18).

    Returns the stored record. The event is part of the append-only
    history: it is never edited afterwards; a later re-verification
    or correction is a further event, linked to the event it corrects
    via corrects_record_seq.

    Origin discipline (finding F-18, rev4): verification_origin is
    mandatory. A VERIFIED event with origin INTERNAL_RESOLUTION is
    refused here -- internal verified events are minted through
    _mint_internal_verified (normally called by resolve_and_record
    from a resolution that actually happened), so this function
    cannot be used to record one. That refusal is defence in depth,
    not the trust boundary: under the rev7 boundary (case A) the
    minting helper itself is in-process and trusted, and the
    store's append-time re-verification is what keeps any minted
    event true (see the module docstring). A verification performed
    outside this foundation is recorded with origin
    EXTERNAL_OBSERVATION (VERIFIED included): it is persisted as a
    reported observation, distinctly from an internal resolution,
    and history readers can tell the difference. REJECTED events of
    either origin may be recorded here (a refusal grants no trust),
    always with their reason.
    """
    if result == "VERIFIED" and verification_origin == ORIGIN_INTERNAL:
        raise FailClosedError(
            "record_verification cannot mint an internal VERIFIED "
            "event: internal VERIFIED events are minted by "
            "_mint_internal_verified with a resolution receipt "
            "(normally from resolve_and_record)")
    return _append_verification_event(
        log,
        episode_ref,
        recorded_at_utc,
        evidence_ref_id,
        result,
        verified_at_utc,
        verification_origin,
        observed_sha256=observed_sha256,
        note=note,
        corrects_record_seq=corrects_record_seq,
    )


def resolve_and_record(
    log,
    registry,
    evidence_ref_id,
    episode_ref,
    recorded_at_utc,
    corrects_record_seq=None,
):
    """Resolve a reference and persist the outcome in the log (F-18).

    On success a VERIFIED event (origin INTERNAL_RESOLUTION, with the
    observed hash) is appended and the resolution dict is returned;
    if that append itself fails, the resolution is NOT reported -- a
    verification that could not be persisted must not be presented as
    established. On refusal a REJECTED event with the refusal reason
    is appended on a best-effort basis (when the log itself is the
    problem, that append will also be refused, and the original
    refusal stands); when the refusal observed the target's actual
    hash (a hash mismatch), that hash is persisted in the event's
    structured observed_sha256 field as well as in the reason text
    (finding F-18, rev4). The original FailClosedError is re-raised.

    corrects_record_seq, when given, links the new event to an
    earlier verification event it corrects (a re-verification); the
    link is validated against the log at append time.
    """
    try:
        resolved = resolve(registry, evidence_ref_id, log)
    except FailClosedError as exc:
        try:
            _append_verification_event(
                log,
                episode_ref,
                recorded_at_utc,
                evidence_ref_id,
                "REJECTED",
                recorded_at_utc,
                ORIGIN_INTERNAL,
                observed_sha256=getattr(exc, "observed_sha256", None),
                note=str(exc),
                corrects_record_seq=corrects_record_seq,
            )
        except FailClosedError:
            pass
        raise
    _mint_internal_verified(
        log,
        episode_ref,
        recorded_at_utc,
        evidence_ref_id,
        resolved["sha256"],
        corrects_record_seq=corrects_record_seq,
    )
    return resolved


def verification_history(records, evidence_ref_id):
    """All verification events for one reference, in log order.

    Each entry is the event payload plus its ``seq`` in the log, so a
    correction chain (corrects_record_seq) can be followed. This is
    how the verification state of a reference is reconstructed after
    the fact (finding F-18).

    Read-back integrity (rev4): the events are re-validated while the
    history is built -- a VERIFIED event without an observed hash,
    or a correction link that does not point at an earlier
    EVIDENCE_VERIFICATION of the same reference, raises
    FailClosedError instead of being presented as history. A log
    whose verification events are semantically inconsistent is not
    silently readable as if it were sound.

    Read-back integrity (rev6): an INTERNAL_RESOLUTION + VERIFIED
    event's resolution receipt is additionally recomputed against
    the records preceding the event (check_resolution_receipt): an
    event whose receipt was minted for a different preceding state
    -- or that carries no receipt -- is refused as history, so a
    log file assembled by hand cannot present a forged internal
    verification as established history either.
    """
    by_seq = {record.get("seq"): record for record in records}
    history = []
    for index, record in enumerate(records):
        if record.get("record_kind") == "EVIDENCE_VERIFICATION":
            payload = record["payload"]
            if payload["evidence_ref_id"] == evidence_ref_id:
                if (payload["result"] == "VERIFIED"
                        and "observed_sha256" not in payload):
                    raise FailClosedError(
                        "verification event at seq %s claims VERIFIED "
                        "without an observed hash" % record.get("seq"))
                if (payload["result"] == "VERIFIED"
                        and payload.get("verification_origin")
                        == ORIGIN_INTERNAL):
                    check_resolution_receipt(record, records[:index])
                if "corrects_record_seq" in payload:
                    target_seq = payload["corrects_record_seq"]
                    target = by_seq.get(target_seq)
                    if (
                        target is None
                        or target.get("record_kind") != "EVIDENCE_VERIFICATION"
                        or target["payload"].get("evidence_ref_id")
                        != evidence_ref_id
                        or target_seq >= record["seq"]
                    ):
                        raise FailClosedError(
                            "verification event at seq %s has an "
                            "invalid correction link to seq %s"
                            % (record.get("seq"), target_seq))
                entry = dict(payload)
                entry["seq"] = record["seq"]
                history.append(entry)
    return history
