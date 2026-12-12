# Retention layer — isolated implementation of the retention contract (rev5)

Implements the record-retention contract ("oboroka" / gradual
fading) v14 — contract v13 accepted without conditions in E.L.I.S.
review EVP/1-20261207-171; v14 (elapsed-time values fixed, month-end
rule stated) accepted in EVP/1-20261207-181-REPLY — as an isolated
implementation on top of the Phase A record store. Rev2 applied the
fixes required by the implementation audit EVP/1-20261207-179-REPLY
(R-24 to R-29). Rev3 applied the EVP/1-20261207-181-REPLY fixes
(R-25/R-26/R-28). Rev4 applies the EVP/1-20261207-182-REPLY fixes:
R-25-A (eligibility origins are certified by a commit-time record
appended after the determining record's own append has completed —
write, fsync, checkpoint, read-back — so a recorded origin can
never precede the logical determination point; a transition
without its commit-time record is not time-determined and never
becomes eligible) and R-28-A (the chained log re-verifies its
directory boundary on every read and write, and the recovery
evidence directory is verified before fragment preservation, so a
store path swapped for a symlink after construction is refused).
Rev5 applies the EVP/1-20261207-184-REPLY fixes: R-25-B (a
commit-time record is semantically verified against the
determining record it certifies — target_record seq / record_hash /
record_kind / phase and the transition, seal, binding and period
fields — at every use; a missing reference, a mismatch, or a
duplicate fails closed, and an invalid existing record is never
repaired by appending a fresh one over it) and R-28-B (the common
durable write refuses a symbolic link pre-planted at its temp
path, creates the temp file exclusively with O_NOFOLLOW where
available, and verifies the created file sits inside the intended
parent directory, so no write path — checkpoint, log
initialisation, summary, bundle, recovery evidence — can be
redirected outside the store through a temp file).
The residual TOCTOU window and the premises under which it is
accepted are stated in the rev5 implementation report. Synthetic
data only; nothing here is deployed or connected to production
records.

## Layout

- `retention/` — the implementation package:
  - `chained_log.py` — append-only hash-chained log with external
    checkpoint (retention ledger, segment registry, recovery
    logbooks, anchor store). No update/delete API. When a boundary
    root is set, every read and write first re-verifies that no
    path element below the root is a symlink and that the resolved
    paths stay inside the root (R-28-A).
  - `manager.py` — segment registry, lazy creation, routing,
    handoff, reading, history.
  - `transitions.py` — Stage 0→1 / 1→2 / 2→3 transitions, the
    §9.2/§9.3 restart judgement tables and their recovery paths,
    the §9.4 tick, §8.2 reading, §10 derivation feasibility.
    Each transition's determining record (the 0→1 seal, the 1→2 and
    2→3 confirmation records) is followed by a commit-time record
    whose timestamp — read only after the determining record's
    append completed — is the T12/T23 eligibility origin (R-25-A).
    The commit-time record is verified against its target record
    before every use (R-25-B).
  - `summary.py` — mechanical summary generation (no LLM).
  - `classify.py` — value constraints (classes A/B/C, R-24 format,
    version acceptance forms) and FOLD/EVENT/PINNED/UNKNOWN
    classification.
  - `recovery.py` — the §7.5 recovery mechanism (4 paths, INTENT /
    COMPLETED brackets, recovery_id vs detection_fingerprint,
    quarantine).
  - `anchors.py` — external anchor store model.
  - `policy.py` — retention policy. The elapsed times decided by the
    user on 2026-12-07 (T01 = 3 months, T12 = 12 months, T23 = 24
    months; decision record
    `~/vestard-ops/notes/retention_period_values_decision_2026-12-07.md`)
    are `STANDARD_POLICY`. `None` means undetermined and never makes
    a transition eligible.
  - `util.py`, `errors.py`, `_phasea.py` — helpers; `_phasea` puts
    `implementation/phase_a/` on `sys.path` (the Phase A modules are
    used as-is, never modified).
- `tests/` — `run_tests.py` (224 invariant cases), `fixtures.py`
  plus generated JSON inputs under `tests/fixtures/`, results in
  `tests/test_results.json`, scratch stores under `tests/_tmp/`.

## Running the tests

```
cd implementation/retention
python3 tests/run_tests.py
```

The runner sets `PHASE_A_ALLOWED_ROOT` to `tests/_tmp/` itself;
when using the manager elsewhere, that variable must cover the
manager root (the Phase A write premise, phase_a.isolation).

## Boundaries

- Synthetic data only. Production Phase A records are never touched.
- No deployment: no systemd units are installed or enabled.
- Per-period approvals for Stage 1→2 / 2→3 are required exactly as
  contract v14 states; approvals recorded before the eligibility
  instant are invalid.
- `_crash_at` parameters in transitions/recovery are test hooks that
  raise `SimulatedCrash` at named points to exercise the restart
  windows; they are not contract behaviour.
