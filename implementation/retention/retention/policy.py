"""Retention policy (contract sections 4, 6, 7, 14).

Elapsed times T01 / T12 / T23 (contract 4.5) were undetermined item
N-01 until the user decided them on 2026-12-07 (decision record:
~/vestard-ops/notes/retention_period_values_decision_2026-12-07.md,
option A "slow"): T01 = 3 calendar months, T12 = 12 calendar months,
T23 = 24 calendar months. They are policy configuration values here
(STANDARD_POLICY), expressed in calendar months in the retention
timezone. A policy whose value is None never makes the corresponding
transition eligible (contract 4.5); tests use None and 0-month
policies to exercise both sides of that rule.

The decision does NOT authorise applying transitions to production
records: this implementation remains isolated and synthetic-data only,
and per-period approvals for Stage 1->2 / 2->3 are still required
exactly as the contract states.

The compression method is listed as undetermined in contract 14; the
isolated implementation uses Python's standard-library zlib and
records the method and the concrete zlib version identifiers (build
time ZLIB_VERSION and runtime ZLIB_RUNTIME_VERSION, contract audit
179-REPLY R-29) in the policy and in every seal, as the contract
requires the choice to be recorded. This is an implementation design
choice, not a contract determination.

Stage 0->1 pre-approval (contract 4, 9.1; audit 179-REPLY R-24): the
transition refuses to start unless the policy carries a pre-approval
reference. STANDARD_POLICY deliberately carries none: the 2026-12-07
decision record determines the elapsed-time values (N-01) only and is
NOT a pre-approval of the policy as a whole, so the two are never
conflated. Tests that exercise Stage 0->1 under the decided values
attach a test-only pre-approval reference to a derived policy.
"""
import zlib
from dataclasses import dataclass
from typing import Optional

SUMMARY_SCHEMA_VERSION = "PHASE-A-RETENTION-SUMMARY/0.1"
SEAL_SCHEMA_VERSION = "PHASE-A-RETENTION-SEAL/0.1"
TOMBSTONE_SCHEMA_VERSION = "PHASE-A-RETENTION-TOMBSTONE/0.1"
TRANSITION_SCHEMA_VERSION = "PHASE-A-RETENTION-TRANSITION/0.1"
CHECKPOINT_FORMAT = "PHASE-A-RETENTION-CHECKPOINT/1"
PROGRAM_VERSION = "RETENTION-IMPL/0.12"

# Decision record for the elapsed-time values (user decision
# 2026-12-07, option A).
ELAPSED_VALUES_DECISION_REF = "retention_period_values_decision_2026-12-07"


@dataclass(frozen=True)
class RetentionPolicy:
    version: str = "RETENTION-POLICY/1.0"
    timezone: str = "Asia/Tokyo"
    # Elapsed times in calendar months; None = undetermined, in which
    # case the transition is never eligible (contract 4.5).
    t01_months: Optional[int] = None
    t12_months: Optional[int] = None
    t23_months: Optional[int] = None
    elapsed_values_ref: Optional[str] = None
    # Stage 0->1 runs on the policy's pre-approval (contract 4.2); the
    # approval reference is recorded in the transition history and seal.
    preapproval_ref_stage_0_to_1: Optional[str] = None
    # Compression recorded in policy and seals (contract 4.2, 7.1).
    # The version fields carry the concrete zlib version identifiers
    # (R-29): ZLIB_VERSION is the version of the headers the module
    # was built against, ZLIB_RUNTIME_VERSION the version of the
    # shared library actually loaded at runtime.
    compression_name: str = "zlib"
    compression_level: int = 9
    compression_library: str = "python-zlib (CPython standard library)"
    compression_zlib_version: str = zlib.ZLIB_VERSION
    compression_zlib_runtime_version: str = zlib.ZLIB_RUNTIME_VERSION
    program_version: str = PROGRAM_VERSION
    summary_schema_version: str = SUMMARY_SCHEMA_VERSION
    seal_schema_version: str = SEAL_SCHEMA_VERSION
    tombstone_schema_version: str = TOMBSTONE_SCHEMA_VERSION
    transition_schema_version: str = TRANSITION_SCHEMA_VERSION

    def elapsed_months_for(self, from_stage: int) -> Optional[int]:
        return {0: self.t01_months, 1: self.t12_months,
                2: self.t23_months}[from_stage]


# The standard policy carrying the values decided by the user on
# 2026-12-07 (T01=3 months, T12=12 months, T23=24 months).
STANDARD_POLICY = RetentionPolicy(
    version="RETENTION-POLICY/1.0",
    t01_months=3,
    t12_months=12,
    t23_months=24,
    elapsed_values_ref=ELAPSED_VALUES_DECISION_REF,
)

# A policy with all elapsed times undetermined: no transition is ever
# eligible under it. Kept for tests of the unset rule.
UNSET_POLICY = RetentionPolicy(version="RETENTION-POLICY/UNSET")
