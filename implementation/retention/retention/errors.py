"""Exceptions for the retention layer.

FailClosedError is the single refusal exception, mirroring
phase_a.errors.FailClosedError semantics: any inconsistency, failed
verification, missing approval or undetermined state refuses the
operation instead of guessing (contract sections 2.3, 7.4, 7.5, 8, 9).
"""


class FailClosedError(Exception):
    """Operation refused; the system state is left unchanged."""


class QuarantineError(FailClosedError):
    """State quarantined (contract 7.5 branch 2 / 9.2 / 9.3).

    Carries a structured detail dict: the detection classification, the
    observed state, and the reason. A quarantined log/period is never
    auto-repaired and never receives new appends.
    """

    def __init__(self, message, detail=None):
        super().__init__(message)
        self.detail = detail or {}


class NotEligibleError(FailClosedError):
    """A stage transition is not eligible (contract 4.5): the elapsed
    time T is unset in the policy, or has not yet passed."""


class ApprovalError(FailClosedError):
    """A required per-period approval record is missing, or was given
    before the transition became eligible (contract 4.5)."""


class SimulatedCrash(Exception):
    """Test hook only: raised at named points inside transitions and
    recovery to simulate a process crash, leaving the files exactly as
    they were at that point. Not part of contract behaviour."""
