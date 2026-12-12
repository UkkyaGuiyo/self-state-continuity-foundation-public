"""Errors for the Phase A record foundation.

Fail Closed policy: any validation failure, unresolvable reference, or
integrity mismatch raises FailClosedError and the operation is refused.
Nothing is silently skipped, defaulted, or partially written.
"""


class FailClosedError(Exception):
    """Raised when an operation must be refused under Fail Closed rules."""
