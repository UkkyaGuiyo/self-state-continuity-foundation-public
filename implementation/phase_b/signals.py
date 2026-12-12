#!/usr/bin/env python3
"""Signal classification (addendum v10 section 3.2.2) and the two-axis
resource state (section 3.2.3), as deterministic shared code for the
Phase B external monitor and its tests.

Stdlib only. No thresholds are introduced: a signal's classification
never upgrades because the same class repeats (section 3.2.2). The
two axes are recorded independently; neither is derived from the
other except where an observed fact directly shows both (the mapping
table of section 3.2.3).
"""

# Signal classes (section 3.2.2).
EXPLICIT_DEPLETION = "EXPLICIT_DEPLETION_SIGNAL"   # platform-side depletion signal
TEMPORARY_UNAVAILABLE = "TEMPORARY_UNAVAILABLE"    # explicit error / unavailable response
UNKNOWN_CAUSE_FAILURE = "UNKNOWN_CAUSE_FAILURE"    # failure of unknown cause
RECOVERY = "RECOVERY_SIGNAL"                       # explicit signal of restored availability

SIGNAL_CLASSES = (EXPLICIT_DEPLETION, TEMPORARY_UNAVAILABLE,
                  UNKNOWN_CAUSE_FAILURE, RECOVERY)

# Axis values (section 3.2.3).
AVAILABLE = "AVAILABLE"
UNAVAILABLE = "UNAVAILABLE"
UNKNOWN = "UNKNOWN"
DEPLETION_CONFIRMED = "DEPLETION_CONFIRMED"
NOT_DEPLETED_CONFIRMED = "NOT_DEPLETED_CONFIRMED"


def initial_state():
    """A resource with no observation yet: both axes UNKNOWN."""
    return {"availability": UNKNOWN, "depletion": UNKNOWN}


def apply_signal(state, signal_class):
    """Return the new two-axis state after one classified signal.

    Implements the mapping table of section 3.2.3 exactly:
    - EXPLICIT_DEPLETION: availability UNAVAILABLE (in the range the
      signal shows current unusability), depletion DEPLETION_CONFIRMED.
    - TEMPORARY_UNAVAILABLE: availability UNAVAILABLE; the depletion
      axis is NOT changed by this signal alone.
    - UNKNOWN_CAUSE_FAILURE: neither axis changes.
    - RECOVERY: availability AVAILABLE, depletion
      NOT_DEPLETED_CONFIRMED (what is currently usable is not
      currently depleted).
    The input state is not mutated.
    """
    if signal_class not in SIGNAL_CLASSES:
        raise ValueError(f"unknown signal class: {signal_class!r}")
    new = dict(state)
    if signal_class == EXPLICIT_DEPLETION:
        new["availability"] = UNAVAILABLE
        new["depletion"] = DEPLETION_CONFIRMED
    elif signal_class == TEMPORARY_UNAVAILABLE:
        new["availability"] = UNAVAILABLE
    elif signal_class == UNKNOWN_CAUSE_FAILURE:
        pass
    elif signal_class == RECOVERY:
        new["availability"] = AVAILABLE
        new["depletion"] = NOT_DEPLETED_CONFIRMED
    return new


def classify_observation(kind, detail):
    """Classify one raw observation into a section 3.2.2 signal class,
    or return None when the observation is not a signal at all (a
    plain fact to record, e.g. a sequence value).

    kind / detail conventions used by the Phase B collectors:
    - ("explicit_depletion", {...})  a source explicitly signals
      depletion -> EXPLICIT_DEPLETION.
    - ("explicit_error", {...})      a source explicitly returned an
      error / unavailable response -> TEMPORARY_UNAVAILABLE.
    - ("explicit_available", {...})  a source explicitly signals it
      is usable again / now -> RECOVERY.
    - ("unexplained_failure", {...}) a failure whose cause is not
      established -> UNKNOWN_CAUSE_FAILURE.
    - ("fact", {...})                an observed fact that is none of
      the above -> None (recorded as a fact, no axis change).
    """
    if kind == "explicit_depletion":
        return EXPLICIT_DEPLETION
    if kind == "explicit_error":
        return TEMPORARY_UNAVAILABLE
    if kind == "explicit_available":
        return RECOVERY
    if kind == "unexplained_failure":
        return UNKNOWN_CAUSE_FAILURE
    if kind == "fact":
        return None
    raise ValueError(f"unknown observation kind: {kind!r}")
