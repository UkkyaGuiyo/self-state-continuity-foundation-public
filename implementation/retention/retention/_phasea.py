"""Phase A bootstrap: make the phase_a package importable.

The retention layer builds on implementation/phase_a/ (schema.py /
store.py) without modifying or reimplementing it. The phase_a package
directory is three levels up from this file's package.
"""
import sys
from pathlib import Path

_PHASE_A_PARENT = (
    Path(__file__).resolve().parent.parent.parent / "phase_a"
)

if str(_PHASE_A_PARENT) not in sys.path:
    sys.path.insert(0, str(_PHASE_A_PARENT))
