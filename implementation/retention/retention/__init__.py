"""Retention layer (record retention contract / "oboroka") isolated implementation.

Implements the retention contract v13 (E.L.I.S. review EVP/1-20261207-171,
ACCEPT without conditions) on top of the Phase A record store
(implementation/phase_a/: schema.py / store.py). The Phase A modules are
used as-is; nothing in phase_a/, phase_b/, drafts/ or the existing
results/ files is modified by this package.

The retention layer is a deterministic script layer (contract section 13):
no LLM is used anywhere. Summaries are mechanical aggregations of the
structured Phase A records only (contract section 6).
"""
