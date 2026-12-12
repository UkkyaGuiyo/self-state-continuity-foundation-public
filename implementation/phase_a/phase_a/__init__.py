"""Phase A record foundation for the primitive-element circuit.

Phase A (design addendum TIME-STATE-PRIMITIVE-CIRCUIT-ADDENDUM, section 9)
is a record-only foundation:

- append-only episode records,
- evidence reference management,
- records of actual actions and observed outcomes,
- predictions kept separate from observations,
- raw resource observations only,
- version information (input contract, record schema, evaluator) and
  observation-contract information recorded with every episode.

Phase A generates NO judgments and NO derivations. Every evaluation item
is recorded with evaluation_status NOT_EVALUATED. There is no evaluator
in Phase A; the evaluator version field carries an explicit sentinel.
"""

__all__ = ["errors", "isolation", "schema", "store", "evidence", "records"]
