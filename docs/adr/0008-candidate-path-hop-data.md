# ADR 0008: Add Structured Per-Hop Data to CandidatePath

**Status:** Accepted
**Date:** Phase 6
**Context:** `CandidatePath` in `core/models.py`

## Decision

Add `hop_relations`, `hop_weights`, and `hop_technique_ids` to `CandidatePath`.
For a path of N nodes, each collection contains one item for each of its N−1
hops. `hop_technique_ids` preserves the technique IDs observed on each hop.

## Rationale

The Attack Path Engine remains deterministic and the Prediction Model only
ranks supplied candidates (ADR 0002). A free-form `structural_reason` string
is not reliable numeric input for prediction. Weighted Markov scoring needs
structured edge relations and weights. The model also needs the technique IDs
on the final hop to describe the next step; a path-wide union could incorrectly
present an earlier hop's technique as the prediction.

Passing structured hop data in `CandidatePath` keeps the Prediction Model
limited to the candidate paths it receives. Passing the entire graph to
`predict()` would weaken that boundary and allow the model to derive new paths.

## Consequences

Predictions can use edge evidence while the candidate-path boundary remains
enforced in code. The Attack Path Engine must populate these fields, and the
Prediction Model must consume them. Defaults preserve compatibility where
older candidate construction omits the added data.

## Additional Implementation Detail

The initial Phase 6 change added `hop_relations` and `hop_weights`, each with
N-1 entries for an N-node path. During implementation,
`hop_technique_ids: tuple[tuple[str, ...], ...]` was added as a third field.
`plausible_techniques` is the union across the path, but next-step prediction
must use only the final hop's techniques. Otherwise a technique from an
already-traversed first hop could be reported incorrectly as the next step.

Passing `AttackGraphSnapshot` to `predict()` was considered and rejected: it
would give the model the full graph and blur the ADR 0002 boundary, allowing
it in principle to discover paths outside `candidate_paths`. Enriching each
candidate gives the model only the structured hop information it needs.

The engine must choose a dominant edge when parallel MultiDiGraph edges exist.
`RELATION_PRIORITY` selects one relation for the candidate hop. This does not
discard the other edge types from `snapshot.edges`; all remain accessible in
the snapshot, while each candidate records one dominant relation.
