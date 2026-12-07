# ADR 0005: Add Events to the Graph Builder Input

**Status:** Accepted
**Date:** Phase 4
**Context:** `graph_builder/domain/ports.py`

## Decision

Change `GraphBuilderPort.build()` to accept both `events` and
`feature_vectors` and return an `AttackGraphSnapshot`.

## Rationale

`HostFeatureVector` is an aggregate summary. It records how many distinct hosts
were contacted, but not which hosts. Building a `GraphEdge(source_node,
target_node, ...)` requires the source/target pair, which is available in each
raw `NormalizedEvent`, so the Graph Builder needs both inputs.

## Consequences

Edges come from observed event pairs, while nodes come from feature vectors.
This keeps hosts with no outbound connections in the graph. The calling
application layer must provide events and feature vectors from the same
window. This is another documented port refinement based on implementation.

## Signature History

The original Phase 1 signature accepted only `feature_vectors`. The Phase 4
signature is:

```python
def build(
    self, events: list[NormalizedEvent],
    feature_vectors: list[HostFeatureVector],
) -> AttackGraphSnapshot: ...
```

`distinct_target_hosts_count` records how many hosts were contacted, not which
ones. The feature vector is intentionally an aggregate, so it correctly drops
the pair identity needed for `GraphEdge(source_node, target_node, ...)`.
Raw events provide that pair. Feature vectors provide the node inventory,
which ensures hosts with no outgoing connections remain in the graph. The
application/use-case layer must supply events and feature vectors from the
same time window.

This is the second implementation-driven refinement of a Phase 1 port (see
ADR 0004); such a revision is expected when documented and justified.
