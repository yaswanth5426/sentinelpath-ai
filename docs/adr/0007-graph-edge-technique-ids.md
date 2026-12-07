# ADR 0007: Store MITRE Technique IDs on Graph Edges

**Status:** Accepted
**Date:** Phase 6
**Context:** `GraphEdge` in `core/models.py`

## Decision

Add `mitre_technique_ids: tuple[str, ...]` to `GraphEdge`, with an empty tuple
as its default.

## Rationale

The Phase 4 relation classifier used an event's `mitre_technique_id` to select
a broad `RelationType`, but discarded the specific ID. The graph could show
that two hosts had lateral movement between them, but not which technique was
observed. The Attack Path Engine needs these IDs to populate
`CandidatePath.plausible_techniques` and preserve the project's direct MITRE
ATT&CK mapping.

## Consequences

Edges retain every observed technique for a host pair, including multiple
techniques observed on different days. `NetworkXGraphBuilder.build()` also
tracks technique ID sets. The default preserves compatibility with existing
code and tests.

## Additional Implementation Consequences

Before this field existed, `_classify_relation()` inspected
`mitre_technique_id` to select a broad category such as
`OBSERVED_LATERAL_MOVEMENT`, then discarded the specific ID. Consequently,
a snapshot could show that lateral movement occurred between two hosts but
could not say which technique was observed. The Phase 6 Attack Path Engine
needs the IDs to populate `CandidatePath.plausible_techniques`; without them,
that field would remain empty and the direct MITRE ATT&CK mapping goal would
be lost.

`NetworkXGraphBuilder.build()` therefore tracks a set of technique IDs in
addition to edge counts (a dictionary keyed like the edge counter). The empty
tuple default means Phase 4 code and tests that predate this field remain
valid without knowing about it.
