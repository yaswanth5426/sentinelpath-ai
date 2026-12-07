"""
graph_builder.domain.ports
===========================

This port makes no reference to NetworkX or any other graph library. Its
contract uses only core.models.AttackGraphSnapshot. The concrete NetworkX
implementation lives in infrastructure/networkx_adapter.py (phase 4).

This separation lets us change the NetworkX vs. Neo4j decision discussed in
ARCHITECTURE.md later (for example, if the node count exceeds 100,000) by
replacing only the adapter in infrastructure/. Consumers such as the Attack
Path Engine and Baseline Behavior remain unaffected.

PHASE 4 REVISION (see docs/adr/0005-graph-builder-events-parameter.md)
--------------------------------------------------------------------------
The `build()` signature gained an `events: list[NormalizedEvent]` parameter.
Phase 1 accepted only `feature_vectors`. During implementation, we found
that HostFeatureVector is intentionally an aggregated summary and does not
contain the source_host/target_host pair needed to create edges.
"""

from __future__ import annotations

from typing import Protocol

from sentinelpath.core.models import AttackGraphSnapshot, HostFeatureVector, NormalizedEvent


class GraphBuilderPort(Protocol):
    """Adapter contract for producing an AttackGraphSnapshot from raw
    events and host feature vectors.
    """

    def build(
        self, events: list[NormalizedEvent], feature_vectors: list[HostFeatureVector]
    ) -> AttackGraphSnapshot:
        """Build the current attack graph snapshot from events (for edge
        identity) and feature vectors (for the node inventory)."""
        ...

    def merge_static_topology(
        self, snapshot: AttackGraphSnapshot, topology_edges: list[tuple[str, str]]
    ) -> AttackGraphSnapshot:
        """Merge static network topology (e.g. subnet access rules or
        adjacency derived from firewall ACLs) with the behavioral graph.

        These use separate methods because the behavioral graph changes
        frequently (with each event batch), while static topology changes
        much less often (e.g. when a subnet is added). Combining them in
        one `build` method would cause unnecessary recomputation.
        """
        ...
