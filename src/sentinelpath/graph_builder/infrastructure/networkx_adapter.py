"""
graph_builder.infrastructure.networkx_adapter
================================================

NetworkX implementation of GraphBuilderPort (see ADR 0001 for the choice
of NetworkX). This is where NetworkX is first used in the project.

MultiDiGraph choice
-------------------
We use MultiDiGraph instead of DiGraph because a host pair may have
multiple relation types (e.g. a successful authentication and a general
network connection). DiGraph would overwrite one edge with the other and
lose information. Each (source, target, key) triple in a MultiDiGraph is a
separate parallel edge. RelationType.value is the key, so there is at most
one edge per relation for a pair; repeated events of the same type increase
the edge weight, not the edge count.

Stateless design
----------------
This class holds no instance state. Each `build()` call creates a graph from
scratch; `merge_static_topology()` takes an existing snapshot and returns a
new one without mutation. This matches the immutable value-object design
of AttackGraphSnapshot (see core/models.py).
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime

import networkx as nx

from sentinelpath.core.models import (
    AttackGraphSnapshot,
    EventSource,
    GraphEdge,
    HostFeatureVector,
    NormalizedEvent,
    RelationType,
)

# MITRE ATT&CK T1021 (Remote Services) sub-techniques. If an observed
# technique starts with this prefix, label the connection as lateral
# movement (same MITRE category as the PORT_TO_TECHNIQUE table in phase 2).
LATERAL_MOVEMENT_TECHNIQUE_PREFIX = "T1021"


def _classify_relation(event: NormalizedEvent) -> RelationType:
    """Determine which graph relation type a single event represents.
    Classification order matters: more specific/stronger signals (successful
    authentication or a known lateral movement technique) are checked before
    the general signal that a connection exists.
    """

    if event.source is EventSource.AUTH and event.metadata.get("outcome") == "success":
        return RelationType.AUTHENTICATES_TO

    if event.mitre_technique_id is not None and event.mitre_technique_id.startswith(
        LATERAL_MOVEMENT_TECHNIQUE_PREFIX
    ):
        return RelationType.OBSERVED_LATERAL_MOVEMENT

    return RelationType.NETWORK_REACHABLE


def graph_to_snapshot(graph: nx.MultiDiGraph) -> AttackGraphSnapshot:
    edges = tuple(
        GraphEdge(
            source_node=source,
            target_node=target,
            relation=data["relation"],
            weight=data["weight"],
            mitre_technique_ids=data.get("mitre_technique_ids", ()),
        )
        for source, target, data in graph.edges(data=True)
    )
    return AttackGraphSnapshot(
        nodes=tuple(sorted(graph.nodes)),
        edges=edges,
        generated_at=datetime.now(UTC),
    )


def snapshot_to_graph(snapshot: AttackGraphSnapshot) -> nx.MultiDiGraph:
    """Convert an AttackGraphSnapshot back into an nx.MultiDiGraph.

    This lets `merge_static_topology` add edges to an existing snapshot.
    The Attack Path Engine also uses it for NetworkX algorithms (e.g.
    shortest_path) in phase 6, so it is a public module-level function.
    """

    graph: nx.MultiDiGraph = nx.MultiDiGraph()
    graph.add_nodes_from(snapshot.nodes)
    for edge in snapshot.edges:
        graph.add_edge(
            edge.source_node,
            edge.target_node,
            key=edge.relation.value,
            relation=edge.relation,
            weight=edge.weight,
            mitre_technique_ids=edge.mitre_technique_ids,
        )
    return graph


class NetworkXGraphBuilder:
    """Adapter implementing GraphBuilderPort with a NetworkX MultiDiGraph.
    It does not inherit from `domain.ports.GraphBuilderPort`; Protocol uses
    structural typing.
    """

    def build(
        self, events: list[NormalizedEvent], feature_vectors: list[HostFeatureVector]
    ) -> AttackGraphSnapshot:
        graph: nx.MultiDiGraph = nx.MultiDiGraph()
        graph.add_nodes_from(v.host_id for v in feature_vectors)

        edge_counts: Counter[tuple[str, str, RelationType]] = Counter()
        # Added in phase 6 (ADR 0007): also track observed specific MITRE
        # technique IDs for each (source, target, relation) triple. The
        # relation category is broad; this set is specific.
        edge_techniques: dict[tuple[str, str, RelationType], set[str]] = {}

        for event in events:
            if event.target_host is None:
                continue
            if event.source_host == event.target_host:
                continue  # Self-loop has no signal value (same decision as phase 2)

            relation = _classify_relation(event)
            key = (event.source_host, event.target_host, relation)
            edge_counts[key] += 1
            if event.mitre_technique_id is not None:
                edge_techniques.setdefault(key, set()).add(event.mitre_technique_id)

        for (source, target, relation), count in edge_counts.items():
            graph.add_node(source)
            graph.add_node(target)
            techniques = tuple(sorted(edge_techniques.get((source, target, relation), set())))
            graph.add_edge(
                source,
                target,
                key=relation.value,
                relation=relation,
                weight=float(count),
                mitre_technique_ids=techniques,
            )

        return graph_to_snapshot(graph)

    def merge_static_topology(
        self, snapshot: AttackGraphSnapshot, topology_edges: list[tuple[str, str]]
    ) -> AttackGraphSnapshot:
        graph = snapshot_to_graph(snapshot)

        for source, target in topology_edges:
            graph.add_node(source)
            graph.add_node(target)
            # Idempotency: merging the same static edge twice (e.g. if the
            # topology file is re-read) must not create a duplicate.
            # has_edge enforces this.
            if not graph.has_edge(source, target, key=RelationType.NETWORK_REACHABLE.value):
                graph.add_edge(
                    source,
                    target,
                    key=RelationType.NETWORK_REACHABLE.value,
                    relation=RelationType.NETWORK_REACHABLE,
                    weight=1.0,
                )

        return graph_to_snapshot(graph)

    def merge_detected_edges(
        self, snapshot: AttackGraphSnapshot, detected_edges: list[GraphEdge]
    ) -> AttackGraphSnapshot:
        """Merge rich edges from an external detector (e.g.
        discovery_detection.scan_detector) into an existing graph,
        including relation, weight, and mitre_technique_ids.

        Unlike merge_static_topology(), which always adds simple
        (source, target) pairs as NETWORK_REACHABLE with weight 1.0, this
        method adds the complete GraphEdge objects calculated by the caller.
        """
        graph = snapshot_to_graph(snapshot)

        for edge in detected_edges:
            graph.add_node(edge.source_node)
            graph.add_node(edge.target_node)
            key = edge.relation.value
            if not graph.has_edge(edge.source_node, edge.target_node, key=key):
                graph.add_edge(
                    edge.source_node,
                    edge.target_node,
                    key=key,
                    relation=edge.relation,
                    weight=edge.weight,
                    mitre_technique_ids=edge.mitre_technique_ids,
                )

        return graph_to_snapshot(graph)
