"""tests.test_networkx_graph_builder
====================================

These tests exercise actual module behavior because NetworkX is installed
in this environment (unlike phases 2/3, where validation was manual).
"""

from __future__ import annotations

from datetime import UTC, datetime

from sentinelpath.core.models import (
    EventSource,
    GraphEdge,
    HostFeatureVector,
    NormalizedEvent,
    RelationType,
)
from sentinelpath.graph_builder.infrastructure.networkx_adapter import NetworkXGraphBuilder

NOW = datetime.now(UTC)


def _event(**overrides) -> NormalizedEvent:
    defaults = dict(
        event_id="e",
        timestamp=NOW,
        source=EventSource.NETWORK,
        source_host="host-a",
        target_host="host-b",
        user=None,
        raw_action="tcp_connect:port_8080",
        mitre_technique_id=None,
        metadata={},
    )
    defaults.update(overrides)
    return NormalizedEvent(**defaults)


def _feature_vector(host_id: str) -> HostFeatureVector:
    return HostFeatureVector(
        host_id=host_id,
        window_start=NOW,
        window_end=NOW,
        distinct_users_count=0,
        distinct_target_hosts_count=0,
        failed_auth_ratio=0.0,
        off_hours_activity_ratio=0.0,
    )


def test_isolated_host_appears_as_node_without_edges() -> None:
    """A host with no outgoing connections must still be a graph node,
    so the Attack Path Engine can ask whether the host is reachable
    (see the rationale in ADR 0005)."""
    builder = NetworkXGraphBuilder()
    snapshot = builder.build(events=[], feature_vectors=[_feature_vector("host-isolated")])

    assert snapshot.nodes == ("host-isolated",)
    assert snapshot.edges == ()


def test_successful_auth_event_creates_authenticates_to_edge() -> None:
    builder = NetworkXGraphBuilder()
    event = _event(source=EventSource.AUTH, metadata={"outcome": "success"})

    snapshot = builder.build(events=[event], feature_vectors=[])

    assert len(snapshot.edges) == 1
    edge = snapshot.edges[0]
    assert edge.relation is RelationType.AUTHENTICATES_TO
    assert edge.source_node == "host-a"
    assert edge.target_node == "host-b"


def test_failed_auth_event_does_not_create_authenticates_to_edge() -> None:
    builder = NetworkXGraphBuilder()
    event = _event(source=EventSource.AUTH, metadata={"outcome": "failure"})

    snapshot = builder.build(events=[event], feature_vectors=[])

    assert len(snapshot.edges) == 1
    assert snapshot.edges[0].relation is RelationType.NETWORK_REACHABLE


def test_t1021_technique_creates_lateral_movement_edge() -> None:
    builder = NetworkXGraphBuilder()
    event = _event(mitre_technique_id="T1021.001")

    snapshot = builder.build(events=[event], feature_vectors=[])

    assert snapshot.edges[0].relation is RelationType.OBSERVED_LATERAL_MOVEMENT


def test_edge_carries_specific_mitre_technique_ids() -> None:
    """Phase 6 / ADR 0007: a relation is a broad category, but the edge must
also carry specific technique IDs for the Attack Path Engine."""

    builder = NetworkXGraphBuilder()
    event = _event(mitre_technique_id="T1021.001")

    snapshot = builder.build(events=[event], feature_vectors=[])

    assert snapshot.edges[0].mitre_technique_ids == ("T1021.001",)


def test_edge_accumulates_multiple_distinct_techniques() -> None:
    """If different techniques are observed between the same host pair at
different times (e.g. RDP one day and another T1021 sub-technique another
day), mitre_technique_ids must contain them all."""

    builder = NetworkXGraphBuilder()
    events = [
        _event(mitre_technique_id="T1021.001"),
        _event(mitre_technique_id="T1021.002"),
    ]

    snapshot = builder.build(events=events, feature_vectors=[])

    assert len(snapshot.edges) == 1  # Same relation category produces one edge
    assert snapshot.edges[0].mitre_technique_ids == ("T1021.001", "T1021.002")
    assert snapshot.edges[0].weight == 2.0


def test_edge_without_technique_has_empty_technique_ids() -> None:
    builder = NetworkXGraphBuilder()
    event = _event(mitre_technique_id=None)

    snapshot = builder.build(events=[event], feature_vectors=[])

    assert snapshot.edges[0].mitre_technique_ids == ()


def test_unclassified_traffic_creates_network_reachable_edge() -> None:
    builder = NetworkXGraphBuilder()
    event = _event(mitre_technique_id=None)

    snapshot = builder.build(events=[event], feature_vectors=[])

    assert snapshot.edges[0].relation is RelationType.NETWORK_REACHABLE


def test_repeated_identical_events_increase_edge_weight_not_edge_count() -> None:
    builder = NetworkXGraphBuilder()
    events = [_event(mitre_technique_id="T1021.001") for _ in range(5)]

    snapshot = builder.build(events=events, feature_vectors=[])

    assert len(snapshot.edges) == 1  # One edge
    assert snapshot.edges[0].weight == 5.0  # Weight reflects five observations


def test_same_host_pair_can_have_multiple_relation_types_in_parallel() -> None:
    """Demonstrate the MultiDiGraph choice: the same host pair can have both
an authenticates_to and a network_reachable edge at once. See the module
docstring for why MultiDiGraph is used instead of DiGraph."""


    builder = NetworkXGraphBuilder()
    events = [
        _event(source=EventSource.AUTH, metadata={"outcome": "success"}),
        _event(
            source=EventSource.NETWORK, mitre_technique_id=None, raw_action="tcp_connect:port_9999"
        ),
    ]

    snapshot = builder.build(events=events, feature_vectors=[])

    relations = {e.relation for e in snapshot.edges}
    assert relations == {RelationType.AUTHENTICATES_TO, RelationType.NETWORK_REACHABLE}
    assert len(snapshot.edges) == 2


def test_events_without_target_host_are_ignored() -> None:
    builder = NetworkXGraphBuilder()
    event = _event(target_host=None)

    snapshot = builder.build(events=[event], feature_vectors=[])

    assert snapshot.edges == ()


def test_self_loop_events_are_ignored() -> None:
    builder = NetworkXGraphBuilder()
    event = _event(source_host="host-a", target_host="host-a")

    snapshot = builder.build(events=[event], feature_vectors=[])

    assert snapshot.edges == ()


def test_hosts_seen_only_in_events_are_still_added_as_nodes() -> None:
    """Hosts seen in events must be added to the graph even when feature_vectors
is empty (defensive completeness)."""

    builder = NetworkXGraphBuilder()
    event = _event(source_host="host-x", target_host="host-y")

    snapshot = builder.build(events=[event], feature_vectors=[])

    assert set(snapshot.nodes) == {"host-x", "host-y"}


def test_merge_static_topology_adds_new_edge() -> None:
    builder = NetworkXGraphBuilder()
    base_snapshot = builder.build(
        events=[], feature_vectors=[_feature_vector("host-a"), _feature_vector("host-b")]
    )

    merged = builder.merge_static_topology(base_snapshot, topology_edges=[("host-a", "host-b")])

    assert len(merged.edges) == 1
    assert merged.edges[0].relation is RelationType.NETWORK_REACHABLE
    assert merged.edges[0].source_node == "host-a"


def test_merge_static_topology_is_idempotent() -> None:
    """Merging the same static topology twice must not produce duplicate edges
(e.g. if topology.json is periodically re-read and merged)."""

    builder = NetworkXGraphBuilder()
    base_snapshot = builder.build(events=[], feature_vectors=[])

    once = builder.merge_static_topology(base_snapshot, topology_edges=[("host-a", "host-b")])
    twice = builder.merge_static_topology(once, topology_edges=[("host-a", "host-b")])

    assert len(twice.edges) == 1


def test_merge_static_topology_preserves_existing_behavioral_edges() -> None:
    builder = NetworkXGraphBuilder()
    behavioral_event = _event(source=EventSource.AUTH, metadata={"outcome": "success"})
    base_snapshot = builder.build(events=[behavioral_event], feature_vectors=[])

    merged = builder.merge_static_topology(base_snapshot, topology_edges=[("host-c", "host-d")])

    relations = {e.relation for e in merged.edges}
    assert RelationType.AUTHENTICATES_TO in relations  # Existing behavioral edge was preserved
    assert len(merged.edges) == 2  # Existing behavioral edge plus new static edge

def test_merge_detected_edges_preserves_relation_weight_and_technique() -> None:
    builder = NetworkXGraphBuilder()
    snapshot = builder.build(events=[], feature_vectors=[])

    detected = [
        GraphEdge(
            source_node="attacker",
            target_node="host1",
            relation=RelationType.OBSERVED_SCANNING,
            weight=2.0,
            mitre_technique_ids=("T1046",),
        )
    ]
    merged = builder.merge_detected_edges(snapshot, detected)

    assert len(merged.edges) == 1
    edge = merged.edges[0]
    assert edge.relation == RelationType.OBSERVED_SCANNING
    assert edge.weight == 2.0
    assert edge.mitre_technique_ids == ("T1046",)


def test_merge_detected_edges_is_idempotent() -> None:
    builder = NetworkXGraphBuilder()
    snapshot = builder.build(events=[], feature_vectors=[])
    detected = [
        GraphEdge(
            source_node="a", target_node="b",
            relation=RelationType.OBSERVED_SCANNING, weight=3.0,
            mitre_technique_ids=("T1046",),
        )
    ]
    once = builder.merge_detected_edges(snapshot, detected)
    twice = builder.merge_detected_edges(once, detected)
    assert len(twice.edges) == len(once.edges) == 1
