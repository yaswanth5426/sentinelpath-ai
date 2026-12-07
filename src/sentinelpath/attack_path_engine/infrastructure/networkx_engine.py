"""
attack_path_engine.infrastructure.networkx_engine
=====================================================

NetworkX implementation of AttackPathEnginePort. Deterministic; it does
not calculate probabilities (see ADR 0002 and the note in domain/ports.py).

A MultiDiGraph can contain multiple parallel edges between the same
(source, target) pair (phase 4, for different relation types). We must
choose one dominant edge for each hop in a CandidatePath (see ADR 0008).
This priority order selects which one: attack-related lateral movement
always takes precedence over a general network_reachable relation.
"""

from __future__ import annotations

from itertools import islice

import networkx as nx

from sentinelpath.core.models import AttackGraphSnapshot, CandidatePath, RelationType
from sentinelpath.graph_builder.infrastructure.networkx_adapter import snapshot_to_graph

RELATION_PRIORITY: dict[RelationType, int] = {
    RelationType.OBSERVED_LATERAL_MOVEMENT: 3,
    RelationType.AUTHENTICATES_TO: 2,
    RelationType.TRUSTS: 1,
    RelationType.NETWORK_REACHABLE: 0,
}

# The generator returned by nx.all_simple_paths is unbounded. In dense
# graphs, path counts can grow exponentially despite the hop cutoff (an
# algorithmic-complexity DoS vector). This budget limits enumeration.
MAX_ENUMERATED_PATHS = 10_000


def _dominant_edge_data(graph: nx.MultiDiGraph, source: str, target: str) -> dict:
    """Select the most attack-related parallel edge between source and
    target, according to RELATION_PRIORITY."""

    parallel_edges = graph.get_edge_data(source, target)
    best_key = max(
        parallel_edges, key=lambda key: RELATION_PRIORITY[parallel_edges[key]["relation"]]
    )
    return parallel_edges[best_key]


class NetworkXAttackPathEngine:
    """Adapter implementing AttackPathEnginePort with NetworkX. It
    does not inherit from `domain.ports.AttackPathEnginePort` because
    Protocol uses structural typing.
    """

    def find_candidate_paths(
        self, graph: AttackGraphSnapshot, start_node: str, max_hops: int = 4
    ) -> list[CandidatePath]:
        multi_graph = snapshot_to_graph(graph)
        if start_node not in multi_graph:
            return []

        # A simple DiGraph is enough to count paths (possible node
        # sequences); parallel edges do not matter. A path is identified by
        # its node sequence, not its relation types. Retrieve each hop's
        # details (weight, technique) separately from the original
        # MultiDiGraph with _dominant_edge_data below.
        simple_graph = nx.DiGraph(multi_graph)

        # Note: this version of nx.all_simple_paths requires `target`
        # (older versions treated an omitted target as "all reachable
        # nodes"). To preserve that behavior, pass every node except
        # start_node as a target, finding every path reachable within
        # max_hops.
        candidates: list[CandidatePath] = []
        possible_targets = set(simple_graph.nodes) - {start_node}
        if not possible_targets:
            return []

        all_paths = nx.all_simple_paths(
            simple_graph, source=start_node, target=possible_targets, cutoff=max_hops
        )
        for path in islice(all_paths, MAX_ENUMERATED_PATHS):
            if len(path) < 2:
                continue  # Trivial path with no hops

            hop_relations: list[RelationType] = []
            hop_weights: list[float] = []
            hop_technique_ids: list[tuple[str, ...]] = []
            techniques: set[str] = set()
            reason_parts: list[str] = []

            for hop_source, hop_target in zip(path, path[1:], strict=False):
                dominant = _dominant_edge_data(multi_graph, hop_source, hop_target)
                hop_relations.append(dominant["relation"])
                hop_weights.append(dominant["weight"])
                hop_techniques = dominant.get("mitre_technique_ids", ())
                hop_technique_ids.append(hop_techniques)
                techniques.update(hop_techniques)
                reason_parts.append(dominant["relation"].value)

            candidates.append(
                CandidatePath(
                    path_nodes=tuple(path),
                    plausible_techniques=tuple(sorted(techniques)),
                    structural_reason=" -> ".join(reason_parts),
                    hop_relations=tuple(hop_relations),
                    hop_weights=tuple(hop_weights),
                    hop_technique_ids=tuple(hop_technique_ids),
                )
            )

        return candidates

    def is_reachable(self, graph: AttackGraphSnapshot, source_node: str, target_node: str) -> bool:
        multi_graph = snapshot_to_graph(graph)
        if source_node not in multi_graph or target_node not in multi_graph:
            return False
        return bool(nx.has_path(multi_graph, source_node, target_node))
