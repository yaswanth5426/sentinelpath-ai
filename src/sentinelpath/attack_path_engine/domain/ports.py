"""
attack_path_engine.domain.ports
=================================

Implementations of this port (Phase 6) must not use ML/statistics libraries
or import packages such as scikit-learn or torch.

This constraint is intentional. The Attack Path Engine performs graph theory:
deterministic algorithms such as reachability, shortest path, and cycle
detection. It does not answer "Which path is more likely?" That is the
responsibility of the prediction layer.

An implementation that violates this boundary (for example, by calculating
probability here) undermines the explainability described in ARCHITECTURE.md.
"""

from __future__ import annotations

from typing import Protocol

from sentinelpath.core.models import AttackGraphSnapshot, CandidatePath


class AttackPathEnginePort(Protocol):
    def find_candidate_paths(
        self,
        graph: AttackGraphSnapshot,
        start_node: str,
        max_hops: int = 4,
    ) -> list[CandidatePath]:
        """Find candidate paths that are structurally possible in the graph
        from the starting node.

        `max_hops` bounds graph traversal; unbounded traversal can cause
        combinatorial growth in large environments. MITRE ATT&CK kill chains
        rarely exceed four or five steps in practice, so the default balances
        performance and realistic scenarios.
        """
        ...

    def is_reachable(self, graph: AttackGraphSnapshot, source_node: str, target_node: str) -> bool:
        """Quickly check whether any structural path exists between two
        nodes when the full path list is not needed (for example, to verify
        whether a previous prediction is still reachable).
        """
        ...
