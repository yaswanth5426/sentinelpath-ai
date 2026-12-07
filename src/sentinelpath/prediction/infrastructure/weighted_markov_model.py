"""
prediction.infrastructure.weighted_markov_model
====================================================

MVP implementation of PredictionModelPort. See
docs/adr/0009-prediction-model-selection.md for the model-selection rationale:
the project has no labeled training data yet, so it uses an untrained method
that derives predictions from observed graph weights (empirical frequencies).

IMPORTANT LIMITATION: This is not a formally calibrated Bayesian posterior.
It ranks the supplied candidate_paths and normalizes their scores to a
probability distribution (sum = 1.0). Read a result as "this path has 62% of
the relative weight among the supplied candidates, based on observed
frequencies," not as a statistical claim that the path has a 62% real-world
probability. Reassess the method when labeled feedback becomes available, using
the triggers described in ADR 0009.

SECOND LIMITATION (corrected during implementation): The initial design
assumed longer chains would naturally receive a multiplicative penalty. That
was incorrect: edge weights are observation counts, usually >= 1, and
multiplying such values increases scores. A strongly observed two-hop chain
can score higher than a weakly observed one-hop chain; this is not necessarily
wrong when both steps have strong evidence. The claim "shorter paths are
always more likely" was removed. This scorer ranks by total evidence weight,
not hop count. A proper Markov chain would normalize each hop by the source
node's total outgoing weight, but that requires adding the outgoing total to
each CandidatePath hop (another extension to ADR 0008). This was deferred
outside the MVP scope and is documented here.

THIRD LIMITATION (found on real data with SentinelBench; ADR 0017): Raw edge
weight (the raw event count observed by Graph Builder; see networkx_adapter.py)
was multiplied directly into the score. Testing against real LANL data for
C17693 exposed a serious problem: high-volume legitimate traffic (for example,
a service connection repeated 496 times) could outweigh a rare but real
authentication event (weight=1) by 744x. All known attacker targets fell near
the bottom of the 343 candidates (around rank 250). The fix applies log1p to
weights before scoring. This preserves their ordering as evidence while
limiting unbounded growth; the 744x gap fell to about 13x. This applies the
same heavy-tail compression principle used with Tukey IQR in
discovery_detection.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime

from sentinelpath.core.models import (
    CandidatePath,
    PredictionResult,
    RelationType,
    TechniquePrediction,
)

# Prior multiplier for the "attack relevance" of each relation type. These
# values are informed assumptions based on security expertise, not exact
# science. Learned weights may replace them when labeled data is available
# (see ADR 0009).
DEFAULT_RELATION_PRIORS: dict[RelationType, float] = {
    RelationType.OBSERVED_LATERAL_MOVEMENT: 3.0,
    RelationType.AUTHENTICATES_TO: 2.0,
    RelationType.TRUSTS: 1.5,
    RelationType.NETWORK_REACHABLE: 1.0,
    # Phase B / ADR 0015: Discovery (TA0007) precedes Lateral Movement and is
    # weaker evidence, so it is set one step below the existing 1.0–3.0 scale.
    # This value was not tuned against ground truth (redteam.txt); it follows
    # the table's internal scale.
    RelationType.OBSERVED_SCANNING: 0.5,
}

# Map known MITRE ATT&CK technique IDs to human-readable names. The MVP
# includes only techniques currently produced by this project (see the Phase 2
# PORT_TO_TECHNIQUE table). For unknown IDs, use the ID itself as the name.
MITRE_TECHNIQUE_NAMES: dict[str, str] = {
    "T1021.001": "Remote Services: Remote Desktop Protocol",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1021.003": "Remote Services: Distributed Component Object Model",
    "T1021.004": "Remote Services: SSH",
    "T1021.005": "Remote Services: VNC",
    "T1021.006": "Remote Services: Windows Remote Management",
    "T1078": "Valid Accounts",
}


def _technique_name(technique_id: str) -> str:
    return MITRE_TECHNIQUE_NAMES.get(technique_id, technique_id)


class WeightedMarkovPredictionModel:
    """Adapter implementing PredictionModelPort with a weighted Markov
    method. It does not inherit from `domain.ports.PredictionModelPort`
    because Protocol uses structural typing.
    """

    def __init__(self, relation_priors: dict[RelationType, float] | None = None) -> None:
        self._relation_priors = relation_priors or DEFAULT_RELATION_PRIORS

    def model_name(self) -> str:
        return "weighted_markov_v1"

    def predict(self, candidate_paths: list[CandidatePath]) -> PredictionResult:
        if not candidate_paths:
            raise ValueError("predict() requires at least one CandidatePath")

        target_node = self._infer_target_node(candidate_paths)

        # Step 1: calculate a raw score for each path (hop weights multiplied
        # by relation priorities). Rank by total observed evidence, not hop
        # count; no claim is made that a shorter path is more likely (see the
        # second limitation in the module docstring).
        raw_scores: list[float] = []
        for path in candidate_paths:
            score = 1.0
            for relation, weight in zip(path.hop_relations, path.hop_weights, strict=True):
                # See the third limitation in the module docstring and ADR 0017:
                # compress raw event-count weights with log1p before scoring so
                # high-volume legitimate traffic does not overwhelm rare evidence.
                dampened_weight = math.log1p(weight)
                score *= dampened_weight * self._relation_priors.get(relation, 1.0)
            raw_scores.append(score)

        # Step 2: expand only paths with a known technique on the final hop
        # into (technique, path, raw_score) tuples. Paths with no known MITRE
        # technique (for example, network_reachable alone) are excluded because
        # PredictionResult is specifically for MITRE technique predictions.
        scored_predictions: list[tuple[str, CandidatePath, float]] = []
        for path, raw_score in zip(candidate_paths, raw_scores, strict=True):
            last_hop_techniques = self._last_hop_techniques(path)
            for technique_id in last_hop_techniques:
                scored_predictions.append((technique_id, path, raw_score))

        if not scored_predictions:
            return PredictionResult(
                target_node=target_node,
                predictions=(),
                model_name=self.model_name(),
                generated_at=datetime.now(UTC),
            )

        # Step 3: normalize to a total of 1.0 and sort by descending probability.
        total_score = sum(score for _, _, score in scored_predictions)
        predictions = tuple(
            sorted(
                (
                    TechniquePrediction(
                        technique_id=technique_id,
                        technique_name=_technique_name(technique_id),
                        probability=score / total_score,
                        contributing_path=path,
                    )
                    for technique_id, path, score in scored_predictions
                ),
                key=lambda p: p.probability,
                reverse=True,
            )
        )

        return PredictionResult(
            target_node=target_node,
            predictions=predictions,
            model_name=self.model_name(),
            generated_at=datetime.now(UTC),
        )

    @staticmethod
    def _infer_target_node(candidate_paths: list[CandidatePath]) -> str:
        """All candidates are expected to share the same starting node,
        as they normally come from one call to
        find_candidate_paths(start_node=X). Raise an explicit error if this
        assumption is violated, rather than returning a silently incorrect result.
        """

        origins = {path.path_nodes[0] for path in candidate_paths if path.path_nodes}
        if len(origins) != 1:
            raise ValueError(
                f"All candidate_paths must have the same starting node; "
                f"found: {sorted(origins)}"
            )
        return next(iter(origins))

    @staticmethod
    def _last_hop_techniques(path: CandidatePath) -> tuple[str, ...]:
        """Return the technique(s) observed on a path's final hop.
        A "next step" prediction must use the final transition (the newest
        observation): earlier hops are observed history, while the final hop
        is the predicted step.

        `hop_technique_ids[-1]` is used (see the ADR 0008 update)
        Use `hop_technique_ids[-1]` (see the ADR 0008 update), not
        `plausible_techniques`, which combines techniques from all hops and
        could incorrectly present an earlier technique as the next step.
        """

        if not path.hop_technique_ids:
            return ()
        return path.hop_technique_ids[-1]
