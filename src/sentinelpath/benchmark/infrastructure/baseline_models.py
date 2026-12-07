"""
benchmark.infrastructure.baseline_models
============================================

Simple baseline models for SentinelBench that implement
PredictionModelPort. Their purpose is not to be "good" but to measure
whether our main model (WeightedMarkovModel, ADR 0009) actually performs
better than these simple alternatives. A model that does not outperform\nrandom guessing has questionable value.

Neither model reads ground truth (redteam.txt); they inspect only the
structure of the candidate_paths list they receive (see category 1 in
LEAKAGE_PREVENTION.md).
"""

from __future__ import annotations

import random
from collections import Counter
from datetime import UTC, datetime

from sentinelpath.core.models import CandidatePath, PredictionResult, TechniquePrediction


def _technique_for(path: CandidatePath) -> str:
    if path.hop_technique_ids and path.hop_technique_ids[-1]:
        return path.hop_technique_ids[-1][0]
    return "UNKNOWN"


class RandomBaselineModel:
    """Assign a random (but normalized) probability to each candidate
    path. This is the minimum bar for any real model; failing to beat it
    means the model is not capturing a useful signal.
    """

    def __init__(self, seed: int | None = None) -> None:
        self._rng = random.Random(seed)

    def predict(self, candidate_paths: list[CandidatePath]) -> PredictionResult:
        if not candidate_paths:
            return PredictionResult("", (), self.model_name(), datetime.now(UTC))

        raw_weights = [self._rng.random() for _ in candidate_paths]
        total = sum(raw_weights)
        predictions = tuple(
            TechniquePrediction(
                technique_id=_technique_for(path),
                technique_name=_technique_for(path),
                probability=w / total,
                contributing_path=path,
            )
            for path, w in zip(candidate_paths, raw_weights, strict=True)
        )
        predictions = tuple(sorted(predictions, key=lambda p: p.probability, reverse=True))
        return PredictionResult(
            target_node=candidate_paths[0].path_nodes[0],
            predictions=predictions,
            model_name=self.model_name(),
            generated_at=datetime.now(UTC),
        )

    def model_name(self) -> str:
        return "random_baseline_v1"


class MostConnectedBaselineModel:
    """Rank by the number of candidate paths reaching each target, not
    by their weights; this measures only multi-path connectivity. It is
    intentionally simpler than the main Weighted Markov model (ADR 0009):
    it ignores observed edge weights (behavior frequency/type) and uses
    only the graph topology.
    """

    def predict(self, candidate_paths: list[CandidatePath]) -> PredictionResult:
        if not candidate_paths:
            return PredictionResult("", (), self.model_name(), datetime.now(UTC))

        target_counts = Counter(p.path_nodes[-1] for p in candidate_paths)
        total = sum(target_counts.values())

        predictions = tuple(
            TechniquePrediction(
                technique_id=_technique_for(path),
                technique_name=_technique_for(path),
                probability=target_counts[path.path_nodes[-1]] / total,
                contributing_path=path,
            )
            for path in candidate_paths
        )
        predictions = tuple(sorted(predictions, key=lambda p: p.probability, reverse=True))
        return PredictionResult(
            target_node=candidate_paths[0].path_nodes[0],
            predictions=predictions,
            model_name=self.model_name(),
            generated_at=datetime.now(UTC),
        )

    def model_name(self) -> str:
        return "most_connected_baseline_v1"