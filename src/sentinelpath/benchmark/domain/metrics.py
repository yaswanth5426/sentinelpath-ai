"""
benchmark.domain.metrics
===========================

SentinelBench pure metric functions for evaluating any
PredictionModelPort implementation under the same leakage-prevention
discipline (see LEAKAGE_PREVENTION.md).

These functions are intentionally pure: they perform no I/O or file
reads; they take a PredictionResult and the actual (ground truth) target
host and return a number. This improves testability and fully separates
metric logic from the data source (LANL, another dataset, or synthetic
test data).
"""

from __future__ import annotations

from sentinelpath.core.models import PredictionResult, TechniquePrediction


def predicted_host(prediction: TechniquePrediction) -> str:
    """Return the target host predicted by a TechniquePrediction: the
    final node in the candidate path (see ADR 0008; this follows the same
    rule as hop_technique_ids, which represents only the final hop)."""
    return prediction.contributing_path.path_nodes[-1]


def top_k_hit(result: PredictionResult, ground_truth_host: str, k: int) -> bool:
    """Check whether the actual target is among the model's top k predictions."""
    return any(predicted_host(p) == ground_truth_host for p in result.predictions[:k])


def reciprocal_rank(result: PredictionResult, ground_truth_host: str) -> float:
    """Return this sample's contribution to Mean Reciprocal Rank (MRR).
    If the actual target appears at rank N, return 1/N; if it does not
    appear, return 0.0 (no partial credit is assigned)."""
    for i, p in enumerate(result.predictions, start=1):
        if predicted_host(p) == ground_truth_host:
            return 1.0 / i
    return 0.0


def evaluate_scenario(
    result: PredictionResult, ground_truth_host: str, k_values: tuple[int, ...] = (1, 3, 5)
) -> dict[str, float]:
    """Calculate all metrics for one scenario (a starting node and its
    actual next target) in a single call."""
    metrics: dict[str, float] = {
        f"top_{k}": float(top_k_hit(result, ground_truth_host, k)) for k in k_values
    }
    metrics["reciprocal_rank"] = reciprocal_rank(result, ground_truth_host)
    return metrics