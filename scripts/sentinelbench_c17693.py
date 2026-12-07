"""
scripts/sentinelbench_c17693.py
==================================

First real SentinelBench leaderboard run: evaluate three models
(WeightedMarkovPredictionModel and two baselines) on the same candidate paths
for the real C17693 scenario, then compare them with the next target(s) in
redteam.txt.

Leakage prevention (see LEAKAGE_PREVENTION.md): redteam.txt is read only at the
end for evaluation. It is not used at any stage of model execution or
candidate_paths generation.
"""

from datetime import timedelta

from sentinelpath.attack_path_engine.infrastructure.networkx_engine import (
    NetworkXAttackPathEngine,
)
from sentinelpath.benchmark.domain.metrics import evaluate_scenario, predicted_host
from sentinelpath.benchmark.infrastructure.baseline_models import (
    MostConnectedBaselineModel,
    RandomBaselineModel,
)
from sentinelpath.collector.infrastructure.lanl_auth_adapter import LANLAuthCollector
from sentinelpath.collector.infrastructure.lanl_flows_adapter import (
    LANL_VIRTUAL_EPOCH,
    LANLFlowsCollector,
    build_flow_technique_index,
)
from sentinelpath.graph_builder.infrastructure.networkx_adapter import NetworkXGraphBuilder
from sentinelpath.prediction.infrastructure.weighted_markov_model import (
    WeightedMarkovPredictionModel,
)

WINDOW_START = LANL_VIRTUAL_EPOCH + timedelta(days=1)
WINDOW_END = LANL_VIRTUAL_EPOCH + timedelta(days=2)
START_NODE = "C17693"

# --- 1. Collect data using the same method as ADR 0014. ---
print("Reading flows.txt...")
flows_collector = LANLFlowsCollector("scripts/lanl_data/flows.txt.gz")
flow_events = flows_collector.collect(
    since=WINDOW_START, until=WINDOW_END, progress_every_lines=2_000_000
)
print(f"  {len(flow_events)} flow events")

flow_index = build_flow_technique_index(flow_events)

print("\nReading auth.txt...")
auth_collector = LANLAuthCollector("scripts/lanl_data/auth.txt.gz", flow_index=flow_index)
auth_events = auth_collector.collect(
    since=WINDOW_START, until=WINDOW_END, progress_every_lines=2_000_000
)
print(f"  {len(auth_events)} auth events")

all_events = flow_events + auth_events

# --- 2. Build the graph and candidate paths (before the Prediction Model). ---
print("\nBuilding graph...")
graph_builder = NetworkXGraphBuilder()
snapshot = graph_builder.build(events=all_events, feature_vectors=[])

print("Finding candidate paths (max_hops=2)...")
engine = NetworkXAttackPathEngine()
candidate_paths = engine.find_candidate_paths(snapshot, start_node=START_NODE, max_hops=2)
print(f"  Found {len(candidate_paths)} candidate paths")

if not candidate_paths:
    raise SystemExit(f"Error: no candidate paths found for {START_NODE}.")

# --- 3. Run all three models against the same candidate paths. ---
models = [
    WeightedMarkovPredictionModel(),
    RandomBaselineModel(seed=42),
    MostConnectedBaselineModel(),
]
results = {model.model_name(): model.predict(candidate_paths) for model in models}

# --- 4. Read ground truth now, for evaluation only. ---
print("\nReading actual next target(s) from redteam.txt for evaluation...")
import gzip

ground_truth_hosts = []
with gzip.open("scripts/lanl_data/redteam.txt.gz", "rt") as f:
    for line in f:
        t, user, src, dst = line.strip().split(",")
        event_time = LANL_VIRTUAL_EPOCH + timedelta(seconds=int(t))
        if src == START_NODE and WINDOW_START <= event_time <= WINDOW_END:
            ground_truth_hosts.append(dst)

print(f"  Found {len(ground_truth_hosts)} actual next targets: {ground_truth_hosts}")

if not ground_truth_hosts:
    raise SystemExit("Error: no ground-truth events in this window; comparison is not possible.")

# --- 5. Average metrics for each model across all ground-truth targets. ---
print("\n" + "=" * 70)
print("SENTINELBENCH LEADERBOARD — C17693, days 1–2 window")
print("=" * 70)

leaderboard = []
for model_name, result in results.items():
    per_scenario = [evaluate_scenario(result, gt, k_values=(1, 3, 5)) for gt in ground_truth_hosts]
    avg = {
        key: sum(s[key] for s in per_scenario) / len(per_scenario)
        for key in per_scenario[0]
    }
    leaderboard.append((model_name, avg))

leaderboard.sort(key=lambda x: x[1]["reciprocal_rank"], reverse=True)

print(f"\n{'Model':<28} {'Top-1':>8} {'Top-3':>8} {'Top-5':>8} {'MRR':>8}")
print("-" * 70)
for model_name, avg in leaderboard:
    print(
        f"{model_name:<28} {avg['top_1']:>8.2f} {avg['top_3']:>8.2f} "
        f"{avg['top_5']:>8.2f} {avg['reciprocal_rank']:>8.3f}"
    )

print(f"\n(Average across {len(ground_truth_hosts)} actual ground-truth events)")

# --- DIAGNOSTICS: are the actual targets in the candidate list? ---
print("\n--- DIAGNOSTICS: coverage check ---")
candidate_targets = {p.path_nodes[-1] for p in candidate_paths}
print(f"Distinct target count in candidate paths: {len(candidate_targets)}")

covered = [gt for gt in ground_truth_hosts if gt in candidate_targets]
not_covered = [gt for gt in ground_truth_hosts if gt not in candidate_targets]

print(f"\nACTUAL TARGETS IN CANDIDATES ({len(covered)}/{len(ground_truth_hosts)}): {covered}")
print(f"ACTUAL TARGETS NOT IN CANDIDATES ({len(not_covered)}/{len(ground_truth_hosts)}): {not_covered}")

# --- DETAILED DIAGNOSTICS: target ranks and supporting evidence. ---
print("\n--- DETAILED DIAGNOSTICS: ranking + evidence ---")

markov_result = results["weighted_markov_v1"]
rank_by_host = {predicted_host(p): i for i, p in enumerate(markov_result.predictions, start=1)}

print(f"\n{'Actual Target':<14} {'Markov Rank':<16} {'/113':<6} {'Relation Type':<26} {'Weight':<10}")
print("-" * 80)
for gt in ground_truth_hosts:
    rank = rank_by_host.get(gt, "NOT FOUND")
    matching_paths = [p for p in candidate_paths if p.path_nodes[-1] == gt]
    if matching_paths:
        p = matching_paths[0]
        relation = p.hop_relations[-1].value if p.hop_relations else "?"
        weight = p.hop_weights[-1] if p.hop_weights else "?"
    else:
        relation, weight = "?", "?"
    print(f"{gt:<14} {rank!s:<16} {'/113':<6} {relation:<26} {weight!s:<10}")

# For comparison, inspect the evidence behind the five highest-ranked candidates.
print("\nFive highest-ranked candidates (for comparison):")
for p in markov_result.predictions[:5]:
    host = predicted_host(p)
    matching = [c for c in candidate_paths if c.path_nodes[-1] == host]
    relation = matching[0].hop_relations[-1].value if matching and matching[0].hop_relations else "?"
    weight = matching[0].hop_weights[-1] if matching and matching[0].hop_weights else "?"
    print(f"  {host:<14} probability={p.probability:.4f}  relation={relation}  weight={weight}")

    # --- DIAGNOSTICS 3: relation distribution for the 246 candidates ranked above actual targets. ---
    print("\n--- DIAGNOSTICS 3: relation types among higher-ranked candidates ---")
    from collections import Counter

    top_predictions = markov_result.predictions[:246]  # All candidates ranked above the actual targets.
    relation_dist = Counter()
    for p in top_predictions:
        matching = [c for c in candidate_paths if c.path_nodes[-1] == predicted_host(p)]
        if matching and matching[0].hop_relations:
            relation_dist[matching[0].hop_relations[-1].value] += 1

    for relation, count in relation_dist.most_common():
        print(f"  {relation}: {count} candidates ({count / len(top_predictions) * 100:.1f}%)")
