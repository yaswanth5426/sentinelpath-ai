"""
scripts/demo_end_to_end.py
=============================

End-to-end demonstration of Phases 1–4 using real inputs and outputs. This is
not an official phase; it verifies that the components built so far work together.

Chain:
    PacketRecord (the format produced by Scapy, simulated manually here)
        -> packet_translation.translate_packets()      [Phase 2]
    + manually constructed AUTH NormalizedEvent values
        -> RuleBasedFeatureExtractor.extract()            [Phase 3]
        -> NetworkXGraphBuilder.build()                    [Phase 4]

NOTE 1: Scapy is not installed in this development environment, so the demo
uses the same translation function (`translate_packets`) as PcapFileCollector
without using PcapFileCollector itself. This is the scenario anticipated by
ADR 0003: domain logic works without the Scapy I/O layer.

NOTE 2: A Collector adapter for AUTH events (an auth log parser) has not been
written yet. These events are constructed manually to demonstrate how the
pipeline combines events from multiple sources (network + auth).

Scenario: In a small environment, an attacker (10.0.0.50) uses RDP to access
a database server (10.0.0.10), then SMB to reach a file server (10.0.0.20), a
classic T1021-based lateral-movement path. Normal daytime activity from user
alice is also included so "suspicious" and "normal" behavior can be compared
in the same graph.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sentinelpath.collector.infrastructure.packet_record import (
    PacketRecord,
    TransportProtocol,
)
from sentinelpath.collector.infrastructure.packet_translation import translate_packets
from sentinelpath.core.models import EventSource, NormalizedEvent, SentinelPathReport
from sentinelpath.feature_extraction.infrastructure.rule_based_extractor import (
    RuleBasedFeatureExtractor,
)
from sentinelpath.graph_builder.infrastructure.networkx_adapter import NetworkXGraphBuilder
from sentinelpath.baseline_behavior.infrastructure.in_memory_baseline import (
    InMemoryBaselineBehavior,
)
from sentinelpath.attack_path_engine.infrastructure.networkx_engine import (
    NetworkXAttackPathEngine,
)
from sentinelpath.prediction.infrastructure.weighted_markov_model import (
    WeightedMarkovPredictionModel,
)
from sentinelpath.risk_scoring.infrastructure.config_based_risk_scoring import (
    ConfigBasedRiskScoring,
)
from sentinelpath.recommendation.infrastructure.rule_based_recommender import (
    RuleBasedRecommendationEngine,
)
from sentinelpath.reporting.infrastructure.json_reporting import JSONReporting

# --- Scenario constants ------------------------------------------------

ATTACKER = "10.0.0.50"
DB_SERVER = "10.0.0.10"
FILE_SERVER = "10.0.0.20"
WEB_PROXY = "10.0.0.30"
ALICE_WORKSTATION = "10.0.0.40"

ALL_HOSTS = [ATTACKER, DB_SERVER, FILE_SERVER, WEB_PROXY, ALICE_WORKSTATION]

ATTACK_TIME = datetime(2026, 8, 5, 2, 15, tzinfo=timezone.utc)   # Overnight — off-hours.
NORMAL_TIME = datetime(2026, 8, 5, 10, 0, tzinfo=timezone.utc)  # Business hours.

WINDOW_START = datetime(2026, 8, 5, 0, 0, tzinfo=timezone.utc)
WINDOW_END = datetime(2026, 8, 6, 0, 0, tzinfo=timezone.utc)

# Use a wider 14-day historical window for the baseline, although the demo
# data covers only one day. This is intentional: it demonstrates low
# confidence when data is sparse (see Phase 5's principle of not claiming high
# confidence from little data).
BASELINE_WINDOW_START = WINDOW_END - timedelta(days=14)
BASELINE_WINDOW_END = WINDOW_END


def _minutes(base: datetime, delta_minutes: int) -> datetime:
    return base + timedelta(minutes=delta_minutes)


def build_network_events() -> list[NormalizedEvent]:
    """Phase 2: Simulate PacketRecord values (the format Scapy would produce)
    and pass them through the real translate_packets() function."""

    records = [
        # Attack: ATTACKER -> DB_SERVER (RDP -> T1021.001).
        PacketRecord(
            timestamp=ATTACK_TIME, src_ip=ATTACKER, dst_ip=DB_SERVER,
            dst_port=3389, protocol=TransportProtocol.TCP, payload_size=512,
        ),
        # Attack continuation: DB_SERVER -> FILE_SERVER (SMB -> T1021.002).
        PacketRecord(
            timestamp=_minutes(ATTACK_TIME, 5), src_ip=DB_SERVER, dst_ip=FILE_SERVER,
            dst_port=445, protocol=TransportProtocol.TCP, payload_size=2048,
        ),
        # Benign: alice -> web-proxy (daytime, unknown port).
        PacketRecord(
            timestamp=NORMAL_TIME, src_ip=ALICE_WORKSTATION, dst_ip=WEB_PROXY,
            dst_port=8080, protocol=TransportProtocol.TCP, payload_size=256,
        ),
        # Benign: alice -> db-server (daytime, PostgreSQL on an unrecognized port).
        PacketRecord(
            timestamp=NORMAL_TIME, src_ip=ALICE_WORKSTATION, dst_ip=DB_SERVER,
            dst_port=5432, protocol=TransportProtocol.TCP, payload_size=128,
        ),
    ]
    return translate_packets(records)


def build_auth_events() -> list[NormalizedEvent]:
    """Manually construct AUTH events because a Collector adapter is not
    available yet. This demonstrates multi-source support in the
    NormalizedEvent schema (see EventSource.AUTH in core/models.py)."""

    return [
        # The attacker authenticates successfully just after the RDP connection.
        NormalizedEvent(
            event_id="auth-1", timestamp=_minutes(ATTACK_TIME, 1),
            source=EventSource.AUTH, source_host=ATTACKER, target_host=DB_SERVER,
            user="svc_admin", raw_action="auth_attempt", mitre_technique_id="T1078",
            metadata={"outcome": "success"},
        ),
        # The attacker attempts to access the file server directly but fails.
        NormalizedEvent(
            event_id="auth-2", timestamp=_minutes(ATTACK_TIME, 2),
            source=EventSource.AUTH, source_host=ATTACKER, target_host=FILE_SERVER,
            user="svc_admin", raw_action="auth_attempt", mitre_technique_id=None,
            metadata={"outcome": "failure"},
        ),
        # The attack continues: db-server -> file-server authenticates successfully.
        NormalizedEvent(
            event_id="auth-3", timestamp=_minutes(ATTACK_TIME, 6),
            source=EventSource.AUTH, source_host=DB_SERVER, target_host=FILE_SERVER,
            user="svc_admin", raw_action="auth_attempt", mitre_technique_id="T1078",
            metadata={"outcome": "success"},
        ),
        # Benign: alice normally logs in to the db-server during business hours.
        NormalizedEvent(
            event_id="auth-4", timestamp=NORMAL_TIME,
            source=EventSource.AUTH, source_host=ALICE_WORKSTATION, target_host=DB_SERVER,
            user="alice", raw_action="auth_attempt", mitre_technique_id="T1078",
            metadata={"outcome": "success"},
        ),
    ]


def main() -> None:
    network_events = build_network_events()
    auth_events = build_auth_events()
    all_events = network_events + auth_events

    print("=" * 70)
    print("PHASE 2 OUTPUT — NormalizedEvent list")
    print("=" * 70)
    for e in all_events:
        print(
            f"  [{e.source.value:8s}] {e.source_host:12s} -> "
            f"{(e.target_host or '-'):12s} {e.raw_action:24s} "
            f"technique={e.mitre_technique_id}"
        )

    print()
    print("=" * 70)
    print("PHASE 3 OUTPUT — HostFeatureVector (per host)")
    print("=" * 70)
    extractor = RuleBasedFeatureExtractor(business_hours_start=8, business_hours_end=18)
    feature_vectors = [
        extractor.extract(host, all_events, WINDOW_START, WINDOW_END) for host in ALL_HOSTS
    ]
    for v in feature_vectors:
        print(
            f"  {v.host_id:12s} users={v.distinct_users_count} "
            f"targets={v.distinct_target_hosts_count} "
            f"failed_auth_ratio={v.failed_auth_ratio:.2f} "
            f"off_hours_ratio={v.off_hours_activity_ratio:.2f} "
            f"techniques={v.observed_techniques}"
        )

    print()
    print("=" * 70)
    print("PHASE 4 OUTPUT — AttackGraphSnapshot")
    print("=" * 70)
    builder = NetworkXGraphBuilder()
    snapshot = builder.build(events=all_events, feature_vectors=feature_vectors)

    print(f"  Node count: {len(snapshot.nodes)} -> {snapshot.nodes}")
    print(f"  Edge count: {len(snapshot.edges)}")
    for edge in snapshot.edges:
        print(
            f"    {edge.source_node:12s} --[{edge.relation.value}]--> "
            f"{edge.target_node:12s} (weight={edge.weight})"
        )

    print()
    print("=" * 70)
    print("PHASE 5 OUTPUT — BaselineProfile (14-day window requested)")
    print("=" * 70)
    baseline = InMemoryBaselineBehavior(
        hour_frequency_threshold=0.15, peer_day_fraction_threshold=0.2
    )
    baseline_profiles = baseline.recompute(all_events, BASELINE_WINDOW_START, BASELINE_WINDOW_END)
    for p in baseline_profiles:
        print(
            f"  {p.node_id:12s} confidence={p.confidence:.2f} "
            f"typical_hours={p.typical_active_hours} "
            f"typical_peers={p.typical_peer_nodes}"
        )

    print()
    print("=" * 70)
    print("PHASE 6 OUTPUT — Attack Path Prediction (next step for ATTACKER)")
    print("=" * 70)
    engine = NetworkXAttackPathEngine()
    candidate_paths = engine.find_candidate_paths(snapshot, start_node=ATTACKER, max_hops=3)
    print(f"  Found {len(candidate_paths)} candidate paths (start_node={ATTACKER}):")
    for c in candidate_paths:
        print(f"    {' -> '.join(c.path_nodes)}  [{c.structural_reason}]")

    predictor = WeightedMarkovPredictionModel()
    prediction = predictor.predict(candidate_paths)
    print()
    print(f"  Model: {prediction.model_name}")
    print(f"  Predictions for {ATTACKER} (descending probability):")
    for tp in prediction.predictions:
        path_str = " -> ".join(tp.contributing_path.path_nodes)
        print(
            f"    %{tp.probability*100:5.1f}  {tp.technique_id:12s} {tp.technique_name:45s} "
            f"path: {path_str}"
        )

    print()
    print("=" * 70)
    print("PHASE 7 OUTPUT — Risk Scoring")
    print("=" * 70)
    # Example organization asset inventory: DB_SERVER and FILE_SERVER are
    # critical (accounting/customer data); WEB_PROXY and ALICE_WORKSTATION
    # have lower criticality.
    asset_criticality_map = {
        DB_SERVER: 0.9,
        FILE_SERVER: 0.95,
        WEB_PROXY: 0.3,
        ALICE_WORKSTATION: 0.2,
    }
    risk_scorer = ConfigBasedRiskScoring(
        asset_criticality_map=asset_criticality_map,
        default_asset_criticality=0.5,
        default_technique_severity=0.5,
    )
    risk_scores = risk_scorer.score(prediction, baseline_profiles=baseline_profiles)

    for rs in risk_scores:
        confidence_str = f"{rs.baseline_confidence:.2f}" if rs.baseline_confidence is not None else "N/A"
        print(
            f"  score={rs.score:5.1f}  {rs.target_node:12s} {rs.technique_id:12s} "
            f"(probability={rs.probability:.2f} x criticality={rs.asset_criticality:.2f} x "
            f"severity={rs.technique_severity:.2f})  baseline_confidence={confidence_str}"
        )

    print()
    print("=" * 70)
    print("PHASE 8 OUTPUT — Reporting (Recommendation Engine + JSON/Navigator)")
    print("=" * 70)
    recommender = RuleBasedRecommendationEngine()
    recommendations = recommender.recommend(risk_scores)
    print("  Recommendations:")
    for rec in recommendations:
        print(f"    {rec.technique_id:12s} [{rec.mitigation_id}] {rec.action}")

    report = SentinelPathReport(
        target_node=ATTACKER,
        risk_scores=tuple(risk_scores),
        recommendations=tuple(recommendations),
        generated_at=datetime.now(timezone.utc),
        pipeline_version="0.1.0",
    )

    reporter = JSONReporting()
    json_output = reporter.to_json(report)
    navigator_layer = reporter.to_attack_navigator_layer(report)

    print()
    print(f"  JSON report length: {len(json_output)} characters")
    print(f"  ATT&CK Navigator layer contains {len(navigator_layer['techniques'])} techniques:")
    for t in navigator_layer["techniques"]:
        print(f"    {t['techniqueID']}  skor={t['score']}  {t['comment']}")

    print()
    print("=" * 70)
    print(
        "SUMMARY: MVP PIPELINE COMPLETE —\n"
        ".pcap -> NormalizedEvent -> HostFeatureVector -> AttackGraphSnapshot\n"
        "-> BaselineProfile -> CandidatePath -> PredictionResult -> RiskScore\n"
        "-> Recommendation -> SentinelPathReport (JSON + ATT&CK Navigator).\n\n"
        "The generated Navigator layer can be uploaded and viewed at\n"
        "https://mitre-attack.github.io/attack-navigator/ using 'Open Existing\n"
        "Layer -> Upload from local'.\n\n"
        "This completes the first eight phases of the 10-phase roadmap\n"
        "(Phases 9–10, Dashboard/Deployment, are covered in the future roadmap;\n"
        "see README)."
    )


if __name__ == "__main__":
    main()
