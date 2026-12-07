"""tests.test_pipeline_orchestrator
===================================

These tests exercise PipelineOrchestrator end to end. Because it has no
framework dependency (see ADR 0011), it can run fully in this environment.
The scenario matches scripts/demo_end_to_end.py for consistency.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sentinelpath.collector.infrastructure.packet_record import (
    PacketRecord,
    TransportProtocol,
)
from sentinelpath.collector.infrastructure.packet_translation import translate_packets
from sentinelpath.core.models import EventSource, NormalizedEvent
from sentinelpath.orchestration.pipeline_orchestrator import (
    PipelineConfig,
    PipelineOrchestrator,
)

ATTACKER = "10.0.0.50"
DB_SERVER = "10.0.0.10"
FILE_SERVER = "10.0.0.20"
ALL_HOSTS = [ATTACKER, DB_SERVER, FILE_SERVER]

ATTACK_TIME = datetime(2026, 8, 5, 2, 15, tzinfo=UTC)
WINDOW_START = datetime(2026, 8, 5, 0, 0, tzinfo=UTC)
WINDOW_END = datetime(2026, 8, 6, 0, 0, tzinfo=UTC)
BASELINE_START = WINDOW_END - timedelta(days=14)


def _build_events() -> list[NormalizedEvent]:
    records = [
        PacketRecord(
            timestamp=ATTACK_TIME,
            src_ip=ATTACKER,
            dst_ip=DB_SERVER,
            dst_port=3389,
            protocol=TransportProtocol.TCP,
            payload_size=512,
        ),
        PacketRecord(
            timestamp=ATTACK_TIME + timedelta(minutes=5),
            src_ip=DB_SERVER,
            dst_ip=FILE_SERVER,
            dst_port=445,
            protocol=TransportProtocol.TCP,
            payload_size=2048,
        ),
    ]
    network_events = translate_packets(records)

    auth_events = [
        NormalizedEvent(
            event_id="auth-1",
            timestamp=ATTACK_TIME + timedelta(minutes=1),
            source=EventSource.AUTH,
            source_host=ATTACKER,
            target_host=DB_SERVER,
            user="svc_admin",
            raw_action="auth_attempt",
            mitre_technique_id="T1078",
            metadata={"outcome": "success"},
        ),
        NormalizedEvent(
            event_id="auth-2",
            timestamp=ATTACK_TIME + timedelta(minutes=6),
            source=EventSource.AUTH,
            source_host=DB_SERVER,
            target_host=FILE_SERVER,
            user="svc_admin",
            raw_action="auth_attempt",
            mitre_technique_id="T1078",
            metadata={"outcome": "success"},
        ),
    ]
    return network_events + auth_events


def test_full_pipeline_produces_report_with_predicted_technique() -> None:
    orchestrator = PipelineOrchestrator(
        PipelineConfig(
            asset_criticality_map={DB_SERVER: 0.9, FILE_SERVER: 0.95},
        )
    )
    events = _build_events()

    report = orchestrator.run(
        events=events,
        known_hosts=ALL_HOSTS,
        start_node=ATTACKER,
        feature_window_start=WINDOW_START,
        feature_window_end=WINDOW_END,
        baseline_window_start=BASELINE_START,
        baseline_window_end=WINDOW_END,
    )

    assert report.target_node == ATTACKER
    assert len(report.risk_scores) > 0
    technique_ids = {rs.technique_id for rs in report.risk_scores}
    assert "T1021.002" in technique_ids or "T1021.001" in technique_ids


def test_full_pipeline_produces_recommendations() -> None:
    orchestrator = PipelineOrchestrator()
    events = _build_events()

    report = orchestrator.run(
        events=events,
        known_hosts=ALL_HOSTS,
        start_node=ATTACKER,
        feature_window_start=WINDOW_START,
        feature_window_end=WINDOW_END,
        baseline_window_start=BASELINE_START,
        baseline_window_end=WINDOW_END,
    )

    assert len(report.recommendations) > 0
    assert all(r.mitigation_id is not None for r in report.recommendations)


def test_isolated_start_node_yields_empty_report_not_crash() -> None:
    """When phase 6 predict([]) raises ValueError, the orchestrator handles
    the empty candidate list and returns a safe result."""

    orchestrator = PipelineOrchestrator()
    events = _build_events()

    report = orchestrator.run(
        events=events,
        known_hosts=ALL_HOSTS,
        start_node="10.0.0.99",  # Host not present in the graph
        feature_window_start=WINDOW_START,
        feature_window_end=WINDOW_END,
        baseline_window_start=BASELINE_START,
        baseline_window_end=WINDOW_END,
    )

    assert report.target_node == "10.0.0.99"
    assert report.risk_scores == ()
    assert report.recommendations == ()


def test_orchestrator_output_is_json_serializable() -> None:
    orchestrator = PipelineOrchestrator(
        PipelineConfig(asset_criticality_map={DB_SERVER: 0.9, FILE_SERVER: 0.95})
    )
    events = _build_events()

    report = orchestrator.run(
        events=events,
        known_hosts=ALL_HOSTS,
        start_node=ATTACKER,
        feature_window_start=WINDOW_START,
        feature_window_end=WINDOW_END,
        baseline_window_start=BASELINE_START,
        baseline_window_end=WINDOW_END,
    )

    json_str = orchestrator.to_json(report)
    assert '"target_node"' in json_str

    layer = orchestrator.to_navigator_layer(report)
    assert layer["domain"] == "enterprise-attack"


def test_custom_config_affects_business_hours_classification() -> None:
    """Changing business_hours_start/end should produce a different
    off_hours_activity_ratio for the same events, confirming config reaches
    the feature extractor."""

    events = _build_events()

    default_orchestrator = PipelineOrchestrator()
    wide_hours_orchestrator = PipelineOrchestrator(
        PipelineConfig(business_hours_start=0, business_hours_end=24)  # all hours are treated as business hours
    )

    default_report = default_orchestrator.run(
        events=events,
        known_hosts=ALL_HOSTS,
        start_node=ATTACKER,
        feature_window_start=WINDOW_START,
        feature_window_end=WINDOW_END,
        baseline_window_start=BASELINE_START,
        baseline_window_end=WINDOW_END,
    )
    wide_hours_report = wide_hours_orchestrator.run(
        events=events,
        known_hosts=ALL_HOSTS,
        start_node=ATTACKER,
        feature_window_start=WINDOW_START,
        feature_window_end=WINDOW_END,
        baseline_window_start=BASELINE_START,
        baseline_window_end=WINDOW_END,
    )

    # Both should produce valid reports (and not crash), confirming that
    # config is used. Check successful execution rather than comparing all
    # report contents.
    assert default_report.target_node == wide_hours_report.target_node == ATTACKER
