"""
discovery_detection.infrastructure.scan_detector
====================================================

Statistical threshold-based detection of T1046 (Network Service Discovery),
a MITRE ATT&CK Discovery technique. This independent module (see ADR 0015)
does not modify the Graph Builder (phase 4) or any existing module. Its
GraphEdge output is added to the graph through merge_static_topology().

It deliberately does not inspect REDTEAM.TXT or other ground truth. Neither
the threshold selection (see InMemoryBaselineBehavior and Tukey's IQR) nor
the weight formula in this module is tuned against ground truth (see the
leakage prevention section of ADR 0015).

Two independent signals are used together:
  1. Fan-out: the host connects to an unusually high number of distinct
     targets compared with its own baseline
     (BaselineProfile.typical_max_targets_per_window).
  2. Low volume, when available: for flow-based sources (e.g. LANL
     flows.txt) with meta['byte_count'], detect low-volume probing rather
     than actual data transfer. This filters out legitimate high-fan-out,
     high-volume traffic (e.g. from a backup server). If this metadata is
     unavailable (e.g. for the pcap Collector), rely on fan-out alone; this
     limitation is documented explicitly.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

from sentinelpath.core.models import (
    BaselineProfile,
    GraphEdge,
    NormalizedEvent,
    RelationType,
)
from sentinelpath.logging_setup import get_logger

logger = get_logger(__name__)

TECHNIQUE_ID = "T1046"

# Upper bound for treating a connection as a low-volume probe. A typical
# SYN+RST/ACK attempt is far below this; real data transfer (file access or
# an RDP session) usually exceeds it.
LOW_VOLUME_BYTE_THRESHOLD = 1024


def detect_scanning(
    events: list[NormalizedEvent],
    baseline_profiles: dict[str, BaselineProfile],
    window_minutes: int = 5,
) -> list[GraphEdge]:
    """Detect fan-out episodes exceeding each host's baseline threshold
    and produce T1046-related GraphEdges.

    No detection is made for hosts without a baseline profile or with a
    None typical_max_targets_per_window, following the principle of not
    making claims from insufficient data (see ADRs 0006, 0010, and 0015).
    """
    edges: list[GraphEdge] = []
    window = timedelta(minutes=window_minutes)

    events_by_host: dict[str, list[NormalizedEvent]] = {}
    for event in events:
        if event.target_host is None:
            continue
        events_by_host.setdefault(event.source_host, []).append(event)

    for host, host_events in events_by_host.items():
        profile = baseline_profiles.get(host)
        if profile is None or profile.typical_max_targets_per_window is None:
            continue
        edges.extend(
            _detect_for_host(
                host, host_events, profile.typical_max_targets_per_window, window
            )
        )

    return edges


def _detect_for_host(
    host: str,
    host_events: list[NormalizedEvent],
    threshold: float,
    window: timedelta,
) -> list[GraphEdge]:
    sorted_events = sorted(host_events, key=lambda e: e.timestamp)
    left = 0
    seen_targets: Counter[str] = Counter()
    window_events: list[NormalizedEvent] = []

    edges: list[GraphEdge] = []
    in_episode = False
    episode_targets: set[str] = set()
    episode_max_ratio = 0.0

    for event in sorted_events:
        seen_targets[event.target_host] += 1
        window_events.append(event)
        while sorted_events[left].timestamp <= event.timestamp - window:
            leaving = sorted_events[left]
            seen_targets[leaving.target_host] -= 1
            if seen_targets[leaving.target_host] == 0:
                del seen_targets[leaving.target_host]
            window_events.pop(0)
            left += 1

        fanout = len(seen_targets)
        qualifies = fanout > threshold and _passes_volume_check(window_events)

        if qualifies:
            in_episode = True
            episode_targets.update(seen_targets.keys())
            episode_max_ratio = max(episode_max_ratio, fanout / threshold)
        elif in_episode:
            edges.extend(_emit_episode_edges(host, episode_targets, episode_max_ratio))
            in_episode = False
            episode_targets = set()
            episode_max_ratio = 0.0

    if in_episode:
        edges.extend(_emit_episode_edges(host, episode_targets, episode_max_ratio))

    return edges


def _passes_volume_check(window_events: list[NormalizedEvent]) -> bool:
    volumes = []
    for e in window_events:
        if "byte_count" not in e.metadata:
            continue
        try:
            volumes.append(int(e.metadata["byte_count"]))
        except (ValueError, KeyError):
            logger.warning(
                "scan_detector_bad_byte_count",
                event_id=e.event_id,
                byte_count=e.metadata.get("byte_count"),
            )
    if not volumes:
        # This data source has no volume information (e.g. pcap Collector), so
        # rely on the fan-out signal alone (see the module docstring).
        return True
    average = sum(volumes) / len(volumes)
    return average < LOW_VOLUME_BYTE_THRESHOLD


def _emit_episode_edges(
    host: str, targets: set[str], ratio: float
) -> list[GraphEdge]:
    return [
        GraphEdge(
            source_node=host,
            target_node=target,
            relation=RelationType.OBSERVED_SCANNING,
            weight=ratio,
            mitre_technique_ids=(TECHNIQUE_ID,),
        )
        for target in sorted(targets)
    ]