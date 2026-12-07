"""
scripts/lanl_full_pipeline_demo.py
=====================================

Phase B: Run the complete pipeline with real LANL data for C17693, an attacker
confirmed in redteam.txt. The pipeline uses PipelineOrchestrator, the same
path exercised in Phase 9 and used by the dashboard.
"""

import json
from datetime import timedelta

from sentinelpath.collector.infrastructure.lanl_auth_adapter import LANLAuthCollector
from sentinelpath.collector.infrastructure.lanl_flows_adapter import (
    LANL_VIRTUAL_EPOCH,
    LANLFlowsCollector,
    build_flow_technique_index,
)
from sentinelpath.orchestration.pipeline_orchestrator import (
    PipelineConfig,
    PipelineOrchestrator,
)
from sentinelpath.reporting.infrastructure.json_reporting import JSONReporting

import time
_start = time.time()

def checkpoint(label):
    elapsed = time.time() - _start
    print(f"[{elapsed/60:.1f} min] {label}")

WINDOW_START = LANL_VIRTUAL_EPOCH + timedelta(days=1)
WINDOW_END = LANL_VIRTUAL_EPOCH + timedelta(days=2)
START_NODE = "C17693"  # See ADR 0015; attacker confirmed in redteam.txt.

print("Reading flows.txt...")
flows_collector = LANLFlowsCollector("scripts/lanl_data/flows.txt.gz")
flow_events = flows_collector.collect(
    since=WINDOW_START, until=WINDOW_END, progress_every_lines=2_000_000
)
print(f"  {len(flow_events)} flow events")
checkpoint(f"Finished flows.txt ({len(flow_events)} events)")

flow_index = build_flow_technique_index(flow_events)

print("\nReading auth.txt...")
auth_collector = LANLAuthCollector("scripts/lanl_data/auth.txt.gz", flow_index=flow_index)
auth_events = auth_collector.collect(
    since=WINDOW_START, until=WINDOW_END, progress_every_lines=2_000_000
)
print(f"  {len(auth_events)} auth events")
checkpoint(f"Finished auth.txt ({len(auth_events)} events)")

all_events = flow_events + auth_events
print(f"\nPassing {len(all_events)} events to the pipeline...")

known_hosts = sorted(
    {e.source_host for e in all_events}
    | {e.target_host for e in all_events if e.target_host}
)
print(f"  Recognized {len(known_hosts)} distinct hosts")

if START_NODE not in known_hosts:
    raise SystemExit(f"Error: {START_NODE} produced no events in this window.")

print("\nRunning PipelineOrchestrator (this may take a while; monitor Task Manager)...")
orchestrator = PipelineOrchestrator(
    PipelineConfig(
        default_asset_criticality=0.5,
        default_technique_severity=0.5,
        max_hops=2,  # Four hops caused combinatorial growth on the dense real graph; start with two.
    )
)

report = orchestrator.run(
    events=all_events,
    known_hosts=known_hosts,
    start_node=START_NODE,
    feature_window_start=WINDOW_START,
    feature_window_end=WINDOW_END,
    baseline_window_start=WINDOW_START,
    baseline_window_end=WINDOW_END,
)

print("\n=== RESULTS ===")
print(f"Starting node: {report.target_node}")
print(f"\nRisk scores ({len(report.risk_scores)}):")
checkpoint(f"pipeline finished ({len(report.risk_scores)} risk scores)")

for rs in report.risk_scores:
    print(
        f"  target={rs.target_node:15s} technique={rs.technique_id:12s} "
        f"probability={rs.probability:.2f} score={rs.score:5.1f} "
        f"baseline_confidence={rs.baseline_confidence}"
    )

print(f"\nRecommendations ({len(report.recommendations)}):")
for rec in report.recommendations:
    print(f"  [{rec.mitigation_id}] {rec.action}")

reporter = JSONReporting()
report_json = reporter.to_json(report)
with open("scripts/lanl_data/lanl_real_report.json", "w") as f:
    f.write(report_json)
print("\nReport saved: scripts/lanl_data/lanl_real_report.json")

print("\nPreparing a reduced event set for the dashboard...")

# Keep only events involving hosts actually discovered and included in the
# report. This produces the same graph and result in a payload small enough
# to send to the browser.
relevant_hosts = {report.target_node} | {rs.target_node for rs in report.risk_scores}
print(f"  Found {len(relevant_hosts)} relevant hosts")

dashboard_events = [
    e for e in all_events
    if e.source_host in relevant_hosts and (e.target_host is None or e.target_host in relevant_hosts)
]
print(f"  Added {len(dashboard_events)} events to the reduced set (original: {len(all_events)})")

# Convert to the JSON schema expected by the API (same format as buildDemoEvents in app.js).
events_json = [
    {
        "event_id": e.event_id,
        "timestamp": e.timestamp.isoformat().replace("+00:00", "Z"),
        "source": e.source.value,
        "source_host": e.source_host,
        "target_host": e.target_host,
        "user": e.user,
        "raw_action": e.raw_action,
        "mitre_technique_id": e.mitre_technique_id,
        "metadata": e.metadata,
    }
    for e in dashboard_events
]

dashboard_payload = {
    "events": events_json,
    "known_hosts": sorted(relevant_hosts),
    "start_node": report.target_node,
    "feature_window_start": WINDOW_START.isoformat().replace("+00:00", "Z"),
    "feature_window_end": WINDOW_END.isoformat().replace("+00:00", "Z"),
    "baseline_window_start": WINDOW_START.isoformat().replace("+00:00", "Z"),
    "baseline_window_end": WINDOW_END.isoformat().replace("+00:00", "Z"),
    "asset_criticality_map": {},
}

with open("src/sentinelpath/static/dashboard/lanl_demo_payload.json", "w") as f:
    json.dump(dashboard_payload, f)
print("  Saved: src/sentinelpath/static/dashboard/lanl_demo_payload.json")
