"""
scripts/lanl_discovery_demo.py
================================

Phase B / video demo preparation: runs the discovery_detection (T1046)
module on days 1–2 (hours 24–48) of LANL flows.txt and finds the host
with the strongest scanning signal.

IMPORTANT: The selection is made without consulting REDTEAM.TXT; it uses only
the statistical threshold from discovery_detection. redteam.txt is checked
afterward as a separate informational step.
"""

import gzip
from collections import defaultdict
from datetime import timedelta

from sentinelpath.baseline_behavior.infrastructure.in_memory_baseline import (
    InMemoryBaselineBehavior,
)
from sentinelpath.collector.infrastructure.lanl_flows_adapter import (
    LANL_VIRTUAL_EPOCH,
    LANLFlowsCollector,
)
from sentinelpath.discovery_detection.infrastructure.scan_detector import (
    detect_scanning,
)

WINDOW_START = LANL_VIRTUAL_EPOCH + timedelta(days=1)
WINDOW_END = LANL_VIRTUAL_EPOCH + timedelta(days=2)

print("Reading flows.txt (days 1–2, hours 24–48)...")
flows_collector = LANLFlowsCollector("scripts/lanl_data/flows.txt.gz")
flow_events = flows_collector.collect(
    since=WINDOW_START, until=WINDOW_END, progress_every_lines=2_000_000
)
print(f"  Read {len(flow_events)} flow events")

print("\nComputing baseline (Tukey IQR, same window — see ADR 0015)...")
baseline = InMemoryBaselineBehavior()
baseline.recompute(flow_events, window_start=WINDOW_START, window_end=WINDOW_END)

all_hosts = {e.source_host for e in flow_events}
baseline_profiles = {}
for host in all_hosts:
    profile = baseline.get_profile(host)
    if profile is not None and profile.typical_max_targets_per_window is not None:
        baseline_profiles[host] = profile

print(f"  Valid baseline profiles for {len(baseline_profiles)} hosts")

print("\nRunning discovery_detection (T1046)...")
scanning_edges = detect_scanning(flow_events, baseline_profiles, window_minutes=5)
print(f"  Generated {len(scanning_edges)} OBSERVED_SCANNING edges")

if not scanning_edges:
    print("\nNo scanning signal found — falling back to the highest fan-out.")
    targets_per_host = defaultdict(set)
    for e in flow_events:
        if e.target_host:
            targets_per_host[e.source_host].add(e.target_host)
    best_host = max(targets_per_host, key=lambda h: len(targets_per_host[h]))
    print(f"  Fallback selection: {best_host} ({len(targets_per_host[best_host])} distinct targets)")
else:
    best_per_host = {}
    for edge in scanning_edges:
        if edge.source_node not in best_per_host or edge.weight > best_per_host[edge.source_node]:
            best_per_host[edge.source_node] = edge.weight

    ranked = sorted(best_per_host.items(), key=lambda kv: kv[1], reverse=True)
    print("\nTop 10 hosts with the strongest scanning signals:")
    for host, ratio in ranked[:10]:
        print(f"  {host}: ratio={ratio:.2f}")

    best_host = ranked[0][0]
    print(f"\nSelected start_node (without consulting redteam.txt): {best_host}")

# --- redteam.txt check -- AFTER selection, without influencing selection ---
print("\n--- redteam.txt check (information only) ---")
redteam_hits = []
with gzip.open("scripts/lanl_data/redteam.txt.gz", "rt") as f:
    for line in f:
        t, user, src, dst = line.strip().split(",")
        event_time = LANL_VIRTUAL_EPOCH + timedelta(seconds=int(t))
        if WINDOW_START <= event_time <= WINDOW_END and src == best_host:
            redteam_hits.append((event_time, user, src, dst))

if redteam_hits:
    print(f"  MATCH: {best_host} is the source of {len(redteam_hits)} known attack events in this window.")
    for t, user, src, dst in redteam_hits:
        print(f"    {t.isoformat()}  {user}  {src} -> {dst}")
else:
    print(f"  {best_host} does not appear as an attack source in redteam.txt for this window.")

#----------------------------------------------------------------------
# Append after the redteam check block in the previous script.

print("\n--- EXTENDED CHECK: how did all red-team sources rank? ---")
redteam_sources_in_window = set()
with gzip.open("scripts/lanl_data/redteam.txt.gz", "rt") as f:
    for line in f:
        t, user, src, dst = line.strip().split(",")
        event_time = LANL_VIRTUAL_EPOCH + timedelta(seconds=int(t))
        if WINDOW_START <= event_time <= WINDOW_END:
            redteam_sources_in_window.add(src)

print(f"There are {len(redteam_sources_in_window)} distinct red-team source hosts in this window.")

full_ranking = sorted(best_per_host.items(), key=lambda kv: kv[1], reverse=True)
host_to_rank = {host: i + 1 for i, (host, _) in enumerate(full_ranking)}

matches = [(h, host_to_rank.get(h)) for h in redteam_sources_in_window if h in host_to_rank]
print(f"\n{len(matches)} of these also appear in the discovery_detection ranking:")
for host, rank in sorted(matches, key=lambda x: x[1]):
    print(f"  {host}: rank #{rank} (among {len(full_ranking)} hosts)")

#------------------------------------------------------------------------------------

print("\n--- DIAGNOSTICS: what does the attacker's own data show? ---")
attacker_host = list(redteam_sources_in_window)[0]
attacker_events = [e for e in flow_events if e.source_host == attacker_host]
print(f"Host: {attacker_host}")
print(f"  Flow events in this window: {len(attacker_events)}")

attacker_profile = baseline.get_profile(attacker_host)
if attacker_profile is None:
    print("  Baseline profile: NOT CREATED")
elif attacker_profile.typical_max_targets_per_window is None:
    print("  Baseline profile exists, but typical_max_targets_per_window is None (insufficient variation/data)")
else:
    print(f"  typical_max_targets_per_window: {attacker_profile.typical_max_targets_per_window:.2f}")
    attacker_targets = {e.target_host for e in attacker_events if e.target_host}
    print(f"  Distinct targets observed in this window: {len(attacker_targets)}")
