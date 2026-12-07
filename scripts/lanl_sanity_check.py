import os
import pickle
from collections import Counter
from datetime import timedelta

from sentinelpath.collector.infrastructure.lanl_auth_adapter import LANLAuthCollector
from sentinelpath.collector.infrastructure.lanl_flows_adapter import (
    LANL_VIRTUAL_EPOCH,
    LANLFlowsCollector,
    build_flow_technique_index,
)

# --- Validate on a small scale first; see the scale limitation note in ADR 0015 ---
CUTOFF = LANL_VIRTUAL_EPOCH + timedelta(hours=6)

# Include CUTOFF in the cache filename so changing CUTOFF later (for example,
# increasing it to one day) cannot accidentally reuse an index from an older,
# smaller window.
CACHE_PATH = f"scripts/lanl_data/flow_index_{CUTOFF.isoformat().replace(':', '-')}.pkl"

if os.path.exists(CACHE_PATH):
    print(f"Loading precomputed flow_index from disk ({CACHE_PATH})...")
    with open(CACHE_PATH, "rb") as f:
        flow_index = pickle.load(f)
    print(f"  Loaded {len(flow_index)} distinct (source, target) pairs")
else:
    print("Reading flows.txt (first run; this may take a while)...")
    flows_collector = LANLFlowsCollector("scripts/lanl_data/flows.txt.gz")
    flow_events = flows_collector.collect(until=CUTOFF, progress_every_lines=2_000_000)
    print(f"  Read {len(flow_events)} flow events")

    flow_index = build_flow_technique_index(flow_events)
    print(f"  Indexed techniques for {len(flow_index)} distinct (source, target) pairs")

    print(f"  Saving result to disk ({CACHE_PATH}); it will not be read again on the next run...")
    with open(CACHE_PATH, "wb") as f:
        pickle.dump(flow_index, f)

print("\nReading auth.txt...")
auth_collector = LANLAuthCollector("scripts/lanl_data/auth.txt.gz", flow_index=flow_index)
auth_events = auth_collector.collect(until=CUTOFF, progress_every_lines=2_000_000)
print(f"  Read {len(auth_events)} auth events")

action_counts = Counter(
    e.raw_action.split(":")[0] + ":" + e.raw_action.split(":")[1]
    if ":" in e.raw_action
    else e.raw_action
    for e in auth_events
)
print("\nDistribution by auth event type:")
for action, count in action_counts.most_common(10):
    print(f"  {action}: {count}")

technique_counts = Counter(e.mitre_technique_id for e in auth_events if e.mitre_technique_id)
print("\nTechnique distribution:")
for tech, count in technique_counts.most_common():
    print(f"  {tech}: {count}")
