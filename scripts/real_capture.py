from sentinelpath.collector.infrastructure.pcap_adapter import PcapFileCollector

# Set this to the filename you saved in Wireshark.
collector = PcapFileCollector(pcap_path="hadi.pcap")
events = collector.collect()

print(f"Found {len(events)} events:\n")
for e in events:
    print(f"{e.source_host} -> {e.target_host}  {e.raw_action}  technique={e.mitre_technique_id}")
    print(f"   metadata: {e.metadata}")


# -----------------------------------------------------------------------------------------------

from sentinelpath.feature_extraction.infrastructure.rule_based_extractor import RuleBasedFeatureExtractor
from sentinelpath.graph_builder.infrastructure.networkx_adapter import NetworkXGraphBuilder
from datetime import datetime, timezone

# --- Phase 4: reduce raw events to a graph (the main summary) ---
known_hosts = sorted({e.source_host for e in events} | {e.target_host for e in events if e.target_host})

extractor = RuleBasedFeatureExtractor(business_hours_start=8, business_hours_end=18)
window_start = min(e.timestamp for e in events)
window_end = max(e.timestamp for e in events) + __import__("datetime").timedelta(seconds=1)
feature_vectors = [extractor.extract(h, events, window_start, window_end) for h in known_hosts]

builder = NetworkXGraphBuilder()
snapshot = builder.build(events=events, feature_vectors=feature_vectors)

print(f"\n--- GRAPH SUMMARY --- {len(snapshot.nodes)} hosts, {len(snapshot.edges)} relationships\n")
for edge in snapshot.edges:
    print(f"{edge.source_node} -> {edge.target_node}  [{edge.relation.value}]  "
          f"observations={edge.weight:.0f}  technique={edge.mitre_technique_ids or '-'}")
