"""
collector.infrastructure.packet_translation
==============================================

This module intentionally does not import Scapy. It may depend only on the
standard library and sentinelpath.core.models. Breaking this rule would remove
the reason this module exists: testability without Scapy.

Port-to-MITRE ATT&CK technique mappings use the T1021 (Remote Services)
sub-techniques in MITRE's public ATT&CK dataset. This is not an attack guide;
it labels which known technique corresponds to an observed network connection
type in a defensive attack-graph tool (general information such as "port 3389
= RDP" that network defenders already know).
"""

from __future__ import annotations

import hashlib

from sentinelpath.collector.infrastructure.packet_record import (
    PacketRecord,
    TransportProtocol,
)
from sentinelpath.core.models import EventSource, NormalizedEvent

# service_name, MITRE T1021 sub-technique ID
PORT_TO_TECHNIQUE: dict[int, tuple[str, str]] = {
    22: ("ssh", "T1021.004"),
    135: ("dcom", "T1021.003"),
    445: ("smb_admin_shares", "T1021.002"),
    3389: ("rdp", "T1021.001"),
    5900: ("vnc", "T1021.005"),
    5985: ("winrm_http", "T1021.006"),
    5986: ("winrm_https", "T1021.006"),
}


def _deterministic_event_id(record: PacketRecord) -> str:
    """Return the same event IDs when the same pcap file is read more than
    once (idempotency). This prevents baseline computation from counting the
    same data twice in Phase 5.
    """

    raw = (
        f"{record.timestamp.isoformat()}|{record.src_ip}|{record.dst_ip}|"
        f"{record.dst_port}|{record.protocol.value}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def translate_packet(record: PacketRecord) -> NormalizedEvent | None:
    """Convert one PacketRecord to a NormalizedEvent.

    Return None (no event is produced) when:
      - The protocol is not TCP/UDP (Phase 2 covers connection-oriented
        traffic; ICMP and others may be handled later).
      - Source and destination IPs are identical (loopback/self-traffic has no
        signal value).
    """

    if record.protocol not in (TransportProtocol.TCP, TransportProtocol.UDP):
        return None
    if record.src_ip == record.dst_ip:
        return None
    if record.protocol is TransportProtocol.TCP and not record.is_new_connection:
        return None

    known_service = PORT_TO_TECHNIQUE.get(record.dst_port)
    if known_service is not None:
        service_name, technique_id = known_service
        raw_action = f"{record.protocol.value}_connect:{service_name}"
    else:
        service_name, technique_id = None, None
        raw_action = f"{record.protocol.value}_connect:port_{record.dst_port}"

    return NormalizedEvent(
        event_id=_deterministic_event_id(record),
        timestamp=record.timestamp,
        source=EventSource.NETWORK,
        source_host=record.src_ip,
        target_host=record.dst_ip,
        user=None,  # Raw network traffic has no user information (see future AUTH source).
        raw_action=raw_action,
        mitre_technique_id=technique_id,
        metadata={
            "dst_port": str(record.dst_port),
            "protocol": record.protocol.value,
            "payload_size": str(record.payload_size),
        },
    )


def translate_packets(records: list[PacketRecord]) -> list[NormalizedEvent]:
    """Convert a PacketRecord list to NormalizedEvent values, filtering out
    None results (irrelevant packets).
    """

    events: list[NormalizedEvent] = []
    for record in records:
        event = translate_packet(record)
        if event is not None:
            events.append(event)
    return events
