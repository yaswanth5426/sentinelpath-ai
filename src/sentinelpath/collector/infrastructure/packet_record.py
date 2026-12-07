"""
collector.infrastructure.packet_record
========================================

PacketRecord is a pure data type entirely independent of Scapy or any other
packet-capture library.

ARCHITECTURAL RATIONALE
--------------
This type allows packet_translation.py to remain independent of Scapy.
pcap_adapter.py, the only Scapy-dependent file, converts each Scapy packet to
this type. All remaining logic, including port-to-MITRE-technique mapping,
uses this pure type and can be tested without Scapy installed.

This extends the framework-independent internal representation principle used
for core.models in Phase 1 by one more layer within the Collector module.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class TransportProtocol(StrEnum):
    TCP = "tcp"
    UDP = "udp"
    OTHER = "other"


@dataclass(frozen=True)
class PacketRecord:
    """Framework-independent representation of one network packet/flow.

    Note: This is not a NormalizedEvent from core.models. It is an
    intermediate type used only inside the Collector conversion
    (Scapy -> common format -> NormalizedEvent); downstream pipeline layers
    neither know about it nor should they.
    """

    timestamp: datetime
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: TransportProtocol
    payload_size: int = 0
    is_new_connection: bool = True
