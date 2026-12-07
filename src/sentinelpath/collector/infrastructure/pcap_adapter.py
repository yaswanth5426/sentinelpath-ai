"""collector.infrastructure.pcap_adapter
========================================

This is the only file in this layer that depends on Scapy. Its sole
responsibilities are to read a .pcap file, convert each packet into a
framework-independent PacketRecord, and delegate interpretation to
packet_translation.translate_packets().

Note: This file could not be exercised in the earlier development
environment because Scapy was not installed and network access was
unavailable. Imports are lazy (inside the function) so the rest of this
module can be imported, for example for type checking, without installing
Scapy with `pip install -e ".[network]"`. Syntax was checked with
`python -m py_compile`; runtime behavior should be verified with pytest in
an environment where Scapy is installed (see tests/test_pcap_adapter.py)."""

from __future__ import annotations

from datetime import UTC, datetime

from sentinelpath.collector.infrastructure.packet_record import (
    PacketRecord,
    TransportProtocol,
)
from sentinelpath.collector.infrastructure.packet_translation import translate_packets
from sentinelpath.core.models import NormalizedEvent
from sentinelpath.logging_setup import get_logger

logger = get_logger(__name__)


class PcapFileCollector:
    """Adapter implementing CollectorPort by reading a .pcap file.
    It does not inherit from `domain.ports.CollectorPort`: Protocol uses
    structural subtyping (see "Why Protocol" in collector/domain/ports.py),
    so matching the signature is sufficient.
    """

    def __init__(self, pcap_path: str) -> None:
        self._pcap_path = pcap_path

    def source_name(self) -> str:
        return f"pcap_file:{self._pcap_path}"

    def collect(self, since: datetime | None = None) -> list[NormalizedEvent]:
        records = self._read_packet_records()
        if since is not None:
            records = [r for r in records if r.timestamp > since]

        events = translate_packets(records)
        logger.info(
            "pcap_collected",
            source=self.source_name(),
            packet_count=len(records),
            event_count=len(events),
        )
        return events

    def _read_packet_records(self) -> list[PacketRecord]:
        """Scapy-dependent method. Import Scapy only when this method is
        called, allowing the rest of the module to be imported and
        type-checked without Scapy installed.
        """

        try:
            from scapy.all import IP, TCP, UDP, rdpcap  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - environment setup issue
            raise RuntimeError(
                "Scapy is not installed. Install it with: pip install -e '.[network]'"
            ) from exc

        packets = rdpcap(self._pcap_path)
        records: list[PacketRecord] = []

        for packet in packets:
            if IP not in packet:
                continue  # Phase 2 supports IPv4 only

            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            pkt_timestamp = datetime.fromtimestamp(float(packet.time), tz=UTC)
            payload_size = len(bytes(packet))

            if TCP in packet:
                protocol = TransportProtocol.TCP
                dst_port = int(packet[TCP].dport)
                tcp_flags = packet[TCP].flags
                is_new_connection = ("S" in tcp_flags) and ("A" not in tcp_flags)
            elif UDP in packet:
                protocol = TransportProtocol.UDP
                dst_port = int(packet[UDP].dport)
                is_new_connection = True
            else:
                continue

            records.append(
                PacketRecord(
                    timestamp=pkt_timestamp,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    protocol=protocol,
                    payload_size=payload_size,
                    is_new_connection=is_new_connection,
                )
            )

        return records
