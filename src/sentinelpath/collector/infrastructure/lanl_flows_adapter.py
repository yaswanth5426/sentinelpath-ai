"""
collector.infrastructure.lanl_flows_adapter
===============================================

Convert the flows.txt file from the LANL Comprehensive Multi-Source
Cyber-Security Events dataset into NormalizedEvent values (see ADRs 0014 and
0015). The format was verified against LANL's official documentation and real data:

    time,duration,src_computer,src_port,dst_computer,dst_port,protocol,
    packet_count,byte_count

Reuse the same PORT_TO_TECHNIQUE table as `packet_translation.py` so the
port-to-technique mapping is defined in one place (see ADRs 0011 and 0015).
The T1021 family uses one port-based mapping for both pcap and LANL flows.
"""


from __future__ import annotations

import gzip
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sentinelpath.collector.infrastructure.packet_translation import PORT_TO_TECHNIQUE
from sentinelpath.core.models import EventSource, NormalizedEvent
from sentinelpath.logging_setup import get_logger

logger = get_logger(__name__)

# LANL timestamps are seconds since data collection began, not calendar
# dates. All LANL adapters (flows, auth) must use the same virtual epoch;
# otherwise time-based cross-validation (see ADR 0014) will fail.
LANL_VIRTUAL_EPOCH = datetime(2024, 1, 1, tzinfo=UTC)


def lanl_seconds_to_datetime(seconds: int) -> datetime:
    return LANL_VIRTUAL_EPOCH + timedelta(seconds=seconds)


class LANLFlowsCollector:
    """CollectorPort implementasyonu: LANL flows.txt -> NormalizedEvent."""

    def __init__(self, flows_path: str) -> None:
        self._flows_path = Path(flows_path)

    def source_name(self) -> str:
        return f"lanl_flows:{self._flows_path}"

    def collect(
        self,
        since: datetime | None = None,
        until: datetime | None = None,
        progress_every_lines: int = 0,
    ) -> list[NormalizedEvent]:
        """If `until` is provided, stop reading at the first row after that
        time, assuming LANL data is sorted chronologically.

        If `progress_every_lines` > 0, log approximate progress every N lines.
        Progress is based on the compressed file's actual byte position. This
        supports large files (for example, the ~7.4 GB LANL auth.txt); the
        default value of 0 disables progress logging.
        """
        total_size = self._flows_path.stat().st_size
        events: list[NormalizedEvent] = []
        line_num = 0

        raw_file = open(self._flows_path, "rb")
        try:
            with gzip.open(raw_file, "rt") as f:
                for line_num, line in enumerate(f, start=1):
                    if progress_every_lines and line_num % progress_every_lines == 0:
                        percent = raw_file.tell() / total_size * 100
                        logger.info(
                            "lanl_flows_progress",
                            lines_read=line_num,
                            events_collected=len(events),
                            compressed_bytes_percent=round(percent, 1),
                        )

                    parsed = self._parse_line(line, line_num)
                    if parsed is None:
                        continue
                    if until is not None and parsed.timestamp > until:
                        break
                    if since is not None and parsed.timestamp < since:
                        continue
                    events.append(parsed)
        finally:
            raw_file.close()

        logger.info(
            "lanl_flows_collected",
            source=self.source_name(),
            lines_read=line_num,
            event_count=len(events),
        )
        return events

    def _parse_line(self, line: str, line_num: int) -> NormalizedEvent | None:
        parts = line.strip().split(",")
        if len(parts) != 9:
            return None
        (
            time_s, duration, src, _src_port, dst, dst_port,
            protocol, _packet_count, byte_count,
        ) = parts

        try:
            dst_port_int: int | None = int(dst_port)
        except ValueError:
            dst_port_int = None  # LANL sometimes uses named port codes such as "N####".

        known = PORT_TO_TECHNIQUE.get(dst_port_int) if dst_port_int is not None else None
        if known is not None:
            service_name, technique_id = known
        else:
            service_name, technique_id = f"port_{dst_port}", None

        try:
            timestamp = lanl_seconds_to_datetime(int(time_s))
        except ValueError:
            logger.warning("lanl_flows_bad_time", line_num=line_num, time_s=time_s)
            return None

        return NormalizedEvent(
            event_id=f"lanl-flow-{line_num}",
            timestamp=timestamp,
            source=EventSource.NETWORK,
            source_host=src,
            target_host=dst,
            user=None,
            raw_action=f"tcp_connect:{service_name}",
            mitre_technique_id=technique_id,
            metadata={
                "byte_count": byte_count,
                "duration": duration,
                "dst_port": dst_port,
                "protocol": protocol,
            },
        )


def build_flow_technique_index(
    flow_events: list[NormalizedEvent],
) -> dict[tuple[str, str], list[tuple[datetime, str]]]:
    """Build a (source, target) -> [(time, technique_id), ...] mapping for
    the auth.txt/flows.txt cross-validation in Decision 2 of ADR 0014.

    Uses a simple linear scan. Full LANL-scale performance optimization was
    intentionally deferred (YAGNI) and can be added if needed.
    """
    index: dict[tuple[str, str], list[tuple[datetime, str]]] = {}
    for event in flow_events:
        if event.mitre_technique_id is None:
            continue
        key = (event.source_host, event.target_host)
        index.setdefault(key, []).append((event.timestamp, event.mitre_technique_id))
    return index


def lookup_flow_technique(
    index: dict[tuple[str, str], list[tuple[datetime, str]]],
    source: str,
    target: str,
    at_time: datetime,
    time_tolerance_seconds: int = 60,
) -> str | None:
    candidates = index.get((source, target))
    if not candidates:
        return None
    tolerance = timedelta(seconds=time_tolerance_seconds)
    for ts, technique_id in candidates:
        if abs(ts - at_time) <= tolerance:
            return technique_id
    return None
