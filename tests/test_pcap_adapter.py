"""tests.test_pcap_adapter
==========================

HONESTY NOTE
------------
This test file depends on Scapy (`pip install -e ".[network]"`). It could
not be executed in the earlier development environment because network
access was disabled and Scapy could not be installed. Syntax was checked
with `python -m py_compile`. The test uses the same logic as
packet_translation.py, which has passed its 10 tests, but interaction
between PcapFileCollector._read_packet_records() and the Scapy API could
not be verified there.

To run locally:
    pip install -e ".[network,dev]"
    pytest tests/test_pcap_adapter.py -v

If an error occurs (e.g. an API change between Scapy versions), the most
likely location is `_read_packet_records()` in pcap_adapter.py. The
translation logic is tested separately; the issue would be in packet-byte
parsing or layer handling.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

scapy = pytest.importorskip("scapy.all", reason="Scapy is not installed (pip install -e '.[network]')")


@pytest.fixture()
def sample_pcap_path(tmp_path: Path) -> str:
    """Build a small sample pcap in memory with Scapy's packet creation
    API (no network access): it contains an RDP connection (3389) and a
    connection to an unknown port (9999).
    """

    from scapy.all import IP, TCP, wrpcap

    rdp_packet = IP(src="10.0.0.5", dst="10.0.0.10") / TCP(dport=3389, sport=51000)
    unknown_packet = IP(src="10.0.0.5", dst="10.0.0.11") / TCP(dport=9999, sport=51001)

    pcap_file = tmp_path / "sample.pcap"
    wrpcap(str(pcap_file), [rdp_packet, unknown_packet])
    return str(pcap_file)


def test_collect_produces_normalized_events(sample_pcap_path: str) -> None:
    from sentinelpath.collector.infrastructure.pcap_adapter import PcapFileCollector

    collector = PcapFileCollector(pcap_path=sample_pcap_path)
    events = collector.collect()

    assert len(events) == 2
    technique_ids = {e.mitre_technique_id for e in events}
    assert "T1021.001" in technique_ids  # RDP paketi taninmali
    assert None in technique_ids  # unknown port should also produce an event


def test_source_name_reports_pcap_path(sample_pcap_path: str) -> None:
    from sentinelpath.collector.infrastructure.pcap_adapter import PcapFileCollector

    collector = PcapFileCollector(pcap_path=sample_pcap_path)
    assert sample_pcap_path in collector.source_name()


def test_since_filter_excludes_older_events(sample_pcap_path: str) -> None:
    from sentinelpath.collector.infrastructure.pcap_adapter import PcapFileCollector

    collector = PcapFileCollector(pcap_path=sample_pcap_path)
    future_cutoff = datetime.now(UTC).replace(year=2099)
    events = collector.collect(since=future_cutoff)
    assert events == []  # No events should remain when requesting data after 2099


def test_missing_scapy_raises_clear_runtime_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """If Scapy is not installed, show the user how to install it instead
    of failing with an unhelpful ImportError.
    """

    from sentinelpath.collector.infrastructure import pcap_adapter

    collector = pcap_adapter.PcapFileCollector(pcap_path="does-not-matter.pcap")

    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "scapy.all":
            raise ImportError("simulated missing scapy")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    with pytest.raises(RuntimeError, match="Scapy is not installed"):
        collector.collect()
