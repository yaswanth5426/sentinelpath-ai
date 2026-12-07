"""
collector.domain.ports
=======================

WHY Protocol INSTEAD OF ABC?
---------------------------------
Python has two common ways to define abstract interfaces: `abc.ABC` (nominal
subtyping; a concrete class must explicitly inherit from `CollectorPort`) and
`typing.Protocol` (structural subtyping; a class matches the type automatically
if its signatures conform, without inheritance—the type-safe form of duck typing).

This project prefers Protocol because:
  1. Fake/mock adapters in tests do not need to inherit from the port; matching
     the method signature is enough, reducing unit-test dependencies.
  2. An adapter from an external pip package can be integrated without that
     package knowing about our ABC; it only needs to match the interface.

Phase 1 defines only the interface (contract). The concrete implementation
in `infrastructure/` is added in Phase 2 (Network Parser).
"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from sentinelpath.core.models import NormalizedEvent


class CollectorPort(Protocol):
    """Contract for adapters that convert raw sources (pcap, Sysmon logs,
    auth.log, synthetic JSON, and others) into a standard NormalizedEvent list.

    Design note: `collect()` accepts a time boundary (`since`) instead of
    always reading all data. Baseline Behavior Engine (Phase 5) runs
    periodically and incrementally; rereading everything each time would not
    scale as data volume grows.
    """

    def collect(self, since: datetime | None = None) -> list[NormalizedEvent]:
        """Return accumulated events from the specified time in normalized
        format. If `since=None`, read all available data (for example, on the
        first run or during a cold start).
        """
        ...

    def source_name(self) -> str:
        """Return the data source represented by this adapter (for logging
        and debugging, e.g. 'sysmon_file_adapter')."""
        ...
