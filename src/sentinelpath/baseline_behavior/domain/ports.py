"""
baseline_behavior.domain.ports
================================

This layer reflects a key scheduling decision: baseline computation should be
ASYNCHRONOUS (periodic/batch), not synchronous with each request.

Why? A definition of "normal behavior" is based on days or weeks of data.
Recomputing it for every prediction request adds unnecessary computation and
latency. Instead, a scheduler calls `recompute()` periodically, while
`get_profile()` quickly returns the precomputed result when an API request arrives.

The Phase 5 use case (application layer) should trigger these methods
independently.

PHASE 5 REVISION (see docs/adr/0006-baseline-events-and-window.md)
-----------------------------------------------------------------------
`recompute()` accepts raw `NormalizedEvent` values and an explicit window
instead of an `AttackGraphSnapshot`. Typical hours and peers require
hour-level timestamps and data that preserves day boundaries; neither is
available in a single AttackGraphSnapshot (the same pattern as ADRs 0004 and 0005).
"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from sentinelpath.core.models import BaselineProfile, NormalizedEvent


class BaselineBehaviorPort(Protocol):
    def recompute(
        self, events: list[NormalizedEvent], window_start: datetime, window_end: datetime
    ) -> list[BaselineProfile]:
        """Recompute baseline profiles for all observed nodes from every
        event in the window and update internal state. This is expensive and
        should run periodically as a background job.
        """
        ...

    def get_profile(self, node_id: str) -> BaselineProfile | None:
        """Quickly return the precomputed baseline profile for one node
        (used in the synchronous request path). Return None if no baseline
        has been computed; the caller (Attack Path Engine) should interpret
        this as insufficient data and low confidence.
        """
        ...
