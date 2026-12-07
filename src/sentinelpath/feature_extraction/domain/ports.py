"""
feature_extraction.domain.ports
================================

This layer answers: "What does this raw list of NormalizedEvents mean for
host/user behavior?"

Unlike the Collector, which handles formats (Sysmon, pcap, etc.), Feature
Extraction handles domain logic: whether a signal such as the rate of failed
logins at night is meaningful for security. See ARCHITECTURE.md for the
rationale behind this separation.

PHASE 3 REVISION (see docs/adr/0004-explicit-feature-window.md)
------------------------------------------------------------------
The `extract()` signature gained `window_start` and `window_end` parameters.
Phase 1 assumed the window could be derived from event timestamps. During
implementation, we found this assumption fails: a host may have no events
(e.g. a newly provisioned, not yet observed host), so there is no timestamp
to derive. Yet "no activity observed on this host during this window" is a
meaningful feature vector. Therefore the calling use-case layer, which knows
who and when, explicitly supplies the window; the event list says only what
was observed within it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from sentinelpath.core.models import HostFeatureVector, NormalizedEvent


class FeatureExtractorPort(Protocol):
    """Adapter contract for producing a HostFeatureVector from NormalizedEvents.

    Design note: `extract()` is scoped to one host, not the entire
    environment. This allows feature calculations to be parallelized by
    host in phase 3, which matters in large environments.
    """

    def extract(
        self,
        host_id: str,
        events: list[NormalizedEvent],
        window_start: datetime,
        window_end: datetime,
    ) -> HostFeatureVector:
        """Calculate a behavioral feature vector from events for a host
        and time window.

        The `events` list may or may not already be filtered for this host
        and window; the implementation must filter it when needed (see
        RuleBasedFeatureExtractor).
        """
        ...

    def feature_names(self) -> tuple[str, ...]:
        """Return the names of the features produced by this extractor.

        The Prediction Model (phase 6) needs to know which features enter
        the model; otherwise feature drift between training and inference
        can occur silently, a common failure in production ML systems.
        """
        ...
