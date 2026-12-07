"""
feature_extraction.infrastructure.rule_based_extractor
==========================================================

Pure Python (stdlib) implementation of FeatureExtractorPort for the MVP.
Pandas/numpy are not used; see ARCHITECTURE.md and the analysis for this
phase. The port operates on one host at a time (`extract(host_id, events,
...)`), so it cannot use pandas' main strength, batch vectorization. At
this scale (hundreds of events per host), a plain Python loop is fast
enough and type-safe (with mypy).

If batch feature extraction across all hosts is needed in the future
(after a performance bottleneck is demonstrated), a
PandasFeatureExtractorAdapter can implement the same port without
requiring changes to the use-case layer.
"""

from __future__ import annotations

from datetime import datetime

from sentinelpath.core.models import EventSource, HostFeatureVector, NormalizedEvent

FEATURE_NAMES: tuple[str, ...] = (
    "distinct_users_count",
    "distinct_target_hosts_count",
    "failed_auth_ratio",
    "off_hours_activity_ratio",
    "observed_techniques",
)


class RuleBasedFeatureExtractor:
    """Adapter implementing FeatureExtractorPort with rule-based
    (non-statistical) calculations. It does not inherit from
    `domain.ports.FeatureExtractorPort` (Protocol uses structural typing);
    matching the signature is sufficient for it to satisfy the type.
    """

    def __init__(
        self, business_hours_start: int | None = None, business_hours_end: int | None = None
    ) -> None:
        # Call get_settings() only when needed (if a parameter is missing).
        # Tests can pass explicit parameters without requiring
        # pydantic-settings, following the lazy import principle from phase 2.
        if business_hours_start is None or business_hours_end is None:
            # Lazy import: config.settings, depends on pydantic-settings.
            # Keeping this import inside the function lets the class work
            # without pydantic-settings when business hours are explicit
            # (same lazy import principle as phase 2, ADR 0003).
            from sentinelpath.config.settings import get_settings

            settings = get_settings()
            business_hours_start = (
                business_hours_start
                if business_hours_start is not None
                else settings.business_hours_start
            )
            business_hours_end = (
                business_hours_end
                if business_hours_end is not None
                else settings.business_hours_end
            )

        self._business_hours_start = business_hours_start
        self._business_hours_end = business_hours_end

    def feature_names(self) -> tuple[str, ...]:
        return FEATURE_NAMES

    def extract(
        self,
        host_id: str,
        events: list[NormalizedEvent],
        window_start: datetime,
        window_end: datetime,
    ) -> HostFeatureVector:
        host_events = [
            e
            for e in events
            if e.source_host == host_id and window_start <= e.timestamp < window_end
        ]

        return HostFeatureVector(
            host_id=host_id,
            window_start=window_start,
            window_end=window_end,
            distinct_users_count=self._distinct_users_count(host_events),
            distinct_target_hosts_count=self._distinct_target_hosts_count(host_events),
            failed_auth_ratio=self._failed_auth_ratio(host_events),
            off_hours_activity_ratio=self._off_hours_activity_ratio(host_events),
            observed_techniques=self._observed_techniques(host_events),
        )

    # --- Private calculation methods (each handles one feature) ---

    @staticmethod
    def _distinct_users_count(host_events: list[NormalizedEvent]) -> int:
        users = {e.user for e in host_events if e.user is not None}
        return len(users)

    @staticmethod
    def _distinct_target_hosts_count(host_events: list[NormalizedEvent]) -> int:
        targets = {e.target_host for e in host_events if e.target_host is not None}
        return len(targets)

    @staticmethod
    def _failed_auth_ratio(host_events: list[NormalizedEvent]) -> float:
        """Compute from AUTH events whose metadata contains `outcome`.
        Events without `outcome` count as neither success nor failure and
        are excluded from the denominator to avoid an unsupported assumption.

        Note: If no AUTH event has an `outcome`, this method returns 0.0.
        That does not mean "always successful"; it means "not enough
        signal." Losing this distinction could lead to an incorrectly
        trusted baseline in phases 5/6. A separate `confidence` field may
        be considered in the future.
        """

        auth_events = [
            e for e in host_events if e.source is EventSource.AUTH and "outcome" in e.metadata
        ]
        if not auth_events:
            return 0.0

        failed = sum(1 for e in auth_events if e.metadata.get("outcome") == "failure")
        return failed / len(auth_events)

    def _off_hours_activity_ratio(self, host_events: list[NormalizedEvent]) -> float:
        if not host_events:
            return 0.0

        off_hours_count = sum(
            1 for e in host_events if not self._is_business_hour(e.timestamp.hour)
        )
        return off_hours_count / len(host_events)

    def _is_business_hour(self, hour: int) -> bool:
        return self._business_hours_start <= hour < self._business_hours_end

    @staticmethod
    def _observed_techniques(host_events: list[NormalizedEvent]) -> tuple[str, ...]:
        techniques = {e.mitre_technique_id for e in host_events if e.mitre_technique_id is not None}
        return tuple(sorted(techniques))
