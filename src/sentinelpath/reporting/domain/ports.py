"""reporting.domain.ports
========================

The final pipeline layer must expose a SentinelPathReport in multiple
formats (raw JSON, MITRE ATT&CK Navigator layer JSON, and potentially PDF
or HTML). We use a separate port method for each format instead of a single
`render` method, so a new format (e.g. Sigma rule export) can be added
without changing existing code (Open/Closed Principle)."""

from __future__ import annotations

from typing import Protocol

from sentinelpath.core.models import SentinelPathReport


class ReportingPort(Protocol):
    def to_json(self, report: SentinelPathReport) -> str:
        """Return the report as general-purpose, machine-readable JSON."""
        ...

    def to_attack_navigator_layer(self, report: SentinelPathReport) -> dict:
        """Return the report in the MITRE ATT&CK Navigator layer JSON
        schema so it can be loaded and visualized directly in the
        https://mitre-attack.github.io/attack-navigator/ interface. This
        implements the project goal of aligning with real security standards.
        """
        ...
