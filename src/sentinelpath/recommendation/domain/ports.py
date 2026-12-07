"""
recommendation.domain.ports
=============================

For the MVP, this layer is rule-based: a static mapping from MITRE ATT&CK
technique IDs to official MITRE mitigation IDs. ML is intentionally excluded.
A language model could generate recommendation text in v2+, but the MVP's
"which mitigation applies to this technique?" answer is already available
deterministically in MITRE's ATT&CK data. Making it probabilistic would add
uncertainty without value.
"""

from __future__ import annotations

from typing import Protocol

from sentinelpath.core.models import Recommendation, RiskScore


class RecommendationEnginePort(Protocol):
    def recommend(self, risk_scores: list[RiskScore]) -> list[Recommendation]:
        """Produce a concrete MITRE ATT&CK-based mitigation recommendation
        for each technique with a risk score."""
        ...
