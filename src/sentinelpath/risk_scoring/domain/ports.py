"""risk_scoring.domain.ports
============================

This layer is intentionally separate from the Prediction Model. The risk
formula (probability x asset_criticality x technique_severity) includes
organization-specific judgments: how critical a host is differs between,
for example, a bank and an e-commerce company.

This separation lets an organization change its criticality weights (for
example, deciding credential access is more critical than lateral movement
on a domain admin host) by changing only this layer's infrastructure
adapter; the Prediction Model does not need to be retrained.

PHASE 7 REVISION (see docs/adr/0010-risk-score-baseline-confidence.md)
---------------------------------------------------------------------------
The `score()` signature gained an optional `baseline_profiles` parameter.
RiskScore can now carry baseline confidence as separate context, without
including it in the main formula."""

from __future__ import annotations

from typing import Protocol

from sentinelpath.core.models import BaselineProfile, PredictionResult, RiskScore


class RiskScoringPort(Protocol):
    def score(
        self,
        prediction: PredictionResult,
        baseline_profiles: list[BaselineProfile] | None = None,
    ) -> list[RiskScore]:
        """Calculate a risk score for each technique in a prediction.

        If `baseline_profiles` is provided, the node confidence is added
        to RiskScore.baseline_confidence as context, not as part of the formula.
        """
        ...

    def asset_criticality(self, node_id: str) -> float:
        """Return the organizational criticality value (0.0-1.0) for a
        node. The MVP reads it from a static configuration file (config/);
        this can later be extended to integrate with a CMDB or asset inventory.
        """
        ...
