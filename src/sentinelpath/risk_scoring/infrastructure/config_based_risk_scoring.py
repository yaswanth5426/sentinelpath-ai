"""
risk_scoring.infrastructure.config_based_risk_scoring
==========================================================

MVP implementation of RiskScoringPort. It uses two data sources:

1. `asset_criticality_map`: host_id -> criticality (0.0-1.0), expected to
   come from the organization's own asset inventory. For the MVP, pass a
   dict to the constructor; `load_asset_criticality_from_json()` can load
   one from JSON.
2. `TECHNIQUE_SEVERITY`: MITRE technique ID -> severity (0.0-1.0).

HONESTY NOTE: TECHNIQUE_SEVERITY values are not official CVSS scores.
CVSS applies to CVEs (specific software vulnerabilities), not MITRE ATT&CK
techniques (tactical behaviors independent of vulnerabilities; for example,
"Valid Accounts" is not a CVE). These values are reasonable, domain-informed
estimates, in the spirit of RELATION_PRIORITY in phase 6. Integration with
actual CVSS data for known exploited vulnerabilities is a future extension.
"""

from __future__ import annotations

import json

from sentinelpath.core.models import BaselineProfile, PredictionResult, RiskScore

# MITRE technique ID -> severity (0.0-1.0). Values reflect the typical
# breadth and persistence of access; Valid Accounts scores highly because
# it is among the hardest techniques to detect.
TECHNIQUE_SEVERITY: dict[str, float] = {
    "T1021.001": 0.70,  # RDP
    "T1021.002": 0.75,  # SMB/Windows Admin Shares
    "T1021.003": 0.65,  # DCOM
    "T1021.004": 0.70,  # SSH
    "T1021.005": 0.60,  # VNC
    "T1021.006": 0.70,  # WinRM
    "T1078": 0.80,  # Valid Accounts -- among the hardest to detect, with broad access
    # Phase B / ADR 0015: T1046 is a Discovery (precursor) technique; it does not directly
# it does not directly compromise an asset, so its severity is lower than T1021.
# The same "Discovery = earlier, weaker" rationale is applied in RELATION_PRIORS.
    # (weighted_markov_model.py) for consistency.
    "T1046": 0.40,       # Network Service Discovery
}


def load_asset_criticality_from_json(path: str) -> dict[str, float]:
    """Load a {host_id: criticality} mapping from a simple JSON file.
    Format: {"10.0.0.10": 0.9, "10.0.0.20": 0.7}
    """

    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    return {str(host): float(value) for host, value in raw.items()}


class ConfigBasedRiskScoring:
    """Adapter implementing RiskScoringPort with static criticality and
    severity mappings. It does not inherit from `domain.ports.RiskScoringPort`;
    Protocol uses structural typing.
    """

    def __init__(
        self,
        asset_criticality_map: dict[str, float] | None = None,
        default_asset_criticality: float | None = None,
        technique_severity_map: dict[str, float] | None = None,
        default_technique_severity: float | None = None,
    ) -> None:
        if default_asset_criticality is None or default_technique_severity is None:
            # Lazy import, following the same principle as
            # RuleBasedFeatureExtractor (phase 3): explicit test parameters
            # should not require pydantic-settings to be installed.
            from sentinelpath.config.settings import get_settings

            settings = get_settings()
            default_asset_criticality = (
                default_asset_criticality
                if default_asset_criticality is not None
                else settings.default_asset_criticality
            )
            default_technique_severity = (
                default_technique_severity
                if default_technique_severity is not None
                else settings.default_technique_severity
            )

        self._asset_criticality_map = asset_criticality_map or {}
        self._default_asset_criticality = default_asset_criticality
        self._technique_severity_map = technique_severity_map or TECHNIQUE_SEVERITY
        self._default_technique_severity = default_technique_severity

    def asset_criticality(self, node_id: str) -> float:
        return self._asset_criticality_map.get(node_id, self._default_asset_criticality)

    def _technique_severity(self, technique_id: str) -> float:
        return self._technique_severity_map.get(technique_id, self._default_technique_severity)

    def score(
        self,
        prediction: PredictionResult,
        baseline_profiles: list[BaselineProfile] | None = None,
    ) -> list[RiskScore]:
        confidence_by_node: dict[str, float] = {}
        if baseline_profiles:
            confidence_by_node = {p.node_id: p.confidence for p in baseline_profiles}

        risk_scores: list[RiskScore] = []
        for tp in prediction.predictions:
            # The risk score should reflect the criticality of the target
            # the attacker could reach ("how critical is this asset?"). Use
            # the final path node (the not-yet-compromised target), not
            # prediction.target_node (the already-compromised source host).
            destination = tp.contributing_path.path_nodes[-1]

            criticality = self.asset_criticality(destination)
            severity = self._technique_severity(tp.technique_id)
            raw_score = tp.probability * criticality * severity

            risk_scores.append(
                RiskScore(
                    target_node=destination,
                    technique_id=tp.technique_id,
                    probability=tp.probability,
                    asset_criticality=criticality,
                    technique_severity=severity,
                    score=raw_score * 100.0,
                    baseline_confidence=confidence_by_node.get(destination),
                )
            )

        return sorted(risk_scores, key=lambda r: r.score, reverse=True)
