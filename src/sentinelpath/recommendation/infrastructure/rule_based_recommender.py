"""recommendation.infrastructure.rule_based_recommender
=====================================================

Rule-based implementation of the Recommendation Engine. This phase was
not listed separately in the original 10-phase roadmap, but the phase 1
pipeline diagram includes Risk Scoring and Recommendation Engine. RiskScore
therefore needs a populated `recommendations` field so the pipeline can
produce actionable output.
"""

from __future__ import annotations

from sentinelpath.core.models import Recommendation, RiskScore

# MITRE technique ID -> (mitigation_id, action, rationale). Mitigation IDs
# refer to MITRE ATT&CK's public catalog (attack.mitre.org/mitigations/).
# These mappings are a relevant subset of the recommendations on the
# T1021/T1078 pages.
TECHNIQUE_MITIGATIONS: dict[str, tuple[str, str, str]] = {
    "T1021.001": (
        "M1032",
        "Protect RDP access with MFA. Do not expose RDP directly to the internet; "
        "allow access only through a jump host or bastion.",
        "T1021.001 (RDP) can be abused with stolen or weak credentials. "
        "MFA significantly reduces this risk.",
    ),
    "T1021.002": (
        "M1030",
        "Restrict SMB/Windows Admin Shares access through network segmentation; "
        "limit administrative share access to the administrator accounts that require it.",
        "T1021.002 can abuse broadly privileged admin shares. "
        "Network segmentation limits lateral movement from a compromised host.",
    ),
    "T1021.003": (
        "M1042",
        "Disable or restrict DCOM on systems where it is not required.",
        "T1021.003 (DCOM) is enabled by default and can expose a broad attack surface.",
    ),
    "T1021.004": (
        "M1032",
        "Require MFA or key-based authentication for SSH; disable password-based SSH login.",
        "T1021.004 (SSH) is commonly abused when authentication relies on weak passwords.",
    ),
    "T1021.005": (
        "M1032",
        "Require MFA for VNC access. If possible, disable VNC and replace it with a more secure remote-access tool.",
        "T1021.005 (VNC) often uses weak or default authentication.",
    ),
    "T1021.006": (
        "M1032",
        "Require MFA for WinRM access and make WinRM reachable only from management networks.",
        "T1021.006 (WinRM) provides administrative remote access and can enable high-impact lateral movement.",
    ),
    "T1078": (
        "M1032",
        "Require MFA for all privileged accounts, strengthen password policies, "
        "and regularly review and remove unused or stale accounts.",
        "T1078 (Valid Accounts) uses legitimate credentials and is difficult to detect. "
        "MFA and account hygiene are effective defenses.",
    ),
    "T1046": (
        "M1030",
        "Use network segmentation to limit the number of targets a host can reach; "
        "disable access to unnecessary services and ports.",
        "T1046 (Network Service Discovery) helps an attacker select a lateral-movement target. "
        "MITRE recommends M1030 (Network Segmentation), consistent with its use for T1021.002.",
    ),
}

DEFAULT_ACTION = (
    "No mitigation mapping is defined for this technique. Review the official "
    "MITRE ATT&CK mitigation catalog at attack.mitre.org."
)


class RuleBasedRecommendationEngine:
    """Adapter implementing RecommendationEnginePort with static MITRE mitigation
    mappings. It does not inherit from `domain.ports.RecommendationEnginePort`;
    Protocol uses structural typing.
    """

    def recommend(self, risk_scores: list[RiskScore]) -> list[Recommendation]:
        # The same technique can occur in multiple RiskScore values for
        # different target nodes. Mitigations apply to techniques, not
        # targets, so create one recommendation per unique technique.
        # Sort by risk score so the analyst sees the highest-priority item first.
        seen_techniques: set[str] = set()
        recommendations: list[Recommendation] = []

        for risk_score in sorted(risk_scores, key=lambda r: r.score, reverse=True):
            if risk_score.technique_id in seen_techniques:
                continue
            seen_techniques.add(risk_score.technique_id)

            mapping = TECHNIQUE_MITIGATIONS.get(risk_score.technique_id)
            if mapping is not None:
                mitigation_id, action, rationale = mapping
            else:
                mitigation_id, action, rationale = (
                    None,
                    DEFAULT_ACTION,
                    f"No mitigation mapping is defined for {risk_score.technique_id}.",
                )

            recommendations.append(
                Recommendation(
                    technique_id=risk_score.technique_id,
                    mitigation_id=mitigation_id,
                    action=action,
                    rationale=rationale,
                )
            )

        return recommendations
