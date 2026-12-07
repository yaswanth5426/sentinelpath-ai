"""
core.models
===========

This module defines the data contracts shared by every layer in the
SentinelPath AI pipeline.

ARCHITECTURAL RATIONALE
--------------
In Hexagonal / Ports & Adapters architecture, layers (Collector, Graph
Builder, Prediction Model, and others) should not depend directly on one
another. They communicate through shared data types that are independent of
concrete frameworks. This module defines that shared language.

Why dataclasses instead of Pydantic BaseModel?
    These types are internal representations passed between pipeline layers,
    not a public API contract. The FastAPI layer (Reporting/API adapter) converts
    them to Pydantic models. Making the domain model depend on Pydantic would
    couple it to a web framework, which Hexagonal Architecture aims to avoid.

Why make everything immutable (`frozen=True`)?
    An AttackGraph or Prediction object should not be mutated accidentally as
    it moves between pipeline stages. Changing a feature during prediction
    makes debugging difficult because it obscures where the value changed.
    Immutability prevents this structurally.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

# ---------------------------------------------------------------------------
# 1. Collector output
# ---------------------------------------------------------------------------


class EventSource(StrEnum):
    """Identify the raw data source of a NormalizedEvent.

    An enum lets Feature Extraction apply different confidence weights by
    source. For example, a NETWORK event (packet capture) generally has
    fewer false positives than an ENDPOINT event (agent report), because
    endpoint agents can sometimes classify events incorrectly.
    """

    NETWORK = "network"
    ENDPOINT = "endpoint"
    AUTH = "auth"
    HISTORICAL = "historical"


@dataclass(frozen=True)
class NormalizedEvent:
    """An event produced by the Collector and normalized regardless of its source.

    Raw data (Sysmon XML, pcap, auth.log lines) ends here. No later layer
    should know about raw formats; this is the Collector's single
    responsibility (SOLID - Single Responsibility Principle).
    """

    event_id: str
    timestamp: datetime
    source: EventSource
    source_host: str
    target_host: str | None
    user: str | None
    raw_action: str  # orn. "rdp_login", "process_create", "registry_read"
    mitre_technique_id: str | None = None  # orn. "T1078" -- taniniyorsa
    metadata: dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# 2. Feature Extraction output
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HostFeatureVector:
    """Behavioral features extracted for a specific host.

    Why a vector instead of a raw event list? The Prediction Model stage
    (phase 6) will use statistical/ML models that operate on feature
    vectors, not raw events. Defining this type now clarifies what phase 3
    (Feature Extraction) must produce.
    """

    host_id: str
    window_start: datetime
    window_end: datetime
    distinct_users_count: int
    distinct_target_hosts_count: int
    failed_auth_ratio: float
    off_hours_activity_ratio: float
    observed_techniques: tuple[str, ...] = field(default_factory=tuple)


# ---------------------------------------------------------------------------
# 3. Graph Builder output
# ---------------------------------------------------------------------------


class RelationType(StrEnum):
    """Types of edges in the attack graph.

    These intentionally align with MITRE ATT&CK tactic categories, so the
    Attack Path Engine can directly answer which techniques may follow
    from a given edge type.
    """

    NETWORK_REACHABLE = "network_reachable"  # topological adjacency
    AUTHENTICATES_TO = "authenticates_to"  # user -> host
    TRUSTS = "trusts"  # host -> host (domain trust, etc.)
    OBSERVED_LATERAL_MOVEMENT = "observed_lateral_movement"
    # Added for phase B (LANL evaluation); see ADR 0015.
    # Discovery (TA0007) precedes Lateral Movement and is weaker evidence.
    # It is ranked one step below the existing 1.0-3.0 scale in
    # RELATION_PRIORS rather than introducing a separate category.
    OBSERVED_SCANNING = "observed_scanning"


@dataclass(frozen=True)
class GraphEdge:
    source_node: str
    target_node: str
    relation: RelationType
    weight: float = 1.0  # for graph algorithms (e.g. shortest-path cost)
    # Added in phase 6 (bkz. docs/adr/0007-graph-edge-technique-ids.md):
    # A relation is a broad category (e.g. "lateral movement"); this field
    # carries specific MITRE technique IDs (e.g. "T1021.001"). This
    # distinction lets the Attack Path Engine populate
    # CandidatePath.plausible_techniques.
    mitre_technique_ids: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class AttackGraphSnapshot:
    """Graph state produced by the Graph Builder at a specific time.

    We use this snapshot instead of passing NetworkX's DiGraph through
    the pipeline. DiGraph is mutable and framework-specific; exposing it
    to other layers would affect the entire pipeline if NetworkX were
    replaced with another graph library (e.g. Neo4j). This snapshot keeps
    such a change within the Graph Builder infrastructure layer.
    """

    nodes: tuple[str, ...]
    edges: tuple[GraphEdge, ...]
    generated_at: datetime


# ---------------------------------------------------------------------------
# 4. Baseline Behavior output
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BaselineProfile:
    """Statistical summary of normal behavior for a node (host/user).

    The Attack Path Engine and Prediction Model can weight anomalous
    signals based on how far observed behavior deviates from this baseline.
    """

    node_id: str
    baseline_window_days: int
    typical_active_hours: tuple[int, ...]  # orn. (8,9,...,18)
    typical_peer_nodes: tuple[str, ...]
    confidence: float  # 0.0-1.0, based on the number of baseline days
    # Added for Phase B (LANL evaluation); see ADR 0015. Maximum number of
    # distinct targets in a time window (five minutes by default) considered
    # normal for this host, derived with Tukey's IQR method. None means there
    # is insufficient data; do not invent a value, as with typical_peer_nodes.
    typical_max_targets_per_window: float | None = None


# ---------------------------------------------------------------------------
# 5. Attack Path Engine output (DETERMINISTIC)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CandidatePath:
    """Candidate attack path produced by the Attack Path Engine that is
    structurally possible in the graph. It has no probability yet; the
    Prediction Model adds that information.

    The absence of a `probability` field is intentional; it enforces the
    deterministic/probabilistic separation at the type level.
    """

    path_nodes: tuple[str, ...]  # Ordered node sequence.
    plausible_techniques: tuple[str, ...]  # Possible MITRE techniques for each step.
    structural_reason: str  # e.g. "network_reachable + valid_credentials_observed"
    # Added in Phase 6 (see docs/adr/0008-candidate-path-hop-data.md). The
    # Prediction Model needs structured per-hop data to calculate probability;
    # free-form structural_reason text is unsuitable. Length: len(path_nodes) - 1.
    hop_relations: tuple[RelationType, ...] = field(default_factory=tuple)
    hop_weights: tuple[float, ...] = field(default_factory=tuple)
    # Added during Phase 6 implementation (ADR 0008 update): separate
    # technique IDs for each hop. plausible_techniques above combines all
    # hops, but a next-step prediction needs only the final hop's techniques.
    # Without this distinction, the first hop could be presented incorrectly
    # as the predicted next step.
    hop_technique_ids: tuple[tuple[str, ...], ...] = field(default_factory=tuple)


# ---------------------------------------------------------------------------
# 6. Prediction Model output (PROBABILISTIC)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TechniquePrediction:
    """Model-generated probability for a specific MITRE ATT&CK technique."""

    technique_id: str  # e.g. "T1078"
    technique_name: str  # e.g. "Valid Accounts"
    probability: float  # 0.0-1.0
    contributing_path: CandidatePath


@dataclass(frozen=True)
class PredictionResult:
    target_node: str
    predictions: tuple[TechniquePrediction, ...]  # Descending probability order.
    model_name: str  # Adapter that generated them, e.g. "random_forest_v1".
    generated_at: datetime


# ---------------------------------------------------------------------------
# 7. Risk Scoring output
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RiskScore:
    """Output of the probability multiplied by asset_criticality multiplied by technique_severity formula.

    The formula and its weights are intentionally kept in the
    risk_scoring infrastructure adapter, so an organization can change asset
    criticality weights without retraining the model (see ARCHITECTURE.md,
    "Risk Scoring and Prediction Model").
    """

    target_node: str
    technique_id: str
    probability: float
    asset_criticality: float
    technique_severity: float
    score: float  # Normalized final score from 0 to 100.
    # Added in Phase 7 (see docs/adr/0010-risk-score-baseline-confidence.md).
    # Not part of the main formula; it is separate context. None means no
    # baseline assessment was made for this node.
    baseline_confidence: float | None = field(default=None)


# ---------------------------------------------------------------------------
# 8. Recommendation Engine output
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Recommendation:
    technique_id: str
    mitigation_id: str | None  # MITRE ATT&CK mitigation ID, if available (e.g. "M1032").
    action: str
    rationale: str


# ---------------------------------------------------------------------------
# 9. Reporting output
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SentinelPathReport:
    """Final output from the pipeline. The FastAPI layer serializes this
    as JSON and/or an ATT&CK Navigator layer.
    """

    target_node: str
    risk_scores: tuple[RiskScore, ...]
    recommendations: tuple[Recommendation, ...]
    generated_at: datetime
    pipeline_version: str
