"""
api.schemas
=============

Pydantic request/response schemas for FastAPI. This module intentionally
does not expose the domain dataclasses in `core.models` directly through the
API. Separate Pydantic models keep the pipeline's internal domain
representation independent of the HTTP/JSON contract (see the module-level
documentation in core/models.py). API schema changes, such as renaming a
field, do not require changes to `core.models`.

Note: This module requires the `api` extra from pyproject.toml. Pydantic was
unavailable in the original environment, so runtime validation could not be
performed there; see ADR 0011.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class NormalizedEventRequest(BaseModel):
    """HTTP contract corresponding to core.models.NormalizedEvent."""

    event_id: str
    timestamp: datetime
    source: str = Field(description="network | endpoint | auth | historical")
    source_host: str
    target_host: str | None = None
    user: str | None = None
    raw_action: str
    mitre_technique_id: str | None = None
    metadata: dict[str, str] = Field(default_factory=dict)


class PredictRequest(BaseModel):
    """Request body for POST /api/v1/predict."""

    events: list[NormalizedEventRequest] = Field(max_length=1000)
    known_hosts: list[str] = Field(
        max_length=200,
        description="All host IDs to extract feature vectors for and include "
        "as graph nodes (see ADR 0005).",
    )
    start_node: str = Field(description="Compromised host to analyze.")
    feature_window_start: datetime
    feature_window_end: datetime
    baseline_window_start: datetime
    baseline_window_end: datetime
    asset_criticality_map: dict[str, float] = Field(default_factory=dict)
    max_hops: int = Field(default=4, ge=1, le=10)


class RiskScoreResponse(BaseModel):
    target_node: str
    technique_id: str
    probability: float
    asset_criticality: float
    technique_severity: float
    score: float
    baseline_confidence: float | None = None


class RecommendationResponse(BaseModel):
    technique_id: str
    mitigation_id: str | None
    action: str
    rationale: str


class ReportResponse(BaseModel):
    """HTTP response representation of SentinelPathReport."""

    target_node: str
    risk_scores: list[RiskScoreResponse]
    recommendations: list[RecommendationResponse]
    generated_at: datetime
    pipeline_version: str


class HealthResponse(BaseModel):
    status: str = "ok"
