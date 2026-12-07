"""
api.main
========

FastAPI application — intentionally a thin layer. All business logic lives in
`orchestration.pipeline_orchestrator.PipelineOrchestrator` (see ADR 0011). This
module only converts HTTP requests/responses to and from domain types.

RUN:
    pip install -e ".[api]"
    uvicorn sentinelpath.api.main:app --reload

Then open:
    http://localhost:8000/docs        -> automatic OpenAPI documentation
    http://localhost:8000/dashboard/  -> static dashboard

Note: This module could not be run in the original development environment
because Pydantic/FastAPI were unavailable and network access was disabled.
Syntax was checked with `python -m py_compile`; PipelineOrchestrator business
logic is tested separately (see tests/test_pipeline_orchestrator.py).
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles

from sentinelpath.api.schemas import (
    HealthResponse,
    PredictRequest,
    RecommendationResponse,
    ReportResponse,
    RiskScoreResponse,
)
from sentinelpath.core.models import EventSource, NormalizedEvent
from sentinelpath.orchestration.pipeline_orchestrator import PipelineConfig, PipelineOrchestrator

app = FastAPI(
    title="SentinelPath AI",
    description="Predict the attack before it happens.",
    version="0.1.0",
)

# Keep static/dashboard inside the `src/sentinelpath/` package, not at the
# repository root. Paths behave differently for editable development installs
# and regular production installs. Package-relative paths work in both, while
# repository-relative paths fail in `site-packages`. This issue was found while
# designing the Phase 10 Docker image (see ADR 0012).
#
# As an additional guarantee, the `SENTINELPATH_STATIC_DIR` environment
# variable overrides the package-relative path. Docker can therefore control
# the static-file location explicitly without relying on wheel contents (this
# behavior could not be tested in the original environment because hatchling
# was unavailable; see Dockerfile).
_static_dir_override = os.environ.get("SENTINELPATH_STATIC_DIR")
_STATIC_DASHBOARD_DIR = (
    Path(_static_dir_override)
    if _static_dir_override
    else Path(__file__).resolve().parent.parent / "static" / "dashboard"
)
if _STATIC_DASHBOARD_DIR.exists():
    app.mount(
        "/dashboard",
        StaticFiles(directory=str(_STATIC_DASHBOARD_DIR), html=True),
        name="dashboard",
    )


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok")


@app.post("/api/v1/predict", response_model=ReportResponse)
def predict(request: PredictRequest) -> ReportResponse:
    """Run the Phase 3–8 pipeline and return a SentinelPathReport.

    Business logic lives in PipelineOrchestrator; this function only converts
    between Pydantic and domain types.
    """

    try:
        events = [_to_domain_event(e) for e in request.events]
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    orchestrator = PipelineOrchestrator(
        PipelineConfig(
            asset_criticality_map=request.asset_criticality_map,
            max_hops=request.max_hops,
        )
    )

    report = orchestrator.run(
        events=events,
        known_hosts=request.known_hosts,
        start_node=request.start_node,
        feature_window_start=request.feature_window_start,
        feature_window_end=request.feature_window_end,
        baseline_window_start=request.baseline_window_start,
        baseline_window_end=request.baseline_window_end,
    )

    return ReportResponse(
        target_node=report.target_node,
        risk_scores=[
            RiskScoreResponse(
                target_node=rs.target_node,
                technique_id=rs.technique_id,
                probability=rs.probability,
                asset_criticality=rs.asset_criticality,
                technique_severity=rs.technique_severity,
                score=rs.score,
                baseline_confidence=rs.baseline_confidence,
            )
            for rs in report.risk_scores
        ],
        recommendations=[
            RecommendationResponse(
                technique_id=r.technique_id,
                mitigation_id=r.mitigation_id,
                action=r.action,
                rationale=r.rationale,
            )
            for r in report.recommendations
        ],
        generated_at=report.generated_at,
        pipeline_version=report.pipeline_version,
    )


def _to_domain_event(event_request) -> NormalizedEvent:  # type: ignore[no-untyped-def]
    """NormalizedEventRequest (Pydantic) -> NormalizedEvent (domain dataclass).

    The `source` field arrives as a string because HTTP JSON has no enum type;
    convert it to `core.models.EventSource` here. Return an explicit 422 error
    for unknown values instead of silently falling back to an incorrect default.
    """

    try:
        source = EventSource(event_request.source)
    except ValueError as exc:
        raise ValueError(
            f"Invalid source value: {event_request.source!r}. "
            f"Valid values: {[e.value for e in EventSource]}"
        ) from exc

    return NormalizedEvent(
        event_id=event_request.event_id,
        timestamp=event_request.timestamp,
        source=source,
        source_host=event_request.source_host,
        target_host=event_request.target_host,
        user=event_request.user,
        raw_action=event_request.raw_action,
        mitre_technique_id=event_request.mitre_technique_id,
        metadata=event_request.metadata,
    )
