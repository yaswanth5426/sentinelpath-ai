# ADR 0011: Dashboard Technology

**Status:** Accepted
**Context:** Providing a visual interface for the API

## Decision

Use FastAPI to serve a static HTML/CSS/JavaScript dashboard. Keep pure
JavaScript functions independent of DOM and network I/O so they can be tested
under Node.js.

## Rationale

The dashboard is a thin presentation layer for the existing pipeline and does
not need a frontend framework or a separate build system. Static assets served
by FastAPI keep deployment simple and work with the project's framework
independence principles. Pure functions remain testable without a browser.

## Consequences

Node.js tests cover pure dashboard logic. Browser-only rendering and actual HTTP
behavior require an environment with a browser and the running API; they are
not covered by those pure-function tests.

## API Boundary and Validation History

The pipeline work is kept in a pure-Python `PipelineOrchestrator`, independent
of web frameworks. The FastAPI `api/main.py` layer performs only HTTP
request/response conversion and calls the orchestrator. This applies ADR 0003's
separation of framework I/O from pure logic at a web-framework boundary. It
also permits CLI or Slack-bot callers and lets the orchestrator be fully tested
without FastAPI.

At the time the API was first written, FastAPI/Pydantic were unavailable in
the offline development sandbox, so the HTTP layer could only be syntax-checked;
API behavior required `pip install -e ".[api]"` in an environment with the
extras. That limitation was later superseded: the dashboard was tested
end-to-end in a real browser on 2026-09-08, and the risk table, recommendations,
and vis-network graph rendered correctly. The earlier note is retained here
as historical context, not as the current validation status.
