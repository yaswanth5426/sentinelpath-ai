# SentinelPath AI — Architecture

> This document is updated at the end of each phase. It explains why the
> project is structured as it is, without requiring readers to inspect the code.

## 1. Design Philosophy

SentinelPath AI combines **Hexagonal Architecture (Ports & Adapters)** with a
**pipeline data flow**:

- From the outside, the system runs as a pipeline: data passes through ordered
  stages from Collector to Reporting.
- Internally, each stage depends on an abstract **port** (a Python
  `typing.Protocol`) rather than a concrete implementation.

### Why this hybrid instead of a plain pipeline?

A tightly coupled sequence of scripts (`collector.py` → `graph.py` →
`predict.py`) makes a quick MVP, but creates two problems:

1. Replacing Random Forest with a GNN in Phase 6 would require changing the
   entire pipeline.
2. Unit tests become difficult because each module depends on the previous
   module's concrete output.

Ports & Adapters address both problems structurally. An implementation can
change without changing its consumers, as long as it still satisfies the port.

## 2. High-Level Data Flow

```
Data Sources (topology.json, Sysmon-like events, auth logs, historical paths)
    ↓
Collector — I/O and normalization; converts raw data to a standard format
    ↓ NormalizedEvent[]
Feature Extractor — derives domain signals (frequency, MITRE tags, off-hours rate)
    ↓ HostFeatureVector
Graph Builder — models structural relationships as typed host/user edges
    ↓ AttackGraphSnapshot
Baseline Behavior Engine — periodically updates node/edge confidence
    ↓ BaselineProfile
Attack Path Engine — deterministic graph reasoning; finds structurally possible paths
    ↓ CandidatePath[]
Prediction Model — probabilistic ranking of candidate paths
    ↓ PredictionResult
Risk Scoring — probability × asset_criticality × technique_severity
    ↓ RiskScore[]
Recommendation Engine — rule-based technique-to-MITRE mitigation mapping
    ↓ Recommendation[]
Reporting — JSON, ATT&CK Navigator layer, and FastAPI response
```

### Two different time loops

The two-way relationship between Graph Builder and Baseline Behavior Engine is
intentional. The system has two time loops:

- **Synchronous/request-driven:** A one-time flow from Collector through
  Reporting when a prediction is requested.
- **Asynchronous/batch:** Baselines are recomputed periodically as events
  accumulate. Otherwise, the definition of "normal" becomes stale over time
  (concept drift).

Mixing these loops in one module can cause performance problems, such as a
prediction request taking 40 seconds. Phase 5 (Baseline Behavior) implements
this separation.

## 3. Layer Responsibilities

### Collector and Feature Extraction

They change for different reasons. Collector changes when the input format
changes (for example, replacing Sysmon with Zeek logs). Feature Extraction
changes when domain logic changes (for example, adding a behavioral signal).
The practical Single Responsibility Principle test is: "For what reasons
would I change this file?" If there is more than one answer, split the file.

### Graph Builder: NetworkX

See [ADR 0001](docs/adr/0001-networkx-over-neo4j.md).

### Attack Path Engine and Prediction Model

This is the project's most important distinction. See [ADR
0002](docs/adr/0002-deterministic-vs-probabilistic-split.md).

### Risk Scoring and Prediction Model

The Prediction Model produces an objective statistic (probability). Risk
Scoring adds an organization-specific judgment (how critical is this host?).
Keeping them separate allows the risk formula to change without retraining the
model.

## 4. Internal Module Structure

```
<module_name>/
├── domain/
│   └── ports.py          ← abstract interface (Protocol)
├── application/
│   └── <use_case>.py     ← workflow; depends only on ports
└── infrastructure/
    └── <adapter>.py      ← concrete implementation(s)
```

**Why so many layers?** Model and adapter choices will evolve (for example,
Phase 6 compares multiple Prediction Models). Use-case code in `application/`
depends only on the Protocol in `domain/ports.py`; configuration or dependency
injection selects the concrete adapter. This also makes fake or mock adapters
easy to use in unit tests.

## 5. Shared Domain Models

Data contracts shared across layers are defined in
`src/sentinelpath/core/models.py`. This file provides one place to inspect the
inputs and outputs of every pipeline stage and is a good starting point for
reading the code.

## 6. Technology Choices

| Layer | Technology | Rationale |
|---|---|---|
| Graph | NetworkX | ADR 0001 |
| Config | pydantic-settings | Type-safe, fail-fast validation |
| Logging | structlog (JSON) | Traceable and ready for SIEM integration |
| API (Phase 2+) | FastAPI | Async support and automatic OpenAPI schema |
| Tests | pytest | Fits the Protocol-based architecture; fake adapters are easy |

## 7. Phase Map

See the [phase map in README.md](README.md#phase-map).

## 8. Architecture Decision Records (ADR)

- [ADR 0001 — NetworkX vs. Neo4j](docs/adr/0001-networkx-over-neo4j.md)
- [ADR 0002 — Deterministic and probabilistic split](docs/adr/0002-deterministic-vs-probabilistic-split.md)
- [ADR 0003 — Pure translation and framework I/O split](docs/adr/0003-pure-translation-vs-framework-io-split.md)
- [ADR 0004 — Explicit feature window](docs/adr/0004-explicit-feature-window.md)
- [ADR 0005 — Events parameter for graph builder](docs/adr/0005-graph-builder-events-parameter.md)
- [ADR 0006 — Baseline events and window](docs/adr/0006-baseline-events-and-window.md)
- [ADR 0007 — Graph edge technique IDs](docs/adr/0007-graph-edge-technique-ids.md)
- [ADR 0008 — Candidate path hop data](docs/adr/0008-candidate-path-hop-data.md)
- [ADR 0009 — MVP prediction model selection](docs/adr/0009-prediction-model-selection.md)
- [ADR 0010 — Baseline confidence context](docs/adr/0010-risk-score-baseline-confidence.md)
- [ADR 0011 — Dashboard technology](docs/adr/0011-dashboard-tech-stack.md)
- [ADR 0012 — Deployment stack](docs/adr/0012-deployment-tech-stack.md)

Add a new ADR to this list whenever an architectural decision is made.

## 9. Phase 2: Collector Implementation Pattern

The pattern established by `PcapFileCollector` should guide future
framework-dependent Collector adapters (such as a Sysmon or Zeek parser):

```
<adapter>.py             ← only file importing the external library (thin I/O)
<format>_record.py        ← framework-independent intermediate data type
<format>_translation.py   ← pure, testable conversion to NormalizedEvent
```

See [ADR 0003](docs/adr/0003-pure-translation-vs-framework-io-split.md) for
the rationale and guidance on when to use this pattern.
