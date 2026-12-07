# ADR 0004: Add an Explicit Time Window to Feature Extraction

**Status:** Accepted
**Date:** Phase 3
**Context:** `feature_extraction/domain/ports.py`

## Decision

Add required `window_start` and `window_end` datetime arguments to
`FeatureExtractorPort.extract(host_id, events, window_start, window_end)`.

## Rationale

`HostFeatureVector` requires window boundaries. Deriving them from event
timestamps leaves the window undefined when a host has no events. That is a
meaningful case: Baseline Behavior may need to detect a host that is unusually
inactive. Passing the window explicitly removes this ambiguity and makes the
request independent of the event list.

## Consequences

The extractor can return zero or neutral features for an empty event list
without raising an error. Callers must explicitly choose the window, avoiding
hidden assumptions. This is a documented revision to an initially speculative
port, based on implementation experience.

## Signature History

The Phase 1 speculative signature accepted only `host_id` and `events`. The
implemented signature is:

```python
def extract(
    self, host_id: str, events: list[NormalizedEvent],
    window_start: datetime, window_end: datetime,
) -> HostFeatureVector: ...
```

`window_start` and `window_end` are required, not optional. Without them, an
empty event list has no timestamps from which to derive the requested window.
An inactive host can itself be an anomaly (for example, unexpectedly dormant
and then active), so the empty-list case is meaningful to Baseline Behavior.

This is a deliberate port revision, not a silent change: ports are hypotheses
that must be checked against real implementations. When implementation shows
a required input is missing, record the justified change in an ADR.
