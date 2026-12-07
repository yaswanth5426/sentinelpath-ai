# ADR 0006: Compute Baselines from Raw Events and an Explicit Window

**Status:** Accepted
**Date:** Phase 5
**Context:** `baseline_behavior/domain/ports.py`

## Decision

Change `BaselineBehaviorPort.recompute()` to accept raw `NormalizedEvent`
values and explicit `window_start` and `window_end` values, instead of an
`AttackGraphSnapshot`.

## Rationale

Baseline calculations need event timestamps. Graph edges contain only source,
target, relation, and weight, so they cannot provide typical active hours or
preserve the day boundaries needed to distinguish a recurring connection from
a one-time event. Explicit window boundaries also make confidence calculations
clear and consistent with ADR 0004.

## Consequences

Baseline Behavior and Feature Extraction now use the same raw event source and
explicit time-window pattern. Recompute may receive a large multi-day event
list; the current implementation uses standard-library collections, but large
deployments may need performance review.

## General Lesson

Aggregated types such as `HostFeatureVector` and `AttackGraphSnapshot` can lose
the detail needed by later stages. When designing a port, verify that its input
still contains the required information.

## Signature History and Detailed Rationale

The Phase 1 signature accepted an `AttackGraphSnapshot`; the implemented
signature accepts raw events and explicit boundaries:

```python
def recompute(
    self, events: list[NormalizedEvent],
    window_start: datetime, window_end: datetime,
) -> list[BaselineProfile]: ...
```

This is the third example of a speculative port proving incomplete during
implementation (see ADRs 0004 and 0005). There are two separate information
needs. First, `typical_active_hours` requires event timestamps; `GraphEdge`
contains no timestamps. Second, a typical peer means recurrence across
multiple days. One `AttackGraphSnapshot` represents one aggregation window
and cannot distinguish a peer contacted every day from one contacted once;
`NormalizedEvent.timestamp` preserves the day boundaries.

Explicit boundaries, rather than a `window_days` integer, follow ADR 0004 and
make the requested confidence period unambiguous. The trade-off is that
`recompute()` may receive a large multi-day event list (for example, 14 days
of raw events). The MVP uses standard-library `Counter` and sets; performance
should be revisited for larger deployments.

The general lesson across ADRs 0004-0006 is that aggregate types such as
`HostFeatureVector` and `AttackGraphSnapshot` can discard granularity needed
by later stages. For every new port, verify explicitly that its input still
contains the required information and that it was not lost in an earlier
aggregation.
