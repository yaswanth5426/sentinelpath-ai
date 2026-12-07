# ADR 0010: Keep Baseline Confidence as Separate Risk Context

**Status:** Accepted
**Context:** Risk score interpretation when baseline data is limited

## Decision

Add `baseline_confidence` to `RiskScore` as a separate context field. Do not
include it in the main risk-score formula.

## Rationale

There is no universally correct rule for whether low baseline confidence should
raise or lower a risk score. Changing the score would make the result depend on
an uncertain policy choice. Keeping confidence visible lets analysts interpret
the score alongside how much baseline data supports it.

The risk-score calculation remains backward compatible. The field reports
confidence without silently changing the meaning of the score.

## Signature and Policy History

The Phase 1 `score()` accepted only `PredictionResult`. Phase 7 adds an
optional `baseline_profiles` argument and `baseline_confidence` to `RiskScore`:

```python
def score(
    self, prediction: PredictionResult,
    baseline_profiles: list[BaselineProfile] | None = None,
) -> list[RiskScore]: ...
```

A Phase 6 demo had described risk as probability ? confidence ? criticality,
but the original `RiskScore` had no confidence field. The unresolved policy
question is whether low confidence should raise the score (uncertainty calls
for caution) or lower it (the claim is less reliable). There is no universal
answer, and selecting a multiplier without labeled feedback would be
arbitrary. Reporting can show, for example, a score of 75 alongside a 7%
baseline confidence from one observed day, leaving the final interpretation
to the analyst.

The formula itself remains unchanged and backward compatible. If callers omit
`baseline_profiles`, the field remains `None`; missing evidence is explicit
rather than being represented by a potentially misleading 0.0.
