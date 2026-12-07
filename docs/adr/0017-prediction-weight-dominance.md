# ADR 0017: Raw Edge-Weight Dominance in Prediction

**Status:** Partially implemented; full solution is designed but not implemented
**Context:** SentinelBench evaluation of `WeightedMarkovPredictionModel` on the real 24-hour C17693 LANL scenario

## Finding

The initial `weighted_markov_v1` result had an MRR of 0.005, below the random
baseline's 0.029. All ten known red-team targets ranked between 247 and 257 out
of 343 candidates. Their `authenticates_to` edges generally had weight 1, while
high-volume `observed_lateral_movement` candidates had weights such as 496,
354, and 67. Graph Builder uses the raw event count as edge weight, and the
Prediction Model multiplied by that value without a bound.

## Decision 1: Compress Weights with `log1p`

`WeightedMarkovPredictionModel.predict()` now applies `math.log1p(weight)`
before using an edge weight. This preserves the ordering of evidence while
limiting unbounded growth. The ratio between weights 1 and 496 fell from 744
to about 13. Existing tests did not depend on integer weights.

This change alone did not improve the known targets' ranks. The top 246
candidates were still dominated by lateral-movement edges, so the issue is a
systematic category imbalance rather than a single extreme value.

## Rejected Approach

Manually changing `RELATION_PRIORS` to improve this one scenario was rejected.
Tuning a constant to a known evaluation result would be parameter-tuning
leakage as described in `LEAKAGE_PREVENTION.md`.

## Designed Follow-Up: Local Markov Normalization

A proper transition probability should normalize each edge by the total
outgoing weight for its source node and relation type. For example, a weight of
496 among 1,000 lateral-movement edges represents 49.6%, while a weight of 1
among 10 authentication edges represents 10%. These comparable proportions
could replace raw edge counts.

This requires adding the relevant outgoing total to each hop in `CandidatePath`,
calculating it in Attack Path Engine, and using it in
`WeightedMarkovPredictionModel`. This work has not been implemented.

## Known Limitation

The C395 candidate appeared twice with identical probability and weight in
`weighted_markov_v1`. This possible duplicate requires separate investigation.

## Detailed Measurement and Follow-Up Plan

Every one of the 10 known red-team targets ranked 247th-257th among 343
candidates. Their `authenticates_to` edges usually had weight 1, while the
highest `observed_lateral_movement` weights included 496, 354, and 67. The
source is the raw event count (`weight = float(count)`) multiplied directly
into the prediction score without a bound. This real-data result confirms the
warning that connection frequency is not attack probability.

After `log1p`, the ratio between weight 1 and 496 fell from 744 to about 13,
but the target ranks did not change. Of the top 246 candidates, 64.6% were
`observed_lateral_movement`; even a moderate lateral-movement weight such as
38 still outweighed one authentication observation by about eight times after
compression. Thus the failure is systematic category imbalance, not one
extreme outlier. The existing 159 tests passed because none assumed integer
weights; the result still did not beat the random baseline.

Local transition normalization remains a design only, not implemented code.
It would divide each hop's weight by the total outgoing weight from that source
for that relation type, producing comparable 0-1 proportions (e.g. 496/1000 =
49.6% versus 1/10 = 10%). It requires a per-hop outgoing-total field in
`CandidatePath`, calculated by the Attack Path Engine as an additional step,
and consumption of that field by `WeightedMarkovPredictionModel`.

One C395 candidate appeared twice with identical weight and probability in
`weighted_markov_v1`; this suspected duplicate is a separate investigation and
is not addressed by this ADR.
