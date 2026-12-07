# ADR 0016: Performance Findings at Real Data Scale

**Status:** Accepted
**Context:** First full LANL pipeline run from Collector through Dashboard

## Finding 1: Memory Use

Loading a 30-day authentication window exceeded available memory: after reading
about 1.6% of the file (18 million lines), memory usage reached 98%. The
collectors accumulate events in a Python list. The evaluation window was
reduced to 24 hours, and streaming or generator-based collection remains future
work.

## Finding 2: Candidate Path Explosion

On a dense real graph, `nx.all_simple_paths(max_hops=4)` produced 2,292,558
risk scores and a 600 MB result. Reducing `max_hops` to 2 yielded 257 scores
and a 69 KB result without changing Attack Path Engine logic. Callers should
choose a suitable configuration for dense networks; a candidate limit may be
needed for larger graphs.

## Finding 3: Dashboard Rendering

Rendering 257 nodes with `vis-network` physics enabled caused a visible delay
because the layout simulation compares node pairs. The dashboard now uses a
deterministic hierarchical layout. For readability, the graph shows the 15
highest-scoring results while the risk table retains all results.

## End-to-End Result

After these adjustments, the pipeline ran successfully on real LANL data for
C17693. The highest-risk target was C395, with T1021.002 (SMB) and T1021.003
(DCOM), and four mitigation outcomes. The baseline confidence of 1.0 reflects
complete observation of the single 24-hour window; it must not be confused with
a multi-week calibration period.

## Known Limitation

The current in-memory `collect()` design cannot support the original 30-day,
749-event evaluation at full scale. A streaming redesign is required.

## Detailed Measurements

The 30-day authentication load reached 98% memory usage after only 1.6% of the
file (18 million lines), because `collect()` accumulates all events in one
Python list. This is not sustainable for millions of objects; the evaluation
was reduced to 24 hours pending streaming/generator-based collection.

For the 24-hour C17693 run (about 10 million events),
`nx.all_simple_paths(max_hops=4)` produced 2,292,558 risk scores and an output
of roughly 600 MB. With `max_hops=2`, the same pipeline produced 257 scores
(69 KB) without changing Attack Path Engine code. Dense graphs may still
require a hard candidate-path cap; the caller currently chooses the hop limit.

The original `vis-network` physics layout compared node pairs (O(n?)); it
visibly stalled at 257 results despite working for the five-node synthetic
demo. A deterministic left-to-right hierarchical layout matches the graph's
central-source/fanning-targets shape and avoids that simulation. Showing only
the top 15 in the graph is a readability decision; the risk table still lists
all 257.

The successful real-data run ranked C395 highest with T1021.002 (SMB) and
T1021.003 (DCOM), at 25% relative probability, and returned four mitigation
outcomes (M1030, M1042, M1032, and an explicit no-known-mitigation result).
Baseline confidence 1.0 means the one 24-hour window was fully observed; it is
not a multi-week calibration period. The result is useful but remains a
short-window validation.
