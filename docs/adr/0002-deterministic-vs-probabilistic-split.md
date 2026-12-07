# ADR 0002: Separate Deterministic Path Discovery from Probabilistic Prediction

**Status:** Accepted
**Date:** Phase 1
**Context:** Pipeline architecture (see ARCHITECTURE.md)

## Decision

Split attack-path prediction into two independent layers:

1. **Attack Path Engine:** Uses graph algorithms (BFS/DFS, shortest path,
   reachability) to produce structurally possible `CandidatePath` values from
   an `AttackGraphSnapshot`. It does not produce probabilities or scores and
   does not import ML or statistics libraries.
2. **Prediction Model:** Statistically ranks candidates produced by the Attack
   Path Engine. It cannot invent techniques or paths; it only ranks or weights
   the supplied candidates.

## Rationale

Combining both tasks in a black-box model makes it difficult for SOC analysts
to understand why a prediction was made. The split makes the explanation
auditable: the Attack Path Engine shows which graph paths were structurally
possible, and the Prediction Model explains which candidate it ranked higher.
For a MITRE ATT&CK-based system, this traceability is a central research and
practical benefit.

## Consequences

- **Benefits:** Each prediction has an inspectable graph basis. The model can
  change (for example, Random Forest to GNN) without changing path discovery,
  and each layer can be tested independently.
- **Costs:** The Prediction Model cannot propose a path the graph engine
  considers impossible. If that path was observed, the issue is likely stale
  or incomplete graph data; the model must not silently compensate for it.

## Enforcing the Boundary in Code

`core.models.CandidatePath` intentionally has no `probability` field. The type
system therefore helps prevent probability calculations in the deterministic
Attack Path Engine.

## Additional Rationale and Testing Consequences

Many AI-based attack prediction projects combine graph traversal and ranking
in one black box, making it difficult for a SOC analyst to answer why a
prediction was made. This split exposes two inspectable answers: which paths
and edge types were structurally possible, and which candidate the model
selected with what probability distribution. This traceability is a major
academic and practical contribution of a MITRE ATT&CK-based system.

The layers can be tested independently: deterministic path discovery with
fixed input/output cases, and probabilistic ranking with statistical property
tests. Replacing Random Forest with a GNN must not require changes to the
Attack Path Engine. Conversely, if a path was observed but is structurally
impossible in the graph, the graph may be stale or incomplete; the prediction
model must not silently compensate for graph-quality problems.
