"""prediction.domain.ports
=========================

This is the pipeline layer expected to change most often: phase 6 will
compare approaches such as Isolation Forest, Random Forest, XGBoost, GNN,
and Temporal Graph Network, as outlined in the system plan.

That is why this port exists. The use case in
`application/predict_next_step.py` (planned for phase 6) knows only this
Protocol. Regardless of the concrete model (RandomForestAdapter,
MarkovChainAdapter, GNNAdapter, etc.), the use-case code does not change.
Choosing a different model is a dependency-injection or configuration
decision.

This is the code-level expression of the separation between the Attack
Path Engine and Prediction Model (see ARCHITECTURE.md)."""

from __future__ import annotations

from typing import Protocol

from sentinelpath.core.models import CandidatePath, PredictionResult


class PredictionModelPort(Protocol):
    def predict(self, candidate_paths: list[CandidatePath]) -> PredictionResult:
        """Calculate a probability for each structurally possible candidate
        produced by the Attack Path Engine.

        This method cannot invent a technique outside `candidate_paths`; it
        only ranks and weights the supplied candidates. This constraint
        preserves explainability: every prediction has support in the graph.
        """
        ...

    def model_name(self) -> str:
        """Return the model identity for reporting and logging (e.g.
        `random_forest_v1` or `markov_chain_v1`). This tracks which model
        produced a prediction in RiskScore and Report outputs.
        """
        ...
