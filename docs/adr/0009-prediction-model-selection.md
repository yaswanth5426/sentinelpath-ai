# ADR 0009: Select a Prediction Model for the MVP

**Status:** Accepted
**Context:** Prediction Model implementation and lack of representative labeled training data

## Decision

Use a weighted Markov transition model for the MVP. Do not train Random
Forest, XGBoost, GNN, temporal GNN, LSTM, Transformer, or Isolation Forest
models at this stage.

## Rationale

The project does not yet have enough representative labeled data or an
evaluation framework to train and validate supervised or representation-learning
models responsibly. Isolation Forest detects anomalies but does not directly
model ordered attack-path transitions. A weighted Markov model estimates
probabilities from observed graph edges, requires no training data, and fits the
current problem.

## Future Reassessment

When labeled feedback and a sound evaluation framework become available, a SOC
deployment can compare trained models against the current baseline. Any model
change must retain the separation between deterministic path discovery and
probabilistic ranking (ADR 0002).

## Additional Rationale and Reassessment Criteria

The alternatives considered and rejected for the MVP were Isolation Forest,
Random Forest, XGBoost, GNN, Temporal GNN, LSTM, and Transformer. With the
exception of Isolation Forest, which was rejected because anomaly detection
does not answer the ordered-transition question, these approaches need labeled
historical examples showing which technique actually followed a partial chain.
The new project has no such dataset. Graph edge counts already provide an
empirical frequency estimate, so a frequency-based Markov model is a standard,
interpretable choice without additional labels.

This is not merely a shortcut. Each prediction can be explained in terms of
observed path frequency and relation type; computation is O(number of
candidates), with no GPU, training time, or hyperparameter tuning. It also
matches the common cold-start practice of using a frequency baseline until
enough data accumulates.

Reassess when a SOC feedback interface has collected at least several hundred
validated examples, when graph scale reaches hundreds or thousands of nodes
and graph embeddings may help, or when temporal changes (such as techniques
becoming more frequent over six months) become important. Record any model
replacement in a new ADR. `PredictionModelPort` makes swapping the adapter
possible without changing the use-case layer.
