# ADR 0001: NetworkX for the Graph Layer

**Status:** Accepted
**Date:** Phase 1
**Context:** Graph Builder layer (see ARCHITECTURE.md)

## Decision

Use NetworkX, an in-memory Python graph library, to represent attack graphs
through the MVP and planned phases up to Phase 8. Do not use a dedicated graph
database such as Neo4j at this stage.

## Rationale

| Criterion | NetworkX | Neo4j |
|---|---|---|
| Setup | Simple pip install | Separate service/container |
| MVP scale (hundreds of hosts) | Sufficient | Unnecessary overhead |
| Persistence | Must be implemented | Built in |
| Concurrent writes | Limited | Strong |
| Python algorithms | Native algorithms available | Requires Cypher queries |
| Scale (100k+ nodes) | Performance may degrade | Strong |

The largest current risk is whether deterministic graph reasoning and
probabilistic prediction are separated correctly, not database scalability.
Adding Neo4j now would be premature optimization and slow development.

## Consequences

- **Benefits:** Fast iteration, no external service, and ready-made NetworkX
  algorithms (such as `shortest_path`, `all_simple_paths`, and
  `betweenness_centrality`) simplify the Attack Path Engine.
- **Costs:** Graph persistence must be implemented separately. Phase 4 will
  consider periodic serialization to SQLite.
- **Risks:** Performance may degrade above roughly 50k–100k nodes or edges.
  Reassess during deployment planning.

## Revisit This Decision If

Reconsider if a graph needs more than 50,000 nodes, concurrent writers are
required, or graph query latency begins to violate the API's service-level
requirements. The Hexagonal Architecture allows a Neo4j adapter to replace the
infrastructure implementation without changing the contract in
`graph_builder/domain/ports.py`.

## Additional Decision Context

NetworkX requires only a pip installation and offers Python-native algorithms,
including `shortest_path`, `all_simple_paths`, and
`betweenness_centrality`. Neo4j would require a separate service/container and
Cypher queries. Persistence is the main capability NetworkX lacks; it must be
implemented explicitly. The possible Phase 4 approach was periodic pickle/JSON
serialization with SQLite. The original reassessment horizon was Phases 9-10.

The 50,000-node trigger is an operational threshold, not a claim that all
larger graphs fail. Reassess as well if concurrent collectors need to write to
one graph or graph-query latency breaches the API service-level objective.
