# ADR 0012: Deployment Stack

**Status:** Accepted
**Context:** Containerized deployment and continuous integration

## Decision

Use a multi-stage Docker build based on `python:3.11-slim`, run the service as a
non-root user, provide a Docker Compose configuration, and use GitHub Actions
for CI.

## Rationale

The slim Debian-based image offers broad Python package compatibility without
the extra size of a full image. Multi-stage builds keep compilers and build
tools out of the runtime image. A non-root runtime user reduces privileges.
Docker Compose and CI provide repeatable local deployment and automated checks.

## Consequences

The runtime image is smaller and has a reduced attack surface. Docker-based
checks require a Docker daemon; environments without one cannot perform a
container build locally.

## Detailed Deployment Decisions

1. **Base image:** `python:3.11-slim` was selected over Alpine, where musl libc
   can prevent prebuilt scientific-package wheels from working and force slower,
   more complex source builds. The full Python image contains unnecessary
   system tools.
2. **Multi-stage build:** a `builder` stage installs compilers and dependencies;
   the final `runtime` stage copies only runtime requirements. Build tools such
   as gcc must not remain in the production image.
3. **Compose scope:** run only the `api` service. Although database packages are
   listed, persistence has not been implemented; Baseline Behavior is
   intentionally in-memory. A commented PostgreSQL service template is kept
   for future persistence work.
4. **CI platform:** GitHub Actions integrates directly with the planned GitHub
   repository and needs no separate CI account. Other CI platforms were not
   evaluated because there was no practical reason to switch.
5. **CI dependencies:** install `.[dev,api,network,ml]` and run the full test
   suite so optional Scapy/FastAPI/ML paths receive real execution on online
   runners. Omit `gnn` and PyTorch because no GNN exists yet and the dependency
   would needlessly lengthen CI.

The original offline sandbox lacked internet access and could not install
Scapy, Pydantic, FastAPI, or pytest, leaving several checks syntax-only. CI
completes that validation. Docker itself was not installed in that sandbox, so
a local image build/run could not be verified there; the Dockerfile and Compose
configuration received review only, and users must verify a real build where a
Docker daemon is available.
