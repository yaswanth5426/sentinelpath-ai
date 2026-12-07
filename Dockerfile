# syntax=docker/dockerfile:1
#
# Multi-stage build (see ADR 0012, item 2): the `builder` stage contains build
# tools, while the final `runtime` stage contains only runtime files. Reducing
# the attack surface of a security tool's own image is also consistent with
# its purpose.

# ---------------------------------------------------------------------------
# Stage 1: builder
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS builder

# Some versions of scientific packages such as networkx/pandas/numpy may need
# C extensions compiled, so the builder stage includes gcc (the runtime stage
# does not; see below).
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy dependency definitions first. Docker's layer cache avoids reinstalling
# dependencies when source code changes; reinstall only when pyproject.toml changes.
COPY pyproject.toml README.md ./
COPY src ./src

# Install in a virtual environment and include the API extras (FastAPI +
# uvicorn). The network/ml/gnn extras are intentionally excluded: this service
# only serves the HTTP API; pcap parsing and model comparison are outside this
# container's responsibility (see ARCHITECTURE.md).
#
# Use a regular install, not `-e` (editable). An editable install points to
# the source path (currently /build/src), which is invalid after this virtual
# environment is copied to the runtime stage. A regular install copies the
# package into site-packages and is independent of its build path (see ADR 0012).
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir ".[api]"

# ---------------------------------------------------------------------------
# Stage 2: runtime (final image)
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS runtime

# Security: create a non-root user and run the application as that user. A
# security tool's container should not run as root.
RUN groupadd --system sentinelpath && \
    useradd --system --gid sentinelpath --create-home sentinelpath

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /app

# Copy dashboard files explicitly and set their location through an environment
# variable. This does not depend on whether the wheel includes them (see the
# SENTINELPATH_STATIC_DIR comment in api/main.py). Wheel packaging could not be
# tested in the original environment because hatchling was unavailable, so the
# Docker image guarantees the location explicitly.
COPY src/sentinelpath/static/dashboard ./static/dashboard
ENV SENTINELPATH_STATIC_DIR=/app/static/dashboard

RUN chown -R sentinelpath:sentinelpath /app
USER sentinelpath

EXPOSE 8000

# HEALTHCHECK: Uses the GET /health endpoint.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "sentinelpath.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
