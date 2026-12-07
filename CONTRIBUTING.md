# Contributing

SentinelPath AI is an open-source research platform. Before contributing:

1. **Read the architecture decisions.** Many "why is it built this way?"
   questions are answered in [ARCHITECTURE.md](ARCHITECTURE.md) and the
   [`docs/adr/`](docs/adr/) directory.
2. **Follow the development approach.** For each new feature or module,
   analyze the problem, compare alternatives, explain the selected approach,
   and add unit tests. See section 1 of ARCHITECTURE.md.
3. **Add an ADR when changing port contracts** (`domain/ports.py`). Port
   revisions are common in this project (see ADRs 0004–0010); record the
   rationale for each change.

## Local Development Setup

```bash
git clone <repo-url>
cd sentinelpath-ai
pip install -e ".[dev,api,network,ml]"
pytest -v
ruff check src tests
mypy src
node tests/dashboard/test_app_pure_functions.js
```

## Pull Request Checklist

- [ ] All tests pass with `pytest`
- [ ] `ruff check` passes
- [ ] An ADR is added if a port contract changes (`docs/adr/NNNN-short-title.md`)
- [ ] The phase map or usage section in README.md is updated when needed
- [ ] CI is green (`.github/workflows/ci.yml`)

## Run with Docker

```bash
docker compose up --build
# http://localhost:8000/dashboard/
```

## Questions

If you are unsure about an architectural decision, check `docs/adr/` first; a
similar decision may already have been made and documented.
