"""
logging_setup
=============

WHY structlog + JSON instead of human-readable standard logging?
----------------------------------------------------------------
SentinelPath AI should eventually be able to send its logs to another
SIEM/log collection system, consistent with the project's goal of producing
data that security tools can process automatically.

Structured JSON logging has practical benefits:
  1. Each log line can be sent directly to a collection system (ELK, Loki,
     Splunk) without parsing.
  2. `structlog.contextvars` can automatically attach context such as
     `request_id` to every log line during a request (e.g. one prediction).
     This is essential for tracing log lines across a distributed/async
     pipeline from Collector to Reporting.
  3. For readability during development, `log_format=console` selects
     human-readable colored output (see config/settings.py); use JSON in
     production and console output in development.
"""

from __future__ import annotations

import logging
import sys
from typing import Any

try:
    import structlog

    _STRUCTLOG_AVAILABLE = True
except ImportError:  # pragma: no cover - only when structlog is not installed
    _STRUCTLOG_AVAILABLE = False


class _FallbackBoundLogger:
    """Thin wrapper around stdlib `logging`, used when structlog is absent.

    WHY THIS FALLBACK?
    ------------------
    structlog is a core dependency in pyproject.toml, not optional, so it
    should always be present in a normal installation. However, a module
    that imports this one (e.g. pcap_adapter.py) should not fail at runtime
    solely because a logging dependency is missing. A missing logging
    helper should not block the main logic (such as reading a Scapy pcap).
    Until structlog is installed, this fallback preserves the same call
    signature with stdlib logging:
    `logger.info("event_name", key=value, ...)`.
    """

    def __init__(self, name: str) -> None:
        self._logger = logging.getLogger(name)

    def _log(self, level: int, event: str, **kwargs: Any) -> None:
        if kwargs:
            extra = " ".join(f"{k}={v!r}" for k, v in kwargs.items())
            self._logger.log(level, "%s %s", event, extra)
        else:
            self._logger.log(level, event)

    def debug(self, event: str, **kwargs: Any) -> None:
        self._log(logging.DEBUG, event, **kwargs)

    def info(self, event: str, **kwargs: Any) -> None:
        self._log(logging.INFO, event, **kwargs)

    def warning(self, event: str, **kwargs: Any) -> None:
        self._log(logging.WARNING, event, **kwargs)

    def error(self, event: str, **kwargs: Any) -> None:
        self._log(logging.ERROR, event, **kwargs)


def configure_logging() -> None:
    """Configure logging once at application startup, near the top of
    main.py or the API entry point.

    If structlog is unavailable, this function does nothing;
    get_logger() will use the stdlib fallback.
    """

    if not _STRUCTLOG_AVAILABLE:
        logging.basicConfig(level=logging.INFO, stream=sys.stdout)
        return

    from sentinelpath.config.settings import get_settings  # lazy: depends on pydantic-settings

    settings = get_settings()

    shared_processors: list = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
    ]

    if settings.log_format == "json":
        renderer = structlog.processors.JSONRenderer()
    else:
        renderer = structlog.dev.ConsoleRenderer()

    structlog.configure(
        processors=shared_processors + [renderer],
        wrapper_class=structlog.make_filtering_bound_logger(
            logging.getLevelNamesMapping().get(settings.log_level.upper(), logging.INFO)
        ),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(file=sys.stdout),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str) -> Any:
    """Get a module-level logger, for example:
        logger = get_logger(__name__)
        logger.info("attack_path_computed", target_node="host-42", hop_count=3)

    Note: `logger.info("message", key=value, ...)` follows structlog's
    "event + structured fields" idiom. Prefer separate fields over
    formatting a message with an f-string. This makes logs searchable and
    filterable later (e.g. all logs where hop_count > 3).

    If structlog is unavailable, return a stdlib fallback with the same
    call signature (see _FallbackBoundLogger).
    """

    if _STRUCTLOG_AVAILABLE:
        return structlog.get_logger(name)
    return _FallbackBoundLogger(name)
