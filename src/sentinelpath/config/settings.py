"""
config.settings
================

WHY pydantic-settings INSTEAD OF DIRECT os.environ ACCESS?
----------------------------------------------------------------
Using `os.environ.get("SOME_VAR")` directly causes two problems:

  1. No type safety: a value such as `MAX_HOPS` always arrives as a string.
     Forgetting to convert it to an int causes a runtime error, possibly in
     the middle of the pipeline.
  2. No validation: an invalid or missing config value fails only after the
     application starts and reaches the relevant code path.

With pydantic-settings, all configuration is typed and validated once at
application startup. This applies the "fail fast" principle: a security tool
silently operating with incorrect configuration is more dangerous than one
that fails to start.

This file began as a Phase 1 scaffold. Each phase adds its configuration
fields here (for example, NETWORKX_MAX_NODES in Phase 4 and
PREDICTION_MODEL_NAME in Phase 6).
"""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Type-safe application configuration loaded from environment
    variables (.env or system environment).
    """

    model_config = SettingsConfigDict(
        env_prefix="SENTINELPATH_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- General ---
    environment: str = Field(
        default="development",
        description="development | staging | production",
    )
    log_level: str = Field(default="INFO")
    log_format: str = Field(
        default="json",
        description=(
            "'json' (structlog, machine-readable) or "
            "'console' (human-readable, for development)"
        ),
    )

    # --- Database (preparation for Phase 2+) ---
    database_url: str = Field(
        default="sqlite:///./sentinelpath.db",
        description="MVP: SQLite. The same field can be used to switch to PostgreSQL later.",
    )

    # --- Attack Path Engine (preparation for Phase 6) ---
    attack_path_max_hops: int = Field(
        default=4,
        ge=1,
        le=10,
        description="Maximum number of hops allowed during graph traversal.",
    )

    # --- Feature Extraction (Phase 3) ---
    business_hours_start: int = Field(
        default=8,
        ge=0,
        le=23,
        description=(
            "UTC hour when business hours begin (0–23). Activity outside this "
            "range is considered off-hours. In the MVP, all event timestamps "
            "are assumed to be UTC; host-specific timezone mapping is planned "
            "for Phase 5+."
        ),
    )
    business_hours_end: int = Field(
        default=18,
        ge=0,
        le=23,
        description="UTC hour when business hours end (0–23, exclusive).",
    )

    # --- Baseline Behavior (Phase 5) ---
    baseline_hour_frequency_threshold: float = Field(
        default=0.05,
        ge=0.0,
        le=1.0,
        description=(
            "Minimum relative frequency for an hour to count as a host's "
            "typical active hour, measured across all host events (for example, "
            "0.05 means at least 5% of events occurred during that hour)."
        ),
    )
    baseline_peer_day_fraction_threshold: float = Field(
        default=0.2,
        ge=0.0,
        le=1.0,
        description=(
            "Minimum fraction of observed days on which a peer node must "
            "appear to count as a typical peer (for example, 0.2 means it must "
            "be contacted on at least 20% of observed days). This distinguishes "
            "one-time connections from recurring ones."
        ),
    )

    # --- Risk Scoring (Phase 7) ---
    default_asset_criticality: float = Field(
        default=0.5,
        ge=0.0,
        le=1.0,
        description=(
            "Default criticality for a host not listed in the criticality "
            "configuration. A neutral, medium value is used: a very low "
            "default can hide real risk, while a very high one can cause alert "
            "fatigue. Organizations should provide their own asset inventory; "
            "this value means 'unknown', not 'verified low risk'."
        ),
    )
    default_technique_severity: float = Field(
        default=0.5,
        ge=0.0,
        le=1.0,
        description=(
            "Default severity for a MITRE technique not listed in the "
            "TECHNIQUE_SEVERITY table."
        ),
    )


def get_settings() -> Settings:
    """Load settings. Keeping this in a separate function allows the
    FastAPI dependency-injection system (`Depends(get_settings)`) to override
    settings easily during tests (see Phase 2+ tests).
    """

    return Settings()
