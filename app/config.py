"""Application configuration loaded from environment variables (.env).

Every value has a safe default so the platform runs with ZERO configuration:
no API keys, no cloud services, no paid access. The optional LLM provider is
configured entirely through the environment (see .env.example); when it is
empty the system runs fully offline with the rule-based fallback.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All runtime settings. Environment variable names equal the field
    names (case-insensitive), e.g. LLM_API_KEY or UPLOAD_MAX_SIZE_MB."""

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # ── Optional LLM provider (empty = rule-based fallback, fully functional) ──
    llm_provider: str = ""            # "" | "openai-compatible"
    llm_base_url: str = ""            # e.g. https://api.example.com/v1
    llm_api_key: str = ""             # loaded from .env / environment, NEVER hardcoded
    llm_model: str = "gpt-4o-mini"    # any model name your endpoint serves
    llm_timeout_seconds: float = 30.0

    # ── Upload safety ──
    upload_max_size_mb: int = 20
    upload_allowed_extensions: str = ".csv,.json,.txt,.log"

    # ── Paths (relative to the project root by default) ──
    data_dir: Path = Path("data")
    rules_file: Path = Path("config/detection_rules.yaml")

    # ── Processing ──
    pandas_chunksize: int = 5000
    max_incident_investigations: int = 20

    # ── Derived paths ──
    @property
    def db_path(self) -> Path:
        return self.data_dir / "soc_ai.db"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def allowed_extensions(self) -> tuple[str, ...]:
        return tuple(
            x.strip().lower()
            for x in self.upload_allowed_extensions.split(",")
            if x.strip()
        )

    def ensure_dirs(self) -> None:
        """Create the runtime directories if they do not exist."""
        for p in (self.data_dir, self.uploads_dir, self.reports_dir):
            p.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    """Cached settings accessor. Tests call get_settings.cache_clear() after
    changing environment variables."""
    return Settings()
