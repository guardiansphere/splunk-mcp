"""Configuration loading and validation for splunk-mcp."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

MAX_RESULTS_HARD_CAP = 1000


def _parse_bool(raw: str | None, default: bool = True) -> bool:
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def _parse_positive_float(raw: str | None, name: str, default: float) -> float:
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive number, got {raw!r}.") from exc
    if value <= 0:
        raise ValueError(f"{name} must be > 0, got {value}.")
    return value


def _parse_positive_int(raw: str | None, name: str, default: int) -> int:
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}.") from exc
    if value <= 0:
        raise ValueError(f"{name} must be > 0, got {value}.")
    return value


@dataclass
class SplunkConfig:
    """Validated runtime configuration for SplunkClient and the MCP server."""

    url: str
    token: str = field(default="", repr=False)
    username: str = ""
    password: str = field(default="", repr=False)
    verify_ssl: bool | str = True
    timeout_seconds: float = 60.0
    max_results: int = 100
    metadata_ttl_seconds: int = 300
    allow_unsafe_spl: bool = False
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        self.url = self.url.strip().rstrip("/")
        if not self.url:
            raise ValueError("SPLUNK_URL is required (e.g., https://splunk.example.com:8089).")
        if not (self.url.startswith("https://") or self.url.startswith("http://")):
            raise ValueError(f"SPLUNK_URL must start with http:// or https://, got {self.url!r}.")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0.")
        if self.max_results <= 0:
            raise ValueError("max_results must be > 0.")
        if self.max_results > MAX_RESULTS_HARD_CAP:
            self.max_results = MAX_RESULTS_HARD_CAP
        if self.metadata_ttl_seconds <= 0:
            raise ValueError("metadata_ttl_seconds must be > 0.")
        self.log_level = (self.log_level or "INFO").upper()

    @property
    def auth_mode(self) -> str:
        if self.token:
            return "bearer"
        if self.username and self.password:
            return "basic"
        return "none"

    def require_auth(self) -> None:
        """Raise ValueError when neither Bearer token nor Basic credentials are configured."""
        if self.auth_mode == "none":
            raise ValueError(
                "Missing Splunk authentication. Set SPLUNK_TOKEN (recommended) "
                "or both SPLUNK_USERNAME and SPLUNK_PASSWORD."
            )

    def safe_summary(self) -> dict[str, Any]:
        """Return a non-secret summary suitable for diagnostics and logs."""
        tls_mode: str
        if isinstance(self.verify_ssl, str):
            tls_mode = f"ca_bundle:{self.verify_ssl}"
        else:
            tls_mode = "verified" if self.verify_ssl else "disabled"
        return {
            "url": self.url,
            "auth_mode": self.auth_mode,
            "tls": tls_mode,
            "timeout_seconds": self.timeout_seconds,
            "max_results": self.max_results,
            "metadata_ttl_seconds": self.metadata_ttl_seconds,
            "allow_unsafe_spl": self.allow_unsafe_spl,
        }

    @classmethod
    def from_env(cls, env_path: Path | None = None, load_dotenv_file: bool = True) -> SplunkConfig:
        """Load configuration from environment variables (and optional .env file)."""
        if load_dotenv_file:
            if env_path is not None:
                load_dotenv(env_path, override=False)
            else:
                load_dotenv(override=False)

        url = os.getenv("SPLUNK_URL", "").strip()
        token = os.getenv("SPLUNK_TOKEN", "").strip()
        username = os.getenv("SPLUNK_USERNAME", "").strip()
        password = os.getenv("SPLUNK_PASSWORD", "")

        ca_bundle = os.getenv("SPLUNK_CA_BUNDLE", "").strip()
        verify_ssl_flag = _parse_bool(os.getenv("SPLUNK_VERIFY_SSL"), default=True)
        verify_ssl: bool | str = ca_bundle if ca_bundle else verify_ssl_flag

        timeout_seconds = _parse_positive_float(
            os.getenv("SPLUNK_TIMEOUT_SECONDS"), "SPLUNK_TIMEOUT_SECONDS", 60.0
        )
        max_results = _parse_positive_int(
            os.getenv("SPLUNK_MAX_RESULTS"), "SPLUNK_MAX_RESULTS", 100
        )
        metadata_ttl_seconds = _parse_positive_int(
            os.getenv("SPLUNK_METADATA_TTL_SECONDS"), "SPLUNK_METADATA_TTL_SECONDS", 300
        )
        allow_unsafe_spl = _parse_bool(os.getenv("SPLUNK_ALLOW_UNSAFE_SPL"), default=False)
        log_level = os.getenv("SPLUNK_LOG_LEVEL", "INFO").strip().upper()

        return cls(
            url=url,
            token=token,
            username=username,
            password=password,
            verify_ssl=verify_ssl,
            timeout_seconds=timeout_seconds,
            max_results=max_results,
            metadata_ttl_seconds=metadata_ttl_seconds,
            allow_unsafe_spl=allow_unsafe_spl,
            log_level=log_level,
        )
