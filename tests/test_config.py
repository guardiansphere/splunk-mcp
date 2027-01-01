"""Unit tests for SplunkConfig."""

from __future__ import annotations

import pytest

from splunk_mcp.config import MAX_RESULTS_HARD_CAP, SplunkConfig


def test_config_from_env_defaults_and_bearer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPLUNK_URL", "https://splunk.local:8089/")
    monkeypatch.setenv("SPLUNK_TOKEN", "secret-token-123")
    monkeypatch.delenv("SPLUNK_USERNAME", raising=False)
    monkeypatch.delenv("SPLUNK_PASSWORD", raising=False)
    monkeypatch.delenv("SPLUNK_VERIFY_SSL", raising=False)
    monkeypatch.delenv("SPLUNK_CA_BUNDLE", raising=False)

    cfg = SplunkConfig.from_env(load_dotenv_file=False)
    assert cfg.url == "https://splunk.local:8089"
    assert cfg.auth_mode == "bearer"
    assert cfg.verify_ssl is True
    assert cfg.allow_unsafe_spl is False
    assert "secret-token-123" not in repr(cfg)
    assert "secret-token-123" not in str(cfg.safe_summary())


def test_config_basic_auth_and_ca_bundle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPLUNK_URL", "https://splunk.local:8089")
    monkeypatch.delenv("SPLUNK_TOKEN", raising=False)
    monkeypatch.setenv("SPLUNK_USERNAME", "readonly")
    monkeypatch.setenv("SPLUNK_PASSWORD", "super-secret-pass")
    monkeypatch.setenv("SPLUNK_CA_BUNDLE", "/etc/ssl/corp-ca.pem")
    monkeypatch.setenv("SPLUNK_MAX_RESULTS", "5000")

    cfg = SplunkConfig.from_env(load_dotenv_file=False)
    assert cfg.auth_mode == "basic"
    assert cfg.verify_ssl == "/etc/ssl/corp-ca.pem"
    assert cfg.max_results == MAX_RESULTS_HARD_CAP
    assert "super-secret-pass" not in repr(cfg)


def test_config_explicit_disable_tls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPLUNK_URL", "https://splunk.local:8089")
    monkeypatch.setenv("SPLUNK_TOKEN", "tok")
    monkeypatch.setenv("SPLUNK_VERIFY_SSL", "false")
    monkeypatch.delenv("SPLUNK_CA_BUNDLE", raising=False)

    cfg = SplunkConfig.from_env(load_dotenv_file=False)
    assert cfg.verify_ssl is False
    assert cfg.safe_summary()["tls"] == "disabled"


def test_config_missing_url_or_auth_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SPLUNK_URL", raising=False)
    with pytest.raises(ValueError, match="SPLUNK_URL"):
        SplunkConfig.from_env(load_dotenv_file=False)

    cfg = SplunkConfig(url="https://splunk.local:8089")
    with pytest.raises(ValueError, match="Missing Splunk authentication"):
        cfg.require_auth()
