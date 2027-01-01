"""Unit tests for read-only SPL guardrails and normalization."""

from __future__ import annotations

import pytest

from splunk_mcp.safety import BLOCKED_SPL_COMMANDS, normalize_spl_query, validate_spl_query


@pytest.mark.parametrize("cmd", sorted(BLOCKED_SPL_COMMANDS))
def test_blocks_every_dangerous_command(cmd: str) -> None:
    res = validate_spl_query(f"index=main | {cmd} arg=1")
    assert res.is_valid is False
    assert cmd in res.blocked_commands
    assert res.error is not None


@pytest.mark.parametrize(
    "query",
    [
        "| rest /services/server/info",
        '| savedsearch "Brute Force Alert"',
        "| loadjob sid-12345",
        '| map search="search index=main host=$host$"',
        "| mstats avg(_value) AS avg_val WHERE index=metrics BY metric_name",
        "| inputlookup assets.csv",
        "index=aws sourcetype=aws:cloudtrail | spath | stats count by eventName",
    ],
)
def test_allows_all_read_and_search_commands(query: str) -> None:
    res = validate_spl_query(query)
    assert res.is_valid is True, f"Unexpectedly blocked: {query} -> {res.error}"
    assert res.blocked_commands == []


def test_blocks_uppercase_and_leading_pipe() -> None:
    res = validate_spl_query("| OUTPUTLOOKUP users.csv")
    assert res.is_valid is False
    assert "outputlookup" in res.blocked_commands


def test_blocks_command_hidden_in_subsearch() -> None:
    res = validate_spl_query("index=main [ search index=audit | DELETE ] | stats count")
    assert res.is_valid is False
    assert "delete" in res.blocked_commands


def test_allows_blocked_word_inside_quotes() -> None:
    res = validate_spl_query('index=main "delete failed" error=\'outputcsv timeout\' | stats count by host')
    assert res.is_valid is True
    assert res.blocked_commands == []
    assert res.normalized_query.startswith("search index=main")


def test_normalize_preserves_leading_pipe_and_search() -> None:
    assert normalize_spl_query("  | tstats count  ") == "| tstats count"
    assert normalize_spl_query("SEARCH index=main") == "SEARCH index=main"
    assert normalize_spl_query("index=main error") == "search index=main error"


def test_allow_unsafe_escape_hatch_adds_warning() -> None:
    res = validate_spl_query("index=main | outputlookup tmp.csv", allow_unsafe=True)
    assert res.is_valid is True
    assert res.blocked_commands == ["outputlookup"]
    assert res.warnings


def test_empty_query_rejected() -> None:
    res = validate_spl_query("   ")
    assert res.is_valid is False
    assert "empty" in (res.error or "").lower()
