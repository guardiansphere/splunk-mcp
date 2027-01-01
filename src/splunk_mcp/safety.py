"""Read-only SPL guardrails and query normalization."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

BLOCKED_SPL_COMMANDS: frozenset[str] = frozenset(
    {
        "delete",
        "outputlookup",
        "outputcsv",
        "outputtext",
        "collect",
        "mcollect",
        "meventcollect",
        "tscollect",
        "sendemail",
        "sendalert",
        "script",
        "runshellscript",
        "dbxoutput",
        "dump",
    }
)

_COMMAND_TOKEN_RE = re.compile(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)")


@dataclass
class SPLValidationResult:
    """Result of validating and normalizing an SPL query."""

    is_valid: bool
    normalized_query: str
    blocked_commands: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_spl_query(query: str) -> str:
    """Ensure Splunk REST search endpoints receive a valid leading keyword."""
    stripped = (query or "").strip()
    if not stripped:
        return ""
    if stripped.startswith("|"):
        return stripped
    first_token = _COMMAND_TOKEN_RE.match(stripped)
    if first_token and first_token.group(1).lower() == "search":
        return stripped
    return f"search {stripped}"


def _extract_pipeline_commands(query: str) -> list[str]:
    """Extract leading SPL command names from every pipeline stage, including subsearches.

    Respects single/double quotes and backslash escapes so literals like
    `search "delete failed"` are never falsely flagged.
    """
    commands: list[str] = []
    # Stack of stage buffers; each subsearch `[ ... ]` pushes a new frame.
    # Only the start of the query, after `|`, or right after `[` starts a command.
    expect_command = True
    token_buf: list[str] = []
    reading_command = False
    in_quote: str | None = None
    escaped = False

    def flush_command() -> None:
        nonlocal reading_command
        if token_buf:
            cmd = "".join(token_buf).lower()
            commands.append(cmd)
            token_buf.clear()
        reading_command = False

    for ch in query:
        if escaped:
            escaped = False
            continue

        if in_quote is not None:
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue

        if ch in {'"', "'"}:
            if reading_command:
                flush_command()
            expect_command = False
            in_quote = ch
            continue

        if ch == "|":
            if reading_command:
                flush_command()
            expect_command = True
            continue

        if ch == "[":
            if reading_command:
                flush_command()
            expect_command = True
            continue

        if ch == "]":
            if reading_command:
                flush_command()
            expect_command = False
            continue

        if expect_command:
            if ch.isspace():
                continue
            if ch.isalpha() or ch == "_":
                reading_command = True
                token_buf.append(ch)
                expect_command = False
            else:
                expect_command = False
            continue

        if reading_command:
            if ch.isalnum() or ch == "_":
                token_buf.append(ch)
            else:
                flush_command()

    if reading_command:
        flush_command()

    return commands


def validate_spl_query(query: str, allow_unsafe: bool = False) -> SPLValidationResult:
    """Validate that an SPL query is non-empty and free of blocked commands."""
    normalized = normalize_spl_query(query)
    if not normalized:
        return SPLValidationResult(
            is_valid=False,
            normalized_query="",
            error="SPL query cannot be empty.",
        )

    commands = _extract_pipeline_commands(normalized)
    blocked_found: list[str] = []
    seen: set[str] = set()
    for cmd in commands:
        if cmd in BLOCKED_SPL_COMMANDS and cmd not in seen:
            blocked_found.append(cmd)
            seen.add(cmd)

    warnings: list[str] = []
    if blocked_found:
        joined = ", ".join(blocked_found)
        if not allow_unsafe:
            return SPLValidationResult(
                is_valid=False,
                normalized_query=normalized,
                blocked_commands=blocked_found,
                error=(
                    f"Blocked unsafe SPL command(s): {joined}. "
                    "Only read-only search commands are permitted by default "
                    "(SPLUNK_ALLOW_UNSAFE_SPL=false)."
                ),
            )
        warnings.append(
            f"Query uses normally blocked command(s) allowed by configuration: {joined}"
        )

    return SPLValidationResult(
        is_valid=True,
        normalized_query=normalized,
        blocked_commands=blocked_found,
        warnings=warnings,
    )
