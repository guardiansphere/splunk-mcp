"""CLI entry point for splunk-mcp."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys

from splunk_mcp import __version__
from splunk_mcp.client import SplunkClient
from splunk_mcp.config import SplunkConfig
from splunk_mcp.protocol import MCPStdioProtocol
from splunk_mcp.server import SplunkMCPServer


def _configure_logging(level_name: str) -> None:
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
        force=True,
    )


def _load_config_or_fallback() -> SplunkConfig:
    """Load config from environment; defer auth validation until Splunk is actually queried."""
    try:
        return SplunkConfig.from_env()
    except ValueError:
        # Allow `initialize`, `tools/list`, `validate_spl`, etc. even before SPLUNK_URL is set.
        return SplunkConfig(url="https://splunk.invalid:8089")


async def _run_health_check() -> int:
    try:
        config = SplunkConfig.from_env()
        _configure_logging(config.log_level)
        config.require_auth()
    except ValueError as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        return 1

    client = SplunkClient(config)
    try:
        report = await client.health_check()
        print(json.dumps(report, indent=2, default=str))
        return 0
    except Exception as exc:
        print(
            json.dumps(
                {
                    "status": "error",
                    "config": config.safe_summary(),
                    "error": str(exc),
                },
                indent=2,
            )
        )
        return 1
    finally:
        await client.close()


async def _run_server() -> int:
    config = _load_config_or_fallback()
    _configure_logging(config.log_level)
    client = SplunkClient(config)
    server = SplunkMCPServer(client)
    protocol = MCPStdioProtocol(server)
    await protocol.run_stdio()
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="splunk-mcp",
        description="Spec-compliant Model Context Protocol (MCP) server for Splunk.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"splunk-mcp {__version__}",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify Splunk connectivity, TLS, authentication, and metadata discovery.",
    )
    args = parser.parse_args(argv)

    if args.check:
        raise SystemExit(asyncio.run(_run_health_check()))

    try:
        raise SystemExit(asyncio.run(_run_server()))
    except KeyboardInterrupt:
        raise SystemExit(0)


if __name__ == "__main__":
    main()
