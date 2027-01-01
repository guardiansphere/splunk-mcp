"""Spec-compliant JSON-RPC 2.0 stdio transport for MCP."""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from typing import Any

from splunk_mcp.server import SplunkMCPServer

logger = logging.getLogger("splunk_mcp")

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


def _error_response(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": code, "message": message},
    }


def _ok_response(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "result": result,
    }


class MCPStdioProtocol:
    """Dispatches MCP JSON-RPC 2.0 messages to SplunkMCPServer."""

    def __init__(self, server: SplunkMCPServer) -> None:
        self.server = server

    async def handle_raw_line(self, line: str) -> dict[str, Any] | None:
        """Parse and dispatch a single JSON-RPC line. Returns None for notifications."""
        text = line.strip()
        if not text:
            return None

        try:
            message = json.loads(text)
        except json.JSONDecodeError as exc:
            return _error_response(None, PARSE_ERROR, f"Invalid JSON: {exc.msg}")

        return await self.handle_message(message)

    async def handle_message(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            msg_id = message.get("id") if isinstance(message, dict) else None
            return _error_response(msg_id, INVALID_REQUEST, "Expected JSON-RPC 2.0 object.")

        method = message.get("method")
        if not isinstance(method, str) or not method:
            return _error_response(message.get("id"), INVALID_REQUEST, "Missing method name.")

        has_id = "id" in message
        msg_id = message.get("id")
        params = message.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            if not has_id:
                return None
            return _error_response(msg_id, INVALID_PARAMS, "Params must be a JSON object.")

        # JSON-RPC 2.0 notifications have no "id" and must not receive a response.
        if not has_id or method.startswith("notifications/"):
            logger.debug("Received notification: %s", method)
            return None

        try:
            if method == "initialize":
                requested = params.get("protocolVersion")
                version = (
                    requested
                    if requested in SUPPORTED_PROTOCOL_VERSIONS
                    else SUPPORTED_PROTOCOL_VERSIONS[0]
                )
                return _ok_response(
                    msg_id,
                    {
                        "protocolVersion": version,
                        "capabilities": {
                            "tools": {"listChanged": False},
                            "resources": {"subscribe": False, "listChanged": False},
                            "prompts": {"listChanged": False},
                        },
                        "serverInfo": {
                            "name": self.server.name,
                            "version": self.server.version,
                        },
                        "instructions": self.server.instructions,
                    },
                )

            if method == "ping":
                return _ok_response(msg_id, {})

            if method == "tools/list":
                return _ok_response(msg_id, self.server.list_tools())

            if method == "tools/call":
                tool_name = params.get("name")
                if not isinstance(tool_name, str) or not tool_name:
                    return _error_response(msg_id, INVALID_PARAMS, "Missing tool 'name'.")
                arguments = params.get("arguments")
                if arguments is not None and not isinstance(arguments, dict):
                    return _error_response(msg_id, INVALID_PARAMS, "'arguments' must be an object.")
                result = await self.server.call_tool(tool_name, arguments or {})
                return _ok_response(msg_id, result)

            if method == "resources/list":
                return _ok_response(msg_id, self.server.list_resources())

            if method == "resources/read":
                uri = params.get("uri")
                if not isinstance(uri, str) or not uri:
                    return _error_response(msg_id, INVALID_PARAMS, "Missing resource 'uri'.")
                try:
                    result = await self.server.read_resource(uri)
                except KeyError as exc:
                    return _error_response(msg_id, INVALID_PARAMS, str(exc))
                return _ok_response(msg_id, result)

            if method == "prompts/list":
                return _ok_response(msg_id, self.server.list_prompts())

            if method == "prompts/get":
                prompt_name = params.get("name")
                if not isinstance(prompt_name, str) or not prompt_name:
                    return _error_response(msg_id, INVALID_PARAMS, "Missing prompt 'name'.")
                try:
                    result = self.server.get_prompt(prompt_name, params.get("arguments"))
                except (KeyError, ValueError) as exc:
                    return _error_response(msg_id, INVALID_PARAMS, str(exc))
                return _ok_response(msg_id, result)

            return _error_response(msg_id, METHOD_NOT_FOUND, f"Method not found: {method}")
        except Exception as exc:
            logger.exception("Unhandled error handling method %s", method)
            return _error_response(msg_id, INTERNAL_ERROR, str(exc))

    async def run_stdio(self) -> None:
        """Read newline-delimited JSON-RPC from stdin and write responses to stdout."""
        loop = asyncio.get_running_loop()
        logger.info("%s v%s ready on stdio", self.server.name, self.server.version)
        try:
            while True:
                line = await loop.run_in_executor(None, sys.stdin.readline)
                if not line:
                    break
                response = await self.handle_raw_line(line)
                if response is not None:
                    sys.stdout.write(json.dumps(response, default=str) + "\n")
                    sys.stdout.flush()
        finally:
            await self.server.client.close()
