"""Unit tests for MCPStdioProtocol and SplunkMCPServer."""

from __future__ import annotations

import asyncio
import json

import httpx

from splunk_mcp.client import SplunkClient
from splunk_mcp.config import SplunkConfig
from splunk_mcp.protocol import INVALID_PARAMS, METHOD_NOT_FOUND, PARSE_ERROR, MCPStdioProtocol
from splunk_mcp.server import SplunkMCPServer


def _make_protocol() -> MCPStdioProtocol:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/services/data/indexes":
            return httpx.Response(
                200,
                json={"entry": [{"name": "okta_auth", "content": {"totalEventCount": 123, "disabled": False, "datatype": "event"}}]},
            )
        if path == "/services/datamodel/model":
            return httpx.Response(200, json={"entry": [{"name": "Authentication", "content": {"objects": []}}]})
        if path == "/services/apps/local":
            return httpx.Response(200, json={"entry": [{"name": "Splunk_TA_okta", "content": {}}]})
        if path == "/services/data/lookup-table-files":
            return httpx.Response(200, json={"entry": [{"name": "users.csv", "acl": {"app": "search", "owner": "admin"}}]})
        if path == "/servicesNS/nobody/-/storage/collections/config":
            return httpx.Response(200, json={"entry": []})
        if path == "/services/admin/macros":
            return httpx.Response(200, json={"entry": [{"name": "prod_idx", "acl": {"app": "search"}, "content": {"definition": "index=okta_auth"}}]})
        if path == "/services/saved/searches":
            return httpx.Response(200, json={"entry": []})
        if request.method == "POST" and path == "/services/search/jobs":
            return httpx.Response(201, json={"sid": "sid-sample"})
        if request.method == "GET" and path == "/services/search/jobs/sid-sample":
            return httpx.Response(200, json={"entry": [{"content": {"isDone": True, "dispatchState": "DONE"}}]})
        if request.method == "GET" and path == "/services/search/jobs/sid-sample/results":
            return httpx.Response(200, json={"results": [{"_raw": "hello"}]})
        return httpx.Response(404)

    cfg = SplunkConfig(url="https://splunk.test:8089", token="tok")
    client = SplunkClient(cfg, transport=httpx.MockTransport(handler), poll_interval=0)
    return MCPStdioProtocol(SplunkMCPServer(client))


def test_initialize_includes_instructions_and_notification_is_silent() -> None:
    async def run() -> None:
        proto = _make_protocol()
        init = await proto.handle_raw_line(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
        )
        assert init is not None
        assert init["result"]["protocolVersion"] == "2024-11-05"
        assert "instructions" in init["result"]
        assert "dynamically discover" in init["result"]["instructions"]
        assert "tools" in init["result"]["capabilities"]
        assert "resources" in init["result"]["capabilities"]
        assert "prompts" in init["result"]["capabilities"]

        # Notifications must return None (no stdout response).
        notif = await proto.handle_raw_line(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        assert notif is None

        ping = await proto.handle_raw_line(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
        assert ping == {"jsonrpc": "2.0", "id": 2, "result": {}}
        await proto.server.client.close()

    asyncio.run(run())


def test_dynamic_tools_resources_prompts_and_errors() -> None:
    async def run() -> None:
        proto = _make_protocol()

        tools_resp = await proto.handle_raw_line(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        assert len(tool_names) == 13
        assert "ask_splunk" not in tool_names
        for expected in (
            "run_spl_search",
            "get_job_results",
            "get_search_context",
            "sample_events",
            "inspect_fields",
            "get_datamodel_schema",
            "list_lookups",
            "list_macros",
            "validate_spl",
        ):
            assert expected in tool_names

        # Read/search commands including rest are allowed.
        val_rest = await proto.handle_raw_line(
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "validate_spl", "arguments": {"query": "| rest /services/server/info"}}})
        )
        assert val_rest["result"]["isError"] is False

        # Destructive commands are still blocked.
        val_bad = await proto.handle_raw_line(
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "validate_spl", "arguments": {"query": "index=okta_auth | delete"}}})
        )
        assert val_bad["result"]["isError"] is True

        # get_search_context
        ctx_resp = await proto.handle_raw_line(
            json.dumps({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "get_search_context", "arguments": {}}})
        )
        ctx_data = json.loads(ctx_resp["result"]["content"][0]["text"])
        assert ctx_data["lookup_files"] == ["users.csv"]
        assert ctx_data["macro_names"] == ["prod_idx"]

        # sample_events + get_job_results
        sample_resp = await proto.handle_raw_line(
            json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "sample_events", "arguments": {"index": "okta_auth", "count": 2}}})
        )
        assert json.loads(sample_resp["result"]["content"][0]["text"])["sid"] == "sid-sample"

        page_resp = await proto.handle_raw_line(
            json.dumps({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "get_job_results", "arguments": {"sid": "sid-sample", "offset": 5, "count": 10}}})
        )
        assert json.loads(page_resp["result"]["content"][0]["text"])["offset"] == 5

        # Resources (5)
        res_list = await proto.handle_raw_line(json.dumps({"jsonrpc": "2.0", "id": 9, "method": "resources/list"}))
        assert len(res_list["result"]["resources"]) == 5

        res_read = await proto.handle_raw_line(
            json.dumps({"jsonrpc": "2.0", "id": 10, "method": "resources/read", "params": {"uri": "splunk://lookups"}})
        )
        assert "users.csv" in res_read["result"]["contents"][0]["text"]

        # Prompts (4)
        pr_list = await proto.handle_raw_line(json.dumps({"jsonrpc": "2.0", "id": 11, "method": "prompts/list"}))
        prompt_names = [p["name"] for p in pr_list["result"]["prompts"]]
        assert len(prompt_names) == 4
        assert "search_anything" in prompt_names

        pr_get = await proto.handle_raw_line(
            json.dumps({"jsonrpc": "2.0", "id": 12, "method": "prompts/get", "params": {"name": "search_anything", "arguments": {"goal": "Find anomalous API spikes"}}})
        )
        assert "anomalous API spikes" in pr_get["result"]["messages"][0]["content"]["text"]

        # Error codes
        bad_json = await proto.handle_raw_line("{not-json")
        assert bad_json["error"]["code"] == PARSE_ERROR

        unknown_method = await proto.handle_raw_line(json.dumps({"jsonrpc": "2.0", "id": 13, "method": "nope/method"}))
        assert unknown_method["error"]["code"] == METHOD_NOT_FOUND

        missing_uri = await proto.handle_raw_line(
            json.dumps({"jsonrpc": "2.0", "id": 14, "method": "resources/read", "params": {"uri": "splunk://missing"}})
        )
        assert missing_uri["error"]["code"] == INVALID_PARAMS

        await proto.server.client.close()

    asyncio.run(run())
