"""Offline unit tests for SplunkClient using httpx.MockTransport."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from splunk_mcp.client import SplunkAPIError, SplunkClient
from splunk_mcp.config import SplunkConfig


def _make_config(**kwargs) -> SplunkConfig:
    defaults = {
        "url": "https://splunk.test:8089",
        "token": "test-token",
        "max_results": 100,
        "timeout_seconds": 5.0,
    }
    defaults.update(kwargs)
    return SplunkConfig(**defaults)


def test_load_metadata_rbac_tolerant_and_cached() -> None:
    calls: dict[str, int] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        calls[path] = calls.get(path, 0) + 1
        assert request.headers.get("authorization") == "Bearer test-token"
        if path == "/services/data/indexes":
            return httpx.Response(
                200,
                json={"entry": [{"name": "wineventlog", "content": {"totalEventCount": 500, "disabled": False, "datatype": "event"}}]},
            )
        if path == "/services/datamodel/model":
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "name": "Authentication",
                            "content": {
                                "objects": [
                                    {
                                        "objectName": "Authentication",
                                        "parentName": "BaseEvent",
                                        "fields": [{"fieldName": "user"}, {"fieldName": "action"}],
                                    }
                                ]
                            },
                        }
                    ]
                },
            )
        if path == "/services/apps/local":
            return httpx.Response(403, json={"messages": [{"type": "ERROR", "text": "Forbidden"}]})
        return httpx.Response(404)

    async def run() -> None:
        client = SplunkClient(_make_config(), transport=httpx.MockTransport(handler))
        try:
            meta1 = await client.load_metadata()
            assert meta1["index_names"] == ["wineventlog"]
            assert meta1["datamodels"]["Authentication"][0]["fields"] == ["user", "action"]
            assert len(meta1["warnings"]) == 1
            assert "apps" in meta1["warnings"][0].lower()

            schema = await client.get_datamodel_schema("Authentication")
            assert schema["objects"][0]["name"] == "Authentication"

            # Second call hits cache
            meta2 = await client.load_metadata()
            assert meta2 is meta1
            assert calls["/services/data/indexes"] == 1
        finally:
            await client.close()

    asyncio.run(run())


def test_run_search_lifecycle_pagination_and_get_job_results() -> None:
    poll_count = 0
    seen_offsets: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal poll_count
        if request.method == "POST" and request.url.path == "/services/search/jobs":
            return httpx.Response(201, json={"sid": "sid-123"})
        if request.method == "GET" and request.url.path == "/services/search/jobs/sid-123":
            poll_count += 1
            done = poll_count >= 2
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "content": {
                                "isDone": done,
                                "dispatchState": "DONE" if done else "RUNNING",
                                "scanCount": 42,
                                "eventCount": 10,
                                "runDuration": 0.5,
                            }
                        }
                    ]
                },
            )
        if request.method == "GET" and request.url.path == "/services/search/jobs/sid-123/results":
            seen_offsets.append(request.url.params.get("offset", "0"))
            return httpx.Response(200, json={"results": [{"user": "alice", "count": "7"}]})
        return httpx.Response(404)

    async def run() -> None:
        client = SplunkClient(_make_config(), transport=httpx.MockTransport(handler), poll_interval=0)
        try:
            res = await client.run_search("index=auth failure | stats count by user", offset=10)
            assert res["sid"] == "sid-123"
            assert res["offset"] == 10
            assert res["query"].startswith("search index=auth")
            assert res["result_count"] == 1
            assert poll_count == 2

            page2 = await client.get_job_results("sid-123", offset=110, count=50)
            assert page2["offset"] == 110
            assert page2["requested_count"] == 50
            assert seen_offsets == ["10", "110"]
        finally:
            await client.close()

    asyncio.run(run())


def test_sample_events_and_inspect_fields_with_base_search() -> None:
    submitted_queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/services/search/jobs":
            body = dict(httpx.QueryParams(request.content.decode()))
            submitted_queries.append(body.get("search", ""))
            return httpx.Response(201, json={"sid": "sid-q"})
        if request.method == "GET" and request.url.path == "/services/search/jobs/sid-q":
            return httpx.Response(200, json={"entry": [{"content": {"isDone": True, "dispatchState": "DONE"}}]})
        if request.method == "GET" and request.url.path == "/services/search/jobs/sid-q/results":
            return httpx.Response(200, json={"results": [{"_raw": "sample"}]})
        return httpx.Response(404)

    async def run() -> None:
        client = SplunkClient(_make_config(), transport=httpx.MockTransport(handler), poll_interval=0)
        try:
            await client.sample_events(index="aws", sourcetype="aws:cloudtrail", search_filter="eventName=AssumeRole", count=3)
            assert "index=aws" in submitted_queries[0]
            assert 'sourcetype="aws:cloudtrail"' in submitted_queries[0]
            assert "eventName=AssumeRole" in submitted_queries[0]
            assert "| head 3" in submitted_queries[0]

            await client.inspect_fields(base_search='index=aws eventName="ConsoleLogin"', sample_limit=50)
            assert 'eventName="ConsoleLogin"' in submitted_queries[1]
            assert "fieldsummary" in submitted_queries[1]
        finally:
            await client.close()

    asyncio.run(run())


def test_lookups_macros_and_search_context() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/services/data/indexes":
            return httpx.Response(200, json={"entry": [{"name": "aws", "content": {"datatype": "event"}}, {"name": "infra_metrics", "content": {"datatype": "metric"}}]})
        if path == "/services/datamodel/model":
            return httpx.Response(200, json={"entry": []})
        if path == "/services/apps/local":
            return httpx.Response(200, json={"entry": [{"name": "search", "content": {}}]})
        if path == "/services/data/lookup-table-files":
            return httpx.Response(200, json={"entry": [{"name": "assets.csv", "acl": {"app": "search", "owner": "admin"}}]})
        if path == "/servicesNS/nobody/-/storage/collections/config":
            return httpx.Response(403, json={"messages": [{"type": "ERROR", "text": "No KV access"}]})
        if path == "/services/admin/macros":
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "name": "aws_prod",
                            "acl": {"app": "search"},
                            "content": {"definition": "index=aws env=prod", "args": "", "description": "Prod AWS logs"},
                        }
                    ]
                },
            )
        return httpx.Response(404)

    async def run() -> None:
        client = SplunkClient(_make_config(), transport=httpx.MockTransport(handler))
        try:
            lookups = await client.list_lookups()
            assert lookups["lookup_files"][0]["name"] == "assets.csv"
            assert lookups["kv_collections"] == []
            assert len(lookups["warnings"]) == 1

            macros = await client.list_macros(name_filter="aws")
            assert macros["count"] == 1
            assert macros["macros"][0]["definition"] == "index=aws env=prod"

            ctx = await client.get_search_context()
            assert "infra_metrics" in ctx["index_names"]
            assert ctx["lookup_files"] == ["assets.csv"]
            assert ctx["macro_names"] == ["aws_prod"]
            assert len(ctx["warnings"]) == 1
        finally:
            await client.close()

    asyncio.run(run())


def test_run_search_blocks_unsafe_spl_before_http() -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    async def run() -> None:
        client = SplunkClient(_make_config(), transport=httpx.MockTransport(handler))
        try:
            with pytest.raises(ValueError, match="Blocked unsafe SPL"):
                await client.run_search("index=main | delete")
            assert called is False
        finally:
            await client.close()

    asyncio.run(run())


def test_run_search_failed_job_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(201, json={"sid": "sid-fail"})
        return httpx.Response(
            200,
            json={
                "entry": [
                    {
                        "content": {
                            "isFailed": True,
                            "dispatchState": "FAILED",
                            "messages": [{"text": "Syntax error in SPL"}],
                        }
                    }
                ]
            },
        )

    async def run() -> None:
        client = SplunkClient(_make_config(), transport=httpx.MockTransport(handler), poll_interval=0)
        try:
            with pytest.raises(SplunkAPIError, match="Syntax error"):
                await client.run_search("index=main")
        finally:
            await client.close()

    asyncio.run(run())


def test_run_search_timeout_cancels_job() -> None:
    cancelled = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal cancelled
        if request.method == "POST" and request.url.path == "/services/search/jobs":
            return httpx.Response(201, json={"sid": "sid-slow"})
        if request.method == "POST" and request.url.path == "/services/search/jobs/sid-slow/control":
            cancelled = True
            return httpx.Response(200, json={})
        return httpx.Response(200, json={"entry": [{"content": {"isDone": False, "dispatchState": "RUNNING"}}]})

    async def run() -> None:
        client = SplunkClient(_make_config(), transport=httpx.MockTransport(handler), poll_interval=0.01)
        try:
            with pytest.raises(TimeoutError, match="cancelled"):
                await client.run_search("index=main", timeout_seconds=0.03)
            assert cancelled is True
        finally:
            await client.close()

    asyncio.run(run())


def test_saved_searches_alerts_and_health_check() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/services/saved/searches":
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "name": "Brute Force Alert",
                            "acl": {"app": "search", "owner": "admin"},
                            "content": {"is_scheduled": "1", "alert_type": "number of events", "search": "index=auth"},
                        },
                        {
                            "name": "Weekly Report",
                            "acl": {"app": "ops", "owner": "bob"},
                            "content": {"is_scheduled": "0", "search": "index=main"},
                        },
                    ]
                },
            )
        if path == "/services/alerts/fired_alerts":
            return httpx.Response(
                200,
                json={"entry": [{"name": "Brute Force Alert", "content": {"triggered_alert_count": 3, "severity": "4"}}]},
            )
        if path == "/services/authentication/current-context":
            return httpx.Response(200, json={"entry": [{"content": {"username": "mcp_ro", "roles": ["user"]}}]})
        if path in {"/services/data/indexes", "/services/datamodel/model", "/services/apps/local"}:
            return httpx.Response(200, json={"entry": []})
        return httpx.Response(404)

    async def run() -> None:
        client = SplunkClient(_make_config(), transport=httpx.MockTransport(handler))
        try:
            alerts_only = await client.list_saved_searches(alerts_only=True)
            assert [s["name"] for s in alerts_only] == ["Brute Force Alert"]

            fired = await client.get_triggered_alerts(count=10)
            assert fired[0]["triggered_alerts"] == 3

            health = await client.health_check()
            assert health["status"] == "ok"
            assert health["user"] == "mcp_ro"
        finally:
            await client.close()

    asyncio.run(run())
