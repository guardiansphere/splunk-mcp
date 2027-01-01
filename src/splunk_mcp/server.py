"""AI-native MCP server exposing dynamic Splunk discovery and unrestricted read-only SPL."""

from __future__ import annotations

import json
from typing import Any

from splunk_mcp import __version__
from splunk_mcp.client import SplunkClient
from splunk_mcp.safety import validate_spl_query

SERVER_NAME = "splunk-mcp"

SERVER_INSTRUCTIONS = (
    "You are connected to a live Splunk environment via splunk-mcp. "
    "Do NOT rely on canned query templates. Instead, dynamically discover what actually exists "
    "in this environment using get_search_context, list_indexes, list_sourcetypes, sample_events, "
    "inspect_fields, get_datamodel_schema, list_lookups, and list_macros, then compose and iterate "
    "arbitrary read-only SPL queries with run_spl_search (events, metrics via mstats, datamodels via "
    "tstats, lookups via inputlookup, saved searches via savedsearch, REST introspection via rest, etc.). "
    "Use get_job_results with offset to paginate through large result sets without re-running searches. "
    "Mutating or destructive SPL commands (delete, outputlookup, outputcsv, collect, sendemail, script, etc.) "
    "are blocked by default."
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "run_spl_search",
        "description": (
            "Execute ANY read-only SPL query in Splunk (events, mstats metrics, tstats datamodels, "
            "inputlookup, savedsearch, rest, loadjob, map, joins, rex, timechart, etc.). "
            "Supports pagination via `offset` and `max_results`. Only mutating/side-effect commands "
            "are blocked by default."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Arbitrary SPL query to execute."},
                "earliest": {"type": "string", "default": "-24h", "description": "Splunk earliest_time modifier."},
                "latest": {"type": "string", "default": "now", "description": "Splunk latest_time modifier."},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 1000},
                "offset": {"type": "integer", "default": 0, "minimum": 0, "description": "Result row offset for pagination."},
                "timeout_seconds": {"type": "number", "minimum": 1},
            },
            "required": ["query"],
        },
    },
    {
        "name": "get_job_results",
        "description": "Fetch additional pages of results from an existing Splunk search job SID without re-running it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sid": {"type": "string", "description": "Search job ID returned by run_spl_search."},
                "offset": {"type": "integer", "default": 0, "minimum": 0},
                "count": {"type": "integer", "minimum": 1, "maximum": 1000},
            },
            "required": ["sid"],
        },
    },
    {
        "name": "get_search_context",
        "description": (
            "Return a unified snapshot of this Splunk environment: indexes (with event/metric datatype), "
            "datamodels, installed apps, CSV lookups, KV Store collections, macros, and any RBAC warnings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "refresh": {"type": "boolean", "default": False, "description": "Bypass metadata TTL cache."},
            },
        },
    },
    {
        "name": "list_indexes",
        "description": "List Splunk indexes with event counts, storage size, datatype (event/metric), and time bounds.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_internal": {"type": "boolean", "default": False},
                "filter": {"type": "string", "description": "Case-insensitive substring filter."},
                "datatype": {"type": "string", "description": "Optional datatype filter (e.g., 'event' or 'metric')."},
            },
        },
    },
    {
        "name": "list_sourcetypes",
        "description": "List active sourcetypes and counts via a fast `| metadata` query.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "index": {"type": "string", "description": "Optional index name."},
                "earliest": {"type": "string", "default": "-24h"},
                "max_results": {"type": "integer", "default": 50, "minimum": 1, "maximum": 1000},
            },
        },
    },
    {
        "name": "sample_events",
        "description": "Return a small sample of real events so you can inspect actual log structure and field names before writing complex SPL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "index": {"type": "string"},
                "sourcetype": {"type": "string"},
                "search_filter": {"type": "string", "description": "Optional extra SPL filter clause (e.g., 'action=failure')."},
                "earliest": {"type": "string", "default": "-24h"},
                "count": {"type": "integer", "default": 5, "minimum": 1, "maximum": 50},
            },
        },
    },
    {
        "name": "inspect_fields",
        "description": "Sample events from an index/sourcetype or an arbitrary `base_search` and summarize fields + top values via `fieldsummary`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "index": {"type": "string"},
                "sourcetype": {"type": "string"},
                "base_search": {"type": "string", "description": "Arbitrary search expression (overrides index/sourcetype if set)."},
                "earliest": {"type": "string", "default": "-24h"},
                "sample_limit": {"type": "integer", "default": 200, "minimum": 1, "maximum": 1000},
            },
        },
    },
    {
        "name": "get_datamodel_schema",
        "description": "Inspect available Splunk datamodels, or fetch object and field definitions for a specific datamodel.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Optional datamodel name (e.g., 'Authentication')."},
                "refresh": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "list_lookups",
        "description": "List available CSV/file lookup tables and KV Store collections so you can query them with `| inputlookup`.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_macros",
        "description": "List available Splunk search macros (with definitions and arguments).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name_filter": {"type": "string", "description": "Case-insensitive substring filter."},
            },
        },
    },
    {
        "name": "list_saved_searches",
        "description": "List Splunk saved searches and correlation alerts (with their SPL definitions).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string"},
                "name_filter": {"type": "string"},
                "alerts_only": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "get_triggered_alerts",
        "description": "Fetch recently triggered Splunk alerts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "count": {"type": "integer", "default": 50, "minimum": 1, "maximum": 1000},
            },
        },
    },
    {
        "name": "validate_spl",
        "description": "Validate and normalize an SPL query against read-only guardrails without executing it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
            },
            "required": ["query"],
        },
    },
]

RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "splunk://context",
        "name": "Splunk Search Context",
        "description": "Unified discovery snapshot (indexes, datamodels, apps, lookups, macros, warnings).",
        "mimeType": "application/json",
    },
    {
        "uri": "splunk://metadata",
        "name": "Splunk Environment Metadata",
        "description": "Alias of splunk://context for backward compatibility.",
        "mimeType": "application/json",
    },
    {
        "uri": "splunk://indexes",
        "name": "Splunk Indexes",
        "description": "Discovered Splunk index inventory (event and metric).",
        "mimeType": "application/json",
    },
    {
        "uri": "splunk://saved-searches",
        "name": "Splunk Saved Searches",
        "description": "Saved searches and alert definitions accessible to the configured account.",
        "mimeType": "application/json",
    },
    {
        "uri": "splunk://lookups",
        "name": "Splunk Lookups",
        "description": "CSV lookup tables and KV Store collections.",
        "mimeType": "application/json",
    },
]

PROMPTS: list[dict[str, Any]] = [
    {
        "name": "search_anything",
        "description": "Open-ended Splunk exploration workflow: discover live schema and iterate custom SPL for any goal.",
        "arguments": [
            {"name": "goal", "description": "What you want to find, measure, or investigate.", "required": True},
            {"name": "earliest", "description": "Lookback time (default: -24h).", "required": False},
        ],
    },
    {
        "name": "investigate_user",
        "description": "Guided investigation workflow for a potentially compromised user account.",
        "arguments": [
            {"name": "username", "description": "Target username to investigate.", "required": True},
            {"name": "earliest", "description": "Lookback time (default: -24h).", "required": False},
        ],
    },
    {
        "name": "investigate_host",
        "description": "Guided endpoint, process, and network triage for a host.",
        "arguments": [
            {"name": "host", "description": "Target hostname or IP.", "required": True},
            {"name": "earliest", "description": "Lookback time (default: -24h).", "required": False},
        ],
    },
    {
        "name": "triage_recent_alerts",
        "description": "Guided triage of recently triggered Splunk alerts.",
        "arguments": [
            {"name": "count", "description": "Number of alerts to inspect (default: 20).", "required": False},
        ],
    },
]


def _json_content(data: Any, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(data, indent=2, default=str),
            }
        ],
        "isError": is_error,
    }


class SplunkMCPServer:
    """High-level MCP server exposing dynamic Splunk discovery and open-ended SPL execution."""

    def __init__(self, client: SplunkClient) -> None:
        self.client = client
        self.name = SERVER_NAME
        self.version = __version__
        self.instructions = SERVER_INSTRUCTIONS

    def list_tools(self) -> dict[str, Any]:
        return {"tools": TOOLS}

    def list_resources(self) -> dict[str, Any]:
        return {"resources": RESOURCES}

    def list_prompts(self) -> dict[str, Any]:
        return {"prompts": PROMPTS}

    async def read_resource(self, uri: str) -> dict[str, Any]:
        if uri in {"splunk://context", "splunk://metadata"}:
            payload = await self.client.get_search_context()
        elif uri == "splunk://indexes":
            meta = await self.client.load_metadata()
            payload = {"indexes": meta["indexes"], "warnings": meta["warnings"]}
        elif uri == "splunk://saved-searches":
            payload = {"saved_searches": await self.client.list_saved_searches()}
        elif uri == "splunk://lookups":
            payload = await self.client.list_lookups()
        else:
            raise KeyError(f"Unknown resource URI: {uri}")

        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(payload, indent=2, default=str),
                }
            ]
        }

    def get_prompt(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = arguments or {}
        if name == "search_anything":
            goal = args.get("goal")
            if not goal:
                raise ValueError("Missing required prompt argument: 'goal'.")
            earliest = args.get("earliest", "-24h")
            text = (
                f"Answer this Splunk question/goal over earliest={earliest}: {goal}\n"
                "1. Call get_search_context to discover indexes (event & metric), datamodels, lookups, and macros.\n"
                "2. Narrow down candidate sources with list_sourcetypes, sample_events, inspect_fields, or get_datamodel_schema.\n"
                "3. Compose precise, custom SPL and execute it with run_spl_search (use get_job_results if paginated).\n"
                "4. Refine queries if needed based on actual event fields and summarize findings with the exact SPL used."
            )
            return {
                "description": f"Open-ended Splunk exploration for: {goal}",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }

        if name == "investigate_user":
            username = args.get("username")
            if not username:
                raise ValueError("Missing required prompt argument: 'username'.")
            earliest = args.get("earliest", "-24h")
            text = (
                f"Investigate user '{username}' in Splunk over earliest={earliest}:\n"
                "1. Call get_search_context to discover relevant indexes, datamodels, lookups, and macros.\n"
                "2. Use sample_events / inspect_fields on candidate auth/audit/cloud sources to confirm field names.\n"
                f"3. Run custom SPL queries for authentication, privilege changes, and anomalies involving '{username}'.\n"
                "4. Check get_triggered_alerts for related detections.\n"
                "5. Summarize timeline, risk level, IOCs, exact SPL used, and recommended containment steps."
            )
            return {
                "description": f"User investigation plan for {username}",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }

        if name == "investigate_host":
            host = args.get("host")
            if not host:
                raise ValueError("Missing required prompt argument: 'host'.")
            earliest = args.get("earliest", "-24h")
            text = (
                f"Investigate host '{host}' in Splunk over earliest={earliest}:\n"
                "1. Call get_search_context and list_sourcetypes to map relevant telemetry.\n"
                "2. Inspect actual event fields using sample_events or inspect_fields.\n"
                f"3. Run custom SPL covering processes, authentication, outbound network, DNS, and alerts for '{host}'.\n"
                "4. Summarize anomalies, timeline, exact SPL used, and recommended containment actions."
            )
            return {
                "description": f"Host investigation plan for {host}",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }

        if name == "triage_recent_alerts":
            count = args.get("count", 20)
            text = (
                f"Triage the last {count} triggered Splunk alerts:\n"
                f"1. Call get_triggered_alerts with count={count}.\n"
                "2. Call list_saved_searches with alerts_only=true to review alert logic.\n"
                "3. Run follow-up SPL queries with run_spl_search to gather evidence around high-priority alerts.\n"
                "4. Group findings by severity and affected user/host with prioritized next steps."
            )
            return {
                "description": "Recent alert triage workflow",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }

        raise KeyError(f"Unknown prompt: {name}")

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = arguments or {}
        try:
            if name == "validate_spl":
                query = args.get("query", "")
                res = validate_spl_query(query, allow_unsafe=self.client.config.allow_unsafe_spl)
                return _json_content(res.to_dict(), is_error=not res.is_valid)

            if name == "run_spl_search":
                result = await self.client.run_search(
                    query=str(args.get("query", "")),
                    earliest=str(args.get("earliest", "-24h")),
                    latest=str(args.get("latest", "now")),
                    max_results=args.get("max_results"),
                    offset=int(args.get("offset", 0)),
                    timeout_seconds=args.get("timeout_seconds"),
                )
                return _json_content(result)

            if name == "get_job_results":
                sid = str(args.get("sid", "")).strip()
                if not sid:
                    return _json_content({"error": "Missing required argument: 'sid'."}, is_error=True)
                result = await self.client.get_job_results(
                    sid=sid,
                    offset=int(args.get("offset", 0)),
                    count=args.get("count"),
                )
                return _json_content(result)

            if name == "get_search_context":
                result = await self.client.get_search_context(refresh=bool(args.get("refresh", False)))
                return _json_content(result)

            if name == "list_indexes":
                meta = await self.client.load_metadata()
                include_internal = bool(args.get("include_internal", False))
                needle = str(args.get("filter", "")).lower().strip()
                dtype = str(args.get("datatype", "")).lower().strip()
                filtered = [
                    idx
                    for idx in meta["indexes"]
                    if (include_internal or not idx["name"].startswith("_"))
                    and (not needle or needle in idx["name"].lower())
                    and (not dtype or str(idx.get("datatype", "event")).lower() == dtype)
                ]
                return _json_content({"count": len(filtered), "indexes": filtered})

            if name == "list_sourcetypes":
                result = await self.client.list_sourcetypes(
                    index=args.get("index"),
                    earliest=str(args.get("earliest", "-24h")),
                    max_results=int(args.get("max_results", 50)),
                )
                return _json_content(result)

            if name == "sample_events":
                result = await self.client.sample_events(
                    index=args.get("index"),
                    sourcetype=args.get("sourcetype"),
                    search_filter=args.get("search_filter"),
                    earliest=str(args.get("earliest", "-24h")),
                    count=int(args.get("count", 5)),
                )
                return _json_content(result)

            if name == "inspect_fields":
                result = await self.client.inspect_fields(
                    index=args.get("index"),
                    sourcetype=args.get("sourcetype"),
                    base_search=args.get("base_search"),
                    earliest=str(args.get("earliest", "-24h")),
                    sample_limit=int(args.get("sample_limit", 200)),
                )
                return _json_content(result)

            if name == "get_datamodel_schema":
                result = await self.client.get_datamodel_schema(
                    name=args.get("name"),
                    refresh=bool(args.get("refresh", False)),
                )
                return _json_content(result)

            if name == "list_lookups":
                result = await self.client.list_lookups()
                return _json_content(result)

            if name == "list_macros":
                result = await self.client.list_macros(name_filter=args.get("name_filter"))
                return _json_content(result)

            if name == "list_saved_searches":
                items = await self.client.list_saved_searches(
                    app=args.get("app"),
                    name_filter=args.get("name_filter"),
                    alerts_only=bool(args.get("alerts_only", False)),
                )
                return _json_content({"count": len(items), "saved_searches": items})

            if name == "get_triggered_alerts":
                alerts = await self.client.get_triggered_alerts(count=int(args.get("count", 50)))
                return _json_content({"count": len(alerts), "alerts": alerts})

            return _json_content({"error": f"Unknown tool: {name}"}, is_error=True)
        except Exception as exc:
            return _json_content({"error": str(exc)}, is_error=True)
