"""Async Splunk REST API client with TLS verification, TTL cache, and full dynamic search."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import httpx

from splunk_mcp.config import MAX_RESULTS_HARD_CAP, SplunkConfig
from splunk_mcp.safety import validate_spl_query


class SplunkAPIError(RuntimeError):
    """Raised when the Splunk REST API returns an error or a search job fails."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        self.message = message
        super().__init__(f"Splunk API error ({status_code}): {message}")


def _extract_splunk_error(response: httpx.Response) -> str:
    try:
        data = response.json()
        messages = data.get("messages", [])
        if messages:
            parts = [f"{m.get('type', 'ERROR')}: {m.get('text', '')}" for m in messages]
            return "; ".join(parts)
    except Exception:
        pass
    text = response.text.strip()
    return text[:400] if text else response.reason_phrase or "Unknown error"


def _clamp_max_results(requested: int | None, configured: int) -> int:
    limit = requested if requested is not None else configured
    if limit <= 0:
        raise ValueError("max_results must be > 0.")
    return min(limit, MAX_RESULTS_HARD_CAP)


def _parse_datamodel_objects(raw_objects: list[Any]) -> list[dict[str, Any]]:
    parsed: list[dict[str, Any]] = []
    for obj in raw_objects:
        if isinstance(obj, dict):
            fields = [
                f.get("fieldName", "")
                for f in obj.get("fields", [])
                if isinstance(f, dict) and f.get("fieldName")
            ]
            parsed.append(
                {
                    "name": obj.get("objectName", obj.get("displayName", "")),
                    "parent": obj.get("parentName", ""),
                    "fields": fields,
                }
            )
        else:
            parsed.append({"name": str(obj), "parent": "", "fields": []})
    return parsed


class SplunkClient:
    """Async client wrapping the Splunk management REST API (:8089)."""

    def __init__(
        self,
        config: SplunkConfig,
        transport: httpx.AsyncBaseTransport | None = None,
        poll_interval: float = 0.5,
    ) -> None:
        self.config = config
        self._transport = transport
        self._poll_interval = poll_interval
        self._client: httpx.AsyncClient | None = None
        self._metadata_cache: dict[str, Any] | None = None
        self._metadata_loaded_at: float = 0.0

    def _build_client(self) -> httpx.AsyncClient:
        headers: dict[str, str] = {"Accept": "application/json"}
        auth: httpx.Auth | tuple[str, str] | None = None
        if self.config.token:
            headers["Authorization"] = f"Bearer {self.config.token}"
        elif self.config.username and self.config.password:
            auth = (self.config.username, self.config.password)

        return httpx.AsyncClient(
            base_url=self.config.url,
            headers=headers,
            auth=auth,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout_seconds,
            transport=self._transport,
        )

    async def _get_http(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = self._build_client()
        return self._client

    async def close(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.config.require_auth()
        http = await self._get_http()
        merged_params = {"output_mode": "json"}
        if params:
            merged_params.update(params)

        response = await http.request(method, path, params=merged_params, data=data)
        if response.status_code >= 400:
            raise SplunkAPIError(response.status_code, _extract_splunk_error(response))
        try:
            return response.json()
        except ValueError as exc:
            raise SplunkAPIError(response.status_code, "Invalid JSON response from Splunk.") from exc

    async def _fetch_indexes(self) -> list[dict[str, Any]]:
        payload = await self._request_json("GET", "/services/data/indexes", params={"count": 0})
        indexes: list[dict[str, Any]] = []
        for entry in payload.get("entry", []):
            content = entry.get("content", {})
            indexes.append(
                {
                    "name": entry.get("name", ""),
                    "total_event_count": content.get("totalEventCount", 0),
                    "current_db_size_mb": content.get("currentDBSizeMB", 0),
                    "min_time": content.get("minTime"),
                    "max_time": content.get("maxTime"),
                    "disabled": bool(content.get("disabled", False)),
                    "datatype": content.get("datatype", "event"),
                }
            )
        return sorted(indexes, key=lambda i: i["name"])

    async def _fetch_datamodels(self) -> dict[str, list[dict[str, Any]]]:
        payload = await self._request_json("GET", "/services/datamodel/model", params={"count": 0})
        models: dict[str, list[dict[str, Any]]] = {}
        for entry in payload.get("entry", []):
            name = entry.get("name", "")
            content = entry.get("content", {})
            objects: list[dict[str, Any]] = []
            if isinstance(content.get("objects"), list):
                objects = _parse_datamodel_objects(content["objects"])
            elif isinstance(content.get("description"), str) and content["description"].strip().startswith("{"):
                try:
                    parsed = json.loads(content["description"])
                    raw_objs = parsed.get("objects", [])
                    if isinstance(raw_objs, list):
                        objects = _parse_datamodel_objects(raw_objs)
                except ValueError:
                    objects = []
            if name:
                models[name] = objects
        return dict(sorted(models.items()))

    async def _fetch_apps(self) -> list[dict[str, Any]]:
        payload = await self._request_json("GET", "/services/apps/local", params={"count": 0})
        apps: list[dict[str, Any]] = []
        for entry in payload.get("entry", []):
            content = entry.get("content", {})
            apps.append(
                {
                    "name": entry.get("name", ""),
                    "label": content.get("label", entry.get("name", "")),
                    "version": content.get("version", ""),
                    "disabled": bool(content.get("disabled", False)),
                }
            )
        return sorted(apps, key=lambda a: a["name"])

    async def load_metadata(self, force: bool = False) -> dict[str, Any]:
        """Discover indexes, datamodels (with object/field schemas), and apps with TTL caching."""
        now = time.monotonic()
        if (
            not force
            and self._metadata_cache is not None
            and (now - self._metadata_loaded_at) < self.config.metadata_ttl_seconds
        ):
            return self._metadata_cache

        idx_res, dm_res, app_res = await asyncio.gather(
            self._fetch_indexes(),
            self._fetch_datamodels(),
            self._fetch_apps(),
            return_exceptions=True,
        )

        warnings: list[str] = []
        indexes: list[dict[str, Any]] = []
        datamodels: dict[str, list[dict[str, Any]]] = {}
        apps: list[dict[str, Any]] = []

        if isinstance(idx_res, Exception):
            warnings.append(f"Could not list indexes: {idx_res}")
        else:
            indexes = idx_res

        if isinstance(dm_res, Exception):
            warnings.append(f"Could not list datamodels: {dm_res}")
        else:
            datamodels = dm_res

        if isinstance(app_res, Exception):
            warnings.append(f"Could not list apps: {app_res}")
        else:
            apps = app_res

        metadata = {
            "indexes": indexes,
            "index_names": [i["name"] for i in indexes if not i.get("disabled")],
            "datamodels": datamodels,
            "apps": apps,
            "warnings": warnings,
            "cached_at_epoch": round(time.time(), 3),
        }
        self._metadata_cache = metadata
        self._metadata_loaded_at = now
        return metadata

    async def get_datamodel_schema(
        self,
        name: str | None = None,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """Return detailed object/field schema for one datamodel or an overview of all."""
        meta = await self.load_metadata(force=refresh)
        datamodels: dict[str, list[dict[str, Any]]] = meta["datamodels"]
        if name:
            if name not in datamodels:
                raise KeyError(
                    f"Datamodel '{name}' not found. Available: {list(datamodels.keys())}"
                )
            return {"name": name, "objects": datamodels[name]}

        overview = {
            dm_name: [obj["name"] for obj in objs]
            for dm_name, objs in datamodels.items()
        }
        return {"count": len(overview), "datamodels": overview, "warnings": meta["warnings"]}

    async def list_lookups(self) -> dict[str, Any]:
        """List CSV/file lookup tables and KV Store collections with RBAC error tolerance."""
        files_res, kv_res = await asyncio.gather(
            self._request_json("GET", "/services/data/lookup-table-files", params={"count": 0}),
            self._request_json("GET", "/servicesNS/nobody/-/storage/collections/config", params={"count": 0}),
            return_exceptions=True,
        )
        warnings: list[str] = []
        lookup_files: list[dict[str, Any]] = []
        kv_collections: list[dict[str, Any]] = []

        if isinstance(files_res, Exception):
            warnings.append(f"Could not list lookup files: {files_res}")
        else:
            for entry in files_res.get("entry", []):
                acl = entry.get("acl", {})
                lookup_files.append(
                    {
                        "name": entry.get("name", ""),
                        "app": acl.get("app", ""),
                        "owner": acl.get("owner", ""),
                    }
                )

        if isinstance(kv_res, Exception):
            warnings.append(f"Could not list KV Store collections: {kv_res}")
        else:
            for entry in kv_res.get("entry", []):
                acl = entry.get("acl", {})
                kv_collections.append(
                    {
                        "name": entry.get("name", ""),
                        "app": acl.get("app", ""),
                        "owner": acl.get("owner", ""),
                    }
                )

        return {
            "lookup_files": sorted(lookup_files, key=lambda item: item["name"]),
            "kv_collections": sorted(kv_collections, key=lambda item: item["name"]),
            "warnings": warnings,
        }

    async def list_macros(self, name_filter: str | None = None) -> dict[str, Any]:
        """List search macros accessible to the configured account."""
        warnings: list[str] = []
        macros: list[dict[str, Any]] = []
        try:
            payload = await self._request_json("GET", "/services/admin/macros", params={"count": 0})
            needle = name_filter.lower() if name_filter else None
            for entry in payload.get("entry", []):
                name = entry.get("name", "")
                if needle and needle not in name.lower():
                    continue
                content = entry.get("content", {})
                acl = entry.get("acl", {})
                macros.append(
                    {
                        "name": name,
                        "app": acl.get("app", ""),
                        "definition": content.get("definition", ""),
                        "args": content.get("args", ""),
                        "description": content.get("description", ""),
                    }
                )
        except Exception as exc:
            warnings.append(f"Could not list macros: {exc}")

        return {
            "count": len(macros),
            "macros": sorted(macros, key=lambda item: item["name"]),
            "warnings": warnings,
        }

    async def get_search_context(self, refresh: bool = False) -> dict[str, Any]:
        """Return a unified discovery snapshot of indexes, datamodels, apps, lookups, and macros."""
        meta, lookups, macros = await asyncio.gather(
            self.load_metadata(force=refresh),
            self.list_lookups(),
            self.list_macros(),
        )
        warnings = [*meta["warnings"], *lookups["warnings"], *macros["warnings"]]
        return {
            "indexes": meta["indexes"],
            "index_names": meta["index_names"],
            "datamodels": {
                dm_name: [obj["name"] for obj in objs]
                for dm_name, objs in meta["datamodels"].items()
            },
            "apps": [a["name"] for a in meta["apps"]],
            "lookup_files": [lf["name"] for lf in lookups["lookup_files"]],
            "kv_collections": [kv["name"] for kv in lookups["kv_collections"]],
            "macro_names": [m["name"] for m in macros["macros"]],
            "warnings": warnings,
        }

    async def _cancel_job(self, sid: str) -> None:
        try:
            await self._request_json(
                "POST",
                f"/services/search/jobs/{sid}/control",
                data={"action": "cancel"},
            )
        except Exception:
            pass

    async def get_job_results(
        self,
        sid: str,
        offset: int = 0,
        count: int | None = None,
    ) -> dict[str, Any]:
        """Fetch a page of results from an existing completed search job without re-running it."""
        if offset < 0:
            raise ValueError("offset must be >= 0.")
        limit = _clamp_max_results(count, self.config.max_results)
        results_resp = await self._request_json(
            "GET",
            f"/services/search/jobs/{sid}/results",
            params={"count": limit, "offset": offset},
        )
        results = results_resp.get("results", [])
        return {
            "sid": sid,
            "offset": offset,
            "requested_count": limit,
            "result_count": len(results),
            "results": results,
        }

    async def run_search(
        self,
        query: str,
        earliest: str = "-24h",
        latest: str = "now",
        max_results: int | None = None,
        offset: int = 0,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Validate, execute, poll, and return paginated results for any read-only SPL query."""
        validation = validate_spl_query(query, allow_unsafe=self.config.allow_unsafe_spl)
        if not validation.is_valid:
            raise ValueError(validation.error or "Invalid SPL query.")

        if offset < 0:
            raise ValueError("offset must be >= 0.")
        limit = _clamp_max_results(max_results, self.config.max_results)
        timeout = timeout_seconds if timeout_seconds is not None else self.config.timeout_seconds
        if timeout <= 0:
            raise ValueError("timeout_seconds must be > 0.")

        job_resp = await self._request_json(
            "POST",
            "/services/search/jobs",
            data={
                "search": validation.normalized_query,
                "earliest_time": earliest,
                "latest_time": latest,
                "exec_mode": "normal",
            },
        )
        sid = job_resp.get("sid")
        if not sid:
            raise SplunkAPIError(500, "Splunk did not return a search job SID.")

        deadline = time.monotonic() + timeout
        job_content: dict[str, Any] = {}
        while True:
            status_resp = await self._request_json("GET", f"/services/search/jobs/{sid}")
            entries = status_resp.get("entry", [])
            job_content = entries[0].get("content", {}) if entries else {}
            dispatch_state = str(job_content.get("dispatchState", "")).upper()
            is_done = bool(job_content.get("isDone", False))
            is_failed = bool(job_content.get("isFailed", False)) or dispatch_state == "FAILED"

            if is_failed:
                messages = job_content.get("messages", [])
                err_msg = "; ".join(
                    m.get("text", str(m)) if isinstance(m, dict) else str(m) for m in messages
                )
                raise SplunkAPIError(500, err_msg or f"Search job {sid} failed.")

            if is_done or dispatch_state == "DONE":
                break

            if time.monotonic() >= deadline:
                await self._cancel_job(sid)
                raise TimeoutError(
                    f"Search job {sid} timed out after {timeout}s and was cancelled."
                )

            if self._poll_interval > 0:
                await asyncio.sleep(self._poll_interval)

        results_resp = await self._request_json(
            "GET",
            f"/services/search/jobs/{sid}/results",
            params={"count": limit, "offset": offset},
        )
        results = results_resp.get("results", [])

        return {
            "sid": sid,
            "query": validation.normalized_query,
            "earliest_time": earliest,
            "latest_time": latest,
            "offset": offset,
            "dispatch_state": job_content.get("dispatchState", "DONE"),
            "scan_count": job_content.get("scanCount", 0),
            "event_count": job_content.get("eventCount", 0),
            "result_count": len(results),
            "run_duration": job_content.get("runDuration", 0.0),
            "warnings": validation.warnings,
            "results": results,
        }

    async def list_sourcetypes(
        self,
        index: str | None = None,
        earliest: str = "-24h",
        max_results: int = 50,
    ) -> dict[str, Any]:
        """List active sourcetypes via a fast metadata search."""
        index_filter = f"index={index}" if index else "index=*"
        limit = _clamp_max_results(max_results, self.config.max_results)
        spl = (
            f"| metadata type=sourcetypes where {index_filter} "
            f"| sort -totalCount | head {limit} "
            f"| table sourcetype totalCount firstTime lastTime recentTime"
        )
        return await self.run_search(spl, earliest=earliest, latest="now", max_results=limit)

    async def sample_events(
        self,
        index: str | None = None,
        sourcetype: str | None = None,
        search_filter: str | None = None,
        earliest: str = "-24h",
        count: int = 5,
    ) -> dict[str, Any]:
        """Return a small sample of raw events to inspect actual log formats and field names."""
        clauses: list[str] = []
        if index:
            clauses.append(f"index={index}")
        if sourcetype:
            clauses.append(f'sourcetype="{sourcetype}"')
        if search_filter and search_filter.strip():
            clauses.append(search_filter.strip())
        selector = " ".join(clauses) if clauses else "index=*"
        sample_count = max(1, min(int(count), 50))
        spl = f"search {selector} | head {sample_count}"
        return await self.run_search(spl, earliest=earliest, latest="now", max_results=sample_count)

    async def inspect_fields(
        self,
        index: str | None = None,
        sourcetype: str | None = None,
        base_search: str | None = None,
        earliest: str = "-24h",
        sample_limit: int = 200,
    ) -> dict[str, Any]:
        """Sample recent events (or an arbitrary base_search) and summarize fields via fieldsummary."""
        if base_search and base_search.strip():
            selector = base_search.strip()
        else:
            clauses: list[str] = []
            if index:
                clauses.append(f"index={index}")
            if sourcetype:
                clauses.append(f'sourcetype="{sourcetype}"')
            selector = " ".join(clauses) if clauses else "index=*"

        sample = max(1, min(int(sample_limit), 1000))
        spl = (
            f"search {selector} | head {sample} | fieldsummary maxvals=5 "
            "| table field count distinct_count numeric_count values"
        )
        return await self.run_search(spl, earliest=earliest, latest="now", max_results=200)

    async def list_saved_searches(
        self,
        app: str | None = None,
        name_filter: str | None = None,
        alerts_only: bool = False,
    ) -> list[dict[str, Any]]:
        """List saved searches and correlation alerts."""
        payload = await self._request_json(
            "GET", "/services/saved/searches", params={"count": 0}
        )
        items: list[dict[str, Any]] = []
        needle = name_filter.lower() if name_filter else None

        for entry in payload.get("entry", []):
            name = entry.get("name", "")
            content = entry.get("content", {})
            acl = entry.get("acl", {})
            entry_app = acl.get("app", "")
            is_alert = bool(content.get("alert_type")) or str(content.get("is_scheduled")) == "1"

            if app and entry_app != app:
                continue
            if needle and needle not in name.lower():
                continue
            if alerts_only and not is_alert:
                continue

            items.append(
                {
                    "name": name,
                    "app": entry_app,
                    "owner": acl.get("owner", ""),
                    "disabled": bool(content.get("disabled", False)),
                    "is_scheduled": str(content.get("is_scheduled", "0")) == "1",
                    "cron_schedule": content.get("cron_schedule", ""),
                    "search": content.get("search", ""),
                }
            )
        return sorted(items, key=lambda s: s["name"])

    async def get_triggered_alerts(self, count: int = 50) -> list[dict[str, Any]]:
        """Fetch recently fired Splunk alerts."""
        limit = _clamp_max_results(count, self.config.max_results)
        payload = await self._request_json(
            "GET", "/services/alerts/fired_alerts", params={"count": limit}
        )
        alerts: list[dict[str, Any]] = []
        for entry in payload.get("entry", []):
            content = entry.get("content", {})
            alerts.append(
                {
                    "name": entry.get("name", ""),
                    "triggered_alerts": content.get("triggered_alert_count", 0),
                    "severity": content.get("severity", ""),
                    "trigger_time": content.get("trigger_time_rendered", ""),
                    "sid": content.get("sid", ""),
                }
            )
        return alerts

    async def health_check(self) -> dict[str, Any]:
        """Verify Splunk authentication, TLS connectivity, and metadata discovery."""
        context = await self._request_json("GET", "/services/authentication/current-context")
        entries = context.get("entry", [])
        user_content = entries[0].get("content", {}) if entries else {}
        metadata = await self.load_metadata(force=True)
        return {
            "status": "ok",
            "config": self.config.safe_summary(),
            "user": user_content.get("username", "unknown"),
            "roles": user_content.get("roles", []),
            "discovered": {
                "indexes": len(metadata["indexes"]),
                "datamodels": len(metadata["datamodels"]),
                "apps": len(metadata["apps"]),
            },
            "warnings": metadata["warnings"],
        }
