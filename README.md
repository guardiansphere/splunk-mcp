# Splunk MCP Server

An **AI-native, non-deterministic Model Context Protocol (MCP) server** for Splunk. Connect **Claude Desktop**, **Cursor**, **VS Code**, **ChatGPT**, or **Antigravity** directly to Splunk so the AI can dynamically explore your real environment (indexes, sourcetypes, sample events, fields, datamodels, lookups, macros, saved searches) and write custom SPL to search **anything and everything**—no canned templates or rigid keyword matchers.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green.svg)](LICENSE)
[![CI](https://github.com/guardiansphere/splunk-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/guardiansphere/splunk-mcp/actions/workflows/ci.yml)

---

## Why AI-Native & Non-Deterministic?

Instead of hardcoded English → SPL templates that only handle a handful of guesses, `splunk-mcp` gives your AI assistant:

- **Full dynamic discovery** (`get_search_context`, `list_indexes`, `list_sourcetypes`, `sample_events`, `inspect_fields`, `get_datamodel_schema`, `list_lookups`, `list_macros`, `list_saved_searches`).
- **Unrestricted read-only SPL execution** (`run_spl_search` + `get_job_results` pagination) supporting events, metrics (`mstats`), datamodels (`tstats`), lookups (`inputlookup`), saved searches (`savedsearch`), job reuse (`loadjob`), subsearches (`map`, `join`, `multisearch`), REST introspection (`rest`), and more.
- **Built-in server `instructions`** returned during MCP `initialize` so clients immediately know how to discover schema, sample real logs, and iterate custom SPL.
- **Safe by default:** TLS verification enabled (`SPLUNK_CA_BUNDLE` supported), Bearer token or Basic auth, and write/destructive SPL commands blocked—even inside subsearches `[ ... ]`.
- **Resilient & fast:** Lazy TTL-cached metadata discovery, partial-RBAC tolerance (a 403 on one endpoint never crashes startup), automatic search-job cancellation on timeout, and zero secret leaks.

---

## Quickstart (60 Seconds)

```bash
git clone https://github.com/guardiansphere/splunk-mcp.git
cd splunk-mcp

make install            # creates .venv and installs splunk-mcp + pytest
cp .env.example .env    # add SPLUNK_URL and SPLUNK_TOKEN (or username/password)
make check              # verifies auth, TLS, connectivity, and metadata discovery
```

You can also run the backward-compatible launcher directly: `python3 splunk_mcp.py`.

---

## MCP Client Configuration

### Claude Desktop
`~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):
```json
{
  "mcpServers": {
    "splunk": {
      "command": "/absolute/path/to/splunk-mcp/.venv/bin/splunk-mcp",
      "env": {
        "SPLUNK_URL": "https://splunk.example.com:8089",
        "SPLUNK_TOKEN": "YOUR_READONLY_TOKEN",
        "SPLUNK_VERIFY_SSL": "true"
      }
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "splunk": {
      "command": "/absolute/path/to/splunk-mcp/.venv/bin/splunk-mcp",
      "env": {
        "SPLUNK_URL": "https://splunk.example.com:8089",
        "SPLUNK_TOKEN": "YOUR_READONLY_TOKEN"
      }
    }
  }
}
```

### VS Code / GitHub Copilot (`.vscode/mcp.json`)
```json
{
  "servers": {
    "splunk": {
      "type": "stdio",
      "command": "/absolute/path/to/splunk-mcp/.venv/bin/splunk-mcp",
      "env": {
        "SPLUNK_URL": "https://splunk.example.com:8089",
        "SPLUNK_TOKEN": "YOUR_READONLY_TOKEN"
      }
    }
  }
}
```

### Antigravity / OpenAI-compatible MCP clients
```json
{
  "mcpServers": {
    "splunk": {
      "command": "/absolute/path/to/splunk-mcp/.venv/bin/splunk-mcp",
      "args": []
    }
  }
}
```
*(When `env` is omitted, `splunk-mcp` loads `.env` from the repository root or current working directory.)*

---

## Tools, Resources & Prompts

### Tools (13)

| Tool | Purpose | Key Parameters |
| :--- | :--- | :--- |
| `run_spl_search` | Execute **any** read-only SPL (events, metrics, datamodels, lookups, saved searches, `rest`, etc.) | `query`, `earliest`, `latest`, `max_results`, `offset`, `timeout_seconds` |
| `get_job_results` | Paginate additional rows from an existing job SID without re-running it | `sid`, `offset`, `count` |
| `get_search_context` | Unified discovery snapshot (indexes, datamodels, apps, lookups, KV Store, macros, warnings) | `refresh` |
| `list_indexes` | List event & metric indexes with counts, size, and time ranges | `include_internal`, `filter`, `datatype` |
| `list_sourcetypes` | Discover active sourcetypes via fast `\| metadata` query | `index`, `earliest`, `max_results` |
| `sample_events` | Fetch a few real events to inspect log format and fields before writing complex SPL | `index`, `sourcetype`, `search_filter`, `earliest`, `count` |
| `inspect_fields` | Summarize fields & top values on an index/sourcetype or any custom `base_search` | `index`, `sourcetype`, `base_search`, `earliest`, `sample_limit` |
| `get_datamodel_schema` | List datamodels or inspect objects and fields for a specific datamodel | `name`, `refresh` |
| `list_lookups` | List CSV lookup files and KV Store collections (for `\| inputlookup`) | *(none)* |
| `list_macros` | List search macros with definitions and arguments | `name_filter` |
| `list_saved_searches` | List saved searches and alerts (with SPL definitions) | `app`, `name_filter`, `alerts_only` |
| `get_triggered_alerts` | Fetch recently fired Splunk alerts | `count` |
| `validate_spl` | Check if an SPL query passes read-only guardrails without running it | `query` |

### Resources (5)

| URI | Content |
| :--- | :--- |
| `splunk://context` | Unified environment snapshot (indexes, datamodels, apps, lookups, macros, warnings) |
| `splunk://metadata` | Alias of `splunk://context` for backward compatibility |
| `splunk://indexes` | Discovered index inventory (event and metric) |
| `splunk://saved-searches` | Saved searches and alert definitions |
| `splunk://lookups` | CSV lookup tables and KV Store collections |

### Prompts (4)

| Prompt | Arguments | Purpose |
| :--- | :--- | :--- |
| `search_anything` | `goal`, `earliest` | Open-ended workflow: discover schema → sample logs → iterate custom SPL |
| `investigate_user` | `username`, `earliest` | Guided user compromise & authentication investigation |
| `investigate_host` | `host`, `earliest` | Guided endpoint, process, and network triage |
| `triage_recent_alerts` | `count` | Guided triage of recently fired alerts |

---

## Architecture

```mermaid
flowchart LR
    Client["MCP Client\n(Claude · Cursor · VS Code · Antigravity)"] <-->|"JSON-RPC 2.0 over stdio\n(includes instructions)"| Proto["protocol.py\n(MCP Stdio Transport)"]
    Proto --> Server["server.py\n(13 Tools · 5 Resources · 4 Prompts)"]
    Server --> Safety["safety.py\n(Blocks Writes/Deletes Only)"]
    Server --> ClientHTTP["client.py\n(Async httpx · Pagination · TTL Cache)"]
    ClientHTTP <-->|"HTTPS (TLS verified)\nBearer / Basic Auth"| Splunk["Splunk REST API (:8089)"]
```

---

## Read-Only SPL Guardrails

By default (`SPLUNK_ALLOW_UNSAFE_SPL=false`), `splunk-mcp` blocks **only** mutating, destructive, or external side-effect commands—including inside subsearches `[ ... ]`:

`delete`, `outputlookup`, `outputcsv`, `outputtext`, `collect`, `mcollect`, `meventcollect`, `tscollect`, `sendemail`, `sendalert`, `script`, `runshellscript`, `dbxoutput`, `dump`.

All read/search commands are **allowed**, including `search`, `tstats`, `mstats`, `inputlookup`, `metadata`, `rest`, `savedsearch`, `loadjob`, `map`, `multisearch`, `join`, `union`, `transaction`, `rex`, `spath`, and `timechart`. Quoted literals such as `search "delete failed"` are allowed cleanly. See [SECURITY.md](SECURITY.md) for least-privilege Splunk token guidance.

---

## Configuration Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SPLUNK_URL` | *(required)* | Base management API URL (e.g., `https://splunk.example.com:8089`) |
| `SPLUNK_TOKEN` | `""` | Splunk Bearer auth token (recommended) |
| `SPLUNK_USERNAME` | `""` | Fallback Basic auth username |
| `SPLUNK_PASSWORD` | `""` | Fallback Basic auth password |
| `SPLUNK_VERIFY_SSL` | `true` | Verify TLS certificates (`true`/`false`) |
| `SPLUNK_CA_BUNDLE` | `""` | Optional path to a custom CA certificate bundle |
| `SPLUNK_TIMEOUT_SECONDS` | `60` | Default HTTP & search job polling timeout |
| `SPLUNK_MAX_RESULTS` | `100` | Default page size per search (hard-capped at `1000`) |
| `SPLUNK_METADATA_TTL_SECONDS` | `300` | Cache TTL for discovered indexes, datamodels, and apps |
| `SPLUNK_ALLOW_UNSAFE_SPL` | `false` | Set `true` only if you intentionally need write/side-effect commands |
| `SPLUNK_LOG_LEVEL` | `INFO` | Logging level written strictly to `stderr` |

---

## Troubleshooting

- **Client hangs or fails to start:** Run `make check` (`splunk-mcp --check`). All logs go to `stderr` so `stdout` stays valid JSON-RPC 2.0.
- **Self-signed / corporate TLS certificate:** Set `SPLUNK_CA_BUNDLE=/path/to/ca.pem` in `.env`.
- **403 on lookups, macros, apps, or datamodels:** Handled gracefully—`get_search_context` records a warning and keeps working with every endpoint your token can access.
- **Large result sets:** Call `get_job_results` with increasing `offset` values using the `sid` returned by `run_spl_search`.

---

## Development

```bash
make install   # create .venv and install dev dependencies
make test      # run offline pytest suite (zero live Splunk calls)
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under [Apache-2.0](LICENSE).
