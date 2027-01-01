# Contributing to splunk-mcp

Thanks for contributing! Everything in the test suite runs offline using `httpx.MockTransport`, so you do not need a live Splunk instance to contribute.

## Setup

```bash
git clone https://github.com/guardiansphere/splunk-mcp.git
cd splunk-mcp
make install
source .venv/bin/activate
make test
```

## Guidelines

- **Protect stdout:** MCP stdio servers must send only JSON-RPC 2.0 messages to `stdout`. All logging goes strictly to `stderr`.
- **Keep read-only safe by default:** Any query execution should flow through `validate_spl_query()` in `src/splunk_mcp/safety.py`.
- **Never disable TLS by default:** Keep `verify_ssl=True` unless explicitly overridden by `SPLUNK_VERIFY_SSL=false` or `SPLUNK_CA_BUNDLE`.
- **Write offline tests:** Mock Splunk REST responses using `httpx.MockTransport` inside `tests/`.
- **Avoid leaking secrets:** Never log tokens, passwords, or Authorization headers.
