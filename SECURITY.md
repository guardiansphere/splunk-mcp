# Security Policy

## Recommended Splunk Configuration

- **Use a dedicated read-only service account / token:** Grant only search and metadata read capabilities (`search`, list indexes/datamodels/lookups/macros/saved searches). Do **not** grant `delete_by_keyword`, `admin_all_objects`, or write capabilities.
- **Keep TLS verification enabled:** `SPLUNK_VERIFY_SSL=true` is enforced by default. For private enterprise CAs, configure `SPLUNK_CA_BUNDLE=/path/to/ca.pem` rather than disabling verification.
- **Read-only SPL guardrails:** By default (`SPLUNK_ALLOW_UNSAFE_SPL=false`), `splunk-mcp` blocks mutating, destructive, and external side-effect commands (`delete`, `outputlookup`, `outputcsv`, `outputtext`, `collect`, `mcollect`, `meventcollect`, `tscollect`, `sendemail`, `sendalert`, `script`, `runshellscript`, `dbxoutput`, `dump`), including inside subsearches `[ ... ]`. Read/search commands such as `rest`, `savedsearch`, `loadjob`, `map`, `tstats`, `mstats`, and `inputlookup` are permitted—so your Splunk role's RBAC remains the authoritative access boundary.
- **Protect `.env`:** Never commit `.env` or paste Splunk tokens into issues or pull requests.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) or email `kyasser19@gmail.com`. We aim to respond within 72 hours.
