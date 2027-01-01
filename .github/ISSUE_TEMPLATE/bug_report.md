name: Bug report
description: Report a bug or unexpected behavior in splunk-mcp
labels: ["bug"]
body:
  - type: markdown
    attributes:
      value: |
        Thanks for reporting an issue! Please redact any Splunk URLs, tokens, passwords, and sensitive event data.
  - type: textarea
    id: summary
    attributes:
      label: What happened?
      description: Clear description of the bug and what you expected.
    validations:
      required: true
  - type: textarea
    id: repro
    attributes:
      label: Steps to reproduce
      placeholder: |
        1. MCP client used (Claude Desktop / Cursor / VS Code / Antigravity)
        2. Tool or resource called
        3. Redacted output or stderr log
    validations:
      required: true
  - type: input
    id: environment
    attributes:
      label: Environment
      placeholder: "macOS / Linux, Python 3.12, Splunk 9.x, splunk-mcp 1.0.0"
