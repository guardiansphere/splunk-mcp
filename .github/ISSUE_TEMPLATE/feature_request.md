name: Feature request
description: Suggest a new MCP tool, resource, prompt, or SPL translation improvement
labels: ["enhancement"]
body:
  - type: textarea
    id: use_case
    attributes:
      label: Use case
      description: What Splunk workflow or investigation problem would this solve?
    validations:
      required: true
  - type: textarea
    id: proposal
    attributes:
      label: Proposed solution
      description: Describe the tool/resource/prompt schema or behavior you'd like.
    validations:
      required: true
