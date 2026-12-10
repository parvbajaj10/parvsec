---
artifact: severity-overrides
schema_version: "2.0"
severity_source: parvsec-default   # parvsec-default | cvss-3.1 | program-table | client-scale
---

# Severity overrides

Deviations from the shipped `data/severity-matrix.md` for this engagement.

## Rules

<!-- Format:
- **when:** <condition - cwe, asset class, endpoint pattern>
  **then:** <new severity>
  **because:** <justification>

Examples:
- when: CWE-639 (IDOR) on any endpoint under /public/
  then: Low
  because: all data under /public/ is intentionally world-readable

- when: any authorization gap on a payment or transfer path
  then: Critical
  because: direct financial loss, no compensating control
-->

## Program severity table

For bug bounty: paste the program's own severity/bounty table here so reports
speak the triager's language instead of ours.
