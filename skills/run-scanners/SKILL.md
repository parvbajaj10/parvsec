---
name: run-scanners
description: >-
  Run external security tooling against the current target and fold the results
  into the parvsec finding set. Discovers connected MCP servers (Semgrep, Socket,
  Wiz, Cloudflare, Datadog, Metabase) and installed CLI scanners, picks the ones
  relevant to the detected stack, normalizes output into the standard finding
  schema, and reports what could not be run.
---

# /parvsec:run-scanners

```
/parvsec:run-scanners                        # everything relevant to the stack
/parvsec:run-scanners --only semgrep,socket
/parvsec:run-scanners --list                 # show availability, run nothing
/parvsec:run-scanners --scope changed        # PR diff paths only
/parvsec:run-scanners --exploitability       # platform MCPs only, to rate existing findings
```

Runs `tool-runner`. Composes with any lane - most useful **after** a scan, so
scanner output corroborates reviewer findings rather than competing with them.

## What it adds over the reviewers

The reviewers reason about code. Scanners bring three things reasoning cannot:

1. **Breadth** - every dependency against every known CVE, every file against
   thousands of rules.
2. **Machine evidence** - a SARIF trace, an SBOM, a real WAF configuration.
3. **Live signal** - Datadog can say whether the suspicious endpoint is actually
   being called in production; Metabase can say how many records an issue
   touches. That converts a guessed severity into a measured one.

## What it deliberately does not do

- **No scanner verdict is trusted.** Every `EXT-` finding goes through
  `verify-evidence.py` (snippets must be literally present at the claimed lines
  - this is what catches stale scanner output) and then through
  `finding-judge`. A tool claiming HIGH confidence is an input, not a decision.
- **Scanner severity stays separate** from parvsec severity. The tool's rating
  is a rule property; ours is an impact judgement made with the context pack.
- **Platform MCPs are read-only.** It will read a WAF config and recommend a
  change. It will not make one.
- **No silent uploads.** Anything that would send target code to a vendor is
  checked against the pack's rules of engagement first, and local rulesets are
  preferred when in doubt.

## Coverage honesty

The most important output is `security-review/scanners/summary.json`, and
specifically its `tools_unavailable` and `tools_failed` lists. A report that
omits a whole class of check reads as "clean there" - so anything that could not
run is stated explicitly in the report's coverage section.

## Output

```
security-review/scanners/
  availability.json      what was found / missing / skipped, with reasons
  summary.json           per-tool status, counts, durations, coverage note
  <tool>/results.sarif   raw output, verbatim
  <tool>/version.txt     tool + ruleset version, for reproducibility
security-review/findings/EXT-*.md
```
