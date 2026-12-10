---
artifact: ci-audit-layout
schema_version: "2.0"
---

# CI audit workspace layout

Consumed by `github-actions-reviewer`. Without this file the reviewer runs in
single-repo mode: it audits the workflows of the repo under scan and skips
cross-repo caller-chain tracing.

- **Workflow mirror root:**   dir holding one subdirectory per repo, each with that repo's `.github/workflows/`
- **Reusable-workflow repo:** the repo holding shared/reusable workflows and composite actions
- **Repo source root:**       where full repo checkouts live, for downstream-script inspection
- **API context files:**      optional `_meta.json` / `_org-context.json` from the GitHub API
- **Estate size:**            approximate repo count, so the reviewer can scope its own runtime
