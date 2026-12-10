---
artifact: host-repo-mapping
schema_version: "2.0"
---

# Host → repo/service mapping

Lets parvsec correlate a live-target finding (blackbox lane) with the source
that serves it (code lane). This is what makes `hybrid` mode useful: a blackbox
IDOR on `api.example.com/v1/accounts/{id}` becomes a code finding in the
handler that lacks the ownership check.

## Mapping

| Hostname / path prefix | Repo or service | Language | Notes |
|:--|:--|:--|:--|
