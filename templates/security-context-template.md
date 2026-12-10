---
artifact: security-context
producer: context-builder
schema_version: "1.0"
repo: "{repo-name}"
scan_date: "{ISO date}"
---

# Security Context: {repo-name}

## Tech Stack

| Language | Framework | Build System | Version |
|:---------|:----------|:-------------|:--------|
| {lang} | {framework} | {build} | {version} |

## Applicable Reviewers

- [ ] java-kotlin-reviewer
- [ ] typescript-react-reviewer
- [ ] python-reviewer
- [ ] terraform-reviewer
- [ ] api-authz-reviewer (always if backend API)
- [ ] secrets-crypto-reviewer (always)
- [ ] dependency-reviewer (if dependency manifests exist)

## Entry Points

### HTTP Endpoints

| Method | Path | Controller/Handler | Auth Required | File |
|:-------|:-----|:-------------------|:--------------|:-----|
| {method} | {path} | {handler} | {yes/no} | {file:line} |

### Message Consumers

| Queue/Topic | Handler | File |
|:------------|:--------|:-----|
| {name} | {handler} | {file:line} |

### Scheduled Tasks

| Schedule | Handler | File |
|:---------|:--------|:-----|
| {cron/interval} | {handler} | {file:line} |

## Trust Boundaries

| Boundary | From | To | Enforcement |
|:---------|:-----|:---|:------------|
| {name} | {zone} | {zone} | {mechanism at file:line} |

## Authentication & Authorization

- **Mechanism**: {JWT / session / OAuth / API key}
- **Validation location**: {file:line}
- **Role model**: {RBAC / ABAC / custom}
- **Public endpoints**: {list}
- **Auth config file**: {file:line}

## Sensitive Data

| Data Type | Fields | Models/Tables | Exposed in API | Logged |
|:----------|:-------|:--------------|:---------------|:-------|
| PII | {fields} | {models} | {yes/no} | {yes/no} |
| Financial | {fields} | {models} | {yes/no} | {yes/no} |
| Credentials | {fields} | {models} | {yes/no} | {yes/no} |

## External Integrations

| Service | Type | Client Library | Config Location |
|:--------|:-----|:---------------|:----------------|
| {name} | {DB/API/queue/cache} | {library} | {file:line} |

## Key Files for Security Review

| File | Security Relevance |
|:-----|:-------------------|
| {path} | {why this file matters} |
