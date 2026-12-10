# Engagement patterns

Drop target-specific vulnerability patterns here as `<name>/SKILL.md`.

Reviewers discover patterns by **lane**, not by a hardcoded list, so adding a
file here is all that is needed - no prompt edits.

Required frontmatter:

```yaml
name: my-pattern              # must equal the directory name
reviewer_lane: api-authz-reviewer   # which reviewer picks this up
status: active                # active | draft | retired
cwe: ["CWE-639"]
applicable_languages: ["java", "kotlin"]
applicable_frameworks: ["spring-boot"]
provenance: pack             # pack | generic
```

Valid `reviewer_lane` values are any agent under the plugin's `agents/`, e.g.
`api-authz-reviewer`, `java-kotlin-reviewer`, `typescript-react-reviewer`,
`python-reviewer`, `terraform-reviewer`, `secrets-crypto-reviewer`,
`dependency-reviewer`, `messaging-reviewer`, `github-actions-reviewer`,
`blackbox-web-reviewer`, `blackbox-api-reviewer`.

Patterns here are unioned with the plugin's shipped `data/patterns/`. On a name
collision the pack wins, which is how you override a generic pattern.
