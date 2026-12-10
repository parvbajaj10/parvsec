# Generated Skills

This directory is populated at runtime by `/parvsec:generate-patterns`. Drafts produced from the Jira security board land here; promote a draft into `data/patterns/` only after reviewing it for:

- groundedness in concrete code evidence
- narrow enough to encode a repeatable check (not a narrative)
- non-overlapping with existing approved skills

The directory ships empty; populate it for your own org by syncing Jira (`/parvsec:sync-history`) and then running `/parvsec:generate-patterns`.
