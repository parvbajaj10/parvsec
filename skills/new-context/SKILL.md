---
name: new-context
description: >-
  Scaffold a new engagement context pack from the template. Creates the pack
  directory, copies context.md and its support files, and prints the export line
  needed to activate it. Use this at the start of any new client, bug bounty
  target, CTF event, or personal assessment.
---

# /parvsec:new-context

```
/parvsec:new-context <slug>
/parvsec:new-context <slug> --type bug-bounty
/parvsec:new-context <slug> --type ctf --lanes ctf
/parvsec:new-context <slug> --dir ~/.parvsec/contexts
```

## What it does

1. Copies `contexts/_template/` to `${dir:-~/.parvsec/contexts}/<slug>/`
2. Sets `context_id: <slug>` and `created:` to today
3. Sets `engagement_type` and the `lanes` flags from `--type`:

   | `--type` | lanes enabled | notes |
   |:--|:--|:--|
   | `code-audit` | code | default; no live target |
   | `bug-bounty` | code, blackbox | blackbox still needs §1 authorization filled |
   | `client-pentest` | code, blackbox | fill §1 from the SOW |
   | `personal` | code, blackbox | you own it; still record the basis |
   | `ctf` | ctf | fill §16 |
   | `employer` | code | internal source review |
   | `research` | code | OSS you do not own; no live testing |

4. Prints the activation line:

   ```bash
   export PARVSEC_CONTEXT_PACK=~/.parvsec/contexts/<slug>
   ```

5. Reminds you which sections gate which lanes:
   - `blackbox` refuses to run without §1 (authorization) and §2 (scope)
   - `ctf` refuses without §16 (platform config)
   - `code` runs with an empty pack - every org fact is just `[ASSUMED]`

## Then

Fill `context.md`. It is the file that makes the same engine behave correctly
for a different target, so the time spent here is what stops findings being
mis-severitied or out of scope. Section 17 is a running log - a second pass
reads it before re-testing.
