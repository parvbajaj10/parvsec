# MCP servers for HackerOne and Bugcrowd: feasibility and design

Status: design only. No code, no manifest change. Author pass: 2026-09-03.

## Question

Should parvsec ship local MCP server(s) wrapping the HackerOne and Bugcrowd
researcher surfaces, so the agent can persist a session and operate the front of
a bug-bounty engagement itself: read autonomously (programs, scope, hacktivity,
own report state), write only under explicit per-action human approval (submit
report, add comment/attachment)?

The MCP is an **input source** for the blackbox lane. It feeds the same context
pack `context-harvester` (Mode 2) writes today, then hands off to the existing
`recon-mapper -> blackbox reviewers -> judge` pipeline. It is not a new lane.

## Verdict per platform

| Platform | Verdict | One-line reason |
|:--|:--|:--|
| **HackerOne** | **BUILD** | Official, documented Hacker API. Stable Basic-auth token (no rotation). Automation is officially blessed. Session persistence is trivial. |
| **Bugcrowd** | **WRAP-SPA (read-only)** | No official researcher API exists. The official `api.bugcrowd.com` is customer/program-owner only. The headless-browser adapter over a session cookie is the only viable researcher path, and it should stay read-only. |

Blunt version: HackerOne is a clean, sanctioned API wrap and worth doing.
Bugcrowd has no researcher API at all, so the only path is the fragile SPA
adapter parvsec already has; wrapping it in an MCP is fine for read/recon but a
write/submit MCP on Bugcrowd is not worth the revoke risk and should be left to
the web UI.

---

## HackerOne: evidence

### Auth model (session persistence: trivial)

- **HTTP Basic auth.** The API Token *identifier* is the username and the token
  *value* is the password, sent in the `Authorization` header on every request.
  Example from the docs:
  `curl "https://api.hackerone.com/v1/hackers/reports/129329" -u "<IDENTIFIER>:<TOKEN>"`.
- **Personal token, created in Settings -> API Tokens.** It inherits the
  permissions of the group it is added to. Invalid token yields `401`.
- **Stable, not rotating.** It is a long-lived personal token valid until the
  user revokes it. There is no refresh endpoint and no `exp`. This is the key
  session-persistence implication: **no refresh machinery is needed at all.**
  The MCP just reads two secrets from the environment and does Basic auth.
- Base URL: `https://api.hackerone.com/`.

Sources:
[getting-started-hacker-api](https://api.hackerone.com/getting-started-hacker-api/),
[API Tokens help](https://docs.hackerone.com/en/articles/8544782-api-tokens),
[API Token help](https://docs.hackerone.com/en/articles/8410331-api-token).

### Rate limits

- Read: **600 requests / minute**.
- Write: **25 requests / 20 seconds**.
- `structured_scopes`: **50 requests / minute** (stricter).
- Over limit: `429`.

Comfortably above anything parvsec needs at `blackbox_max_rps` (default 2).

Source: [getting-started-hacker-api](https://api.hackerone.com/getting-started-hacker-api/).

### ToS on automation: officially sanctioned

HackerOne markets the Hacker API as "the industry's first hacker-powered API"
and explicitly endorses automating "repetitive manual tasks, such as submitting
reports through the UI or checking for updated status changes on reports," plus
querying "all assets in scope to integrate with your tools." Automated read and
initial report creation are the intended use. This removes the ToS grey zone
that dogs SPA scraping.

Source:
[How the Hacker API helps hackers automate workflows](https://www.hackerone.com/blog/how-industrys-first-hacker-powered-api-helps-hackers-automate-workflows).

### The hacker-facing REST surface

All paths under `https://api.hackerone.com`. Confirmed from
[Hacker Resources](https://api.hackerone.com/hacker-resources/) and
[Hacker Reference](https://api.hackerone.com/hacker-reference/).

READ (safe to run autonomously):

| Method | Path | Purpose |
|:--|:--|:--|
| GET | `/v1/hackers/programs` | Programs the account can access (paginated) |
| GET | `/v1/hackers/programs/{handle}` | One program's detail / policy |
| GET | `/v1/hackers/programs/{handle}/structured_scopes` | Structured in-scope assets (feeds pack §2 Scope) |
| GET | `/v1/hackers/programs/{handle}/weaknesses` | Accepted vuln categories (feeds severity calibration) |
| GET | `/v1/hackers/hacktivity` | Public disclosed reports, Lucene query syntax (recon / prior-art) |
| GET | `/v1/hackers/me/reports` | The hacker's own reports and their state |
| GET | `/v1/hackers/reports/{id}` | One report's full detail / state |
| GET | `/v1/hackers/payments/balance` `/earnings` `/payouts` | Financials (low value for parvsec, optional) |

WRITE (must be human-gated):

| Method | Path | Purpose |
|:--|:--|:--|
| POST | `/v1/hackers/report_intents` | Create a draft report intent |
| PUT | `/v1/hackers/report_intents/{id}` | Update a draft |
| POST | `/v1/hackers/report_intents/{id}/attachments` | Attach evidence to a draft |
| DELETE | `/v1/hackers/report_intents/{id}/attachments/{aid}` | Remove an attachment |
| DELETE | `/v1/hackers/report_intents/{id}` | Delete a draft |
| POST | `/v1/hackers/report_intents/{id}/submit` | **Convert draft -> live submission** |
| POST | `/v1/hackers/reports` | **Submit a report directly** |

The two-stage draft model (`report_intents` then `/submit`) is a gift for
safety: parvsec can compose a draft under one gated approval and the actual
irreversible submit is a *second*, separate gated action a human sees in full
before it goes live.

**Notable REST gap:** report comments / messaging and post-submission dialogue
are **not** in the REST hacker API. The only programmatic path to those is the
web UI's GraphQL endpoint (below). So `add_comment` is out of MVP.

### GraphQL option (with ToS caveat)

The HackerOne web UI runs on an internal GraphQL endpoint (`hackerone.com/graphql`)
that exposes more than the REST hacker API: report comment threads, richer
program data, the hacktivity feed with fields the REST route omits. HackerOne
provides **no public/bulk API for hacktivity** and changes the internal GraphQL
schema without notice.

- It authenticates with the **web session cookie**, not the Basic-auth API
  token, so it reintroduces exactly the rotating-cookie session problem that the
  REST token avoids.
- Using it is unsanctioned automation against an undocumented internal endpoint.
- **Recommendation: do not build on GraphQL for MVP.** If report-comment
  automation ever becomes worth it, treat it as a separate, explicitly
  ToS-flagged, cookie-session tool, never a default.

Sources:
[hacktivity has no bulk API note](https://apify.com/filakovsky/hackerone-scraper),
[HackerOne on its own GraphQL](https://www.hackerone.com/blog/how-graphql-bug-resulted-authentication-bypass).

---

## Bugcrowd: evidence

### There is no researcher API. Confirmed.

The official `https://api.bugcrowd.com` API is **customer / program-owner
facing**. Its resource collections are `submissions`, `programs`, `targets`,
`target_groups`, `program_brief`, `reward_range`, `organizations`, and the
`submissions` resource represents reports an organization **received** on its
program (the customer view: filter unblocked submissions, update submission
state, read PoC). Tokens are "provisioned on a per-user basis and provide
authorization to resources based on the user's role," but there is **no
researcher role surface**: nothing lets a researcher list programs to join, read
a scope-to-hack, or submit a vulnerability report as a hacker. Researcher
submission is documented only through the **web SPA / embedded forms** ("Report
Vulnerability" button).

Sources:
[API getting-started](https://docs.bugcrowd.com/api/getting-started/),
[API usage](https://docs.bugcrowd.com/api/usage/),
[Reporting a bug (web UI)](https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/),
[Submitting via embedded form](https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/submitting-vulnerability-using-embedded-form/).

### So the researcher path is SPA-only, and parvsec already has it

`scripts/bugcrowd-adapter.py` is the correct and only viable pattern:

- **List:** `GET https://bugcrowd.com/engagements.json?category=bug_bounty&sort_by=promoted&sort_direction=desc&page=N`.
  This is an **internal SPA JSON endpoint**, not an official API. It returns
  `{engagements:[{name, briefUrl, rewardSummary, industryName, scopeRank,
  accessStatus, isPrivate}]}`. Auth is the browser session cookie sent as a
  `Cookie:` header.
- **Brief / scope:** it does **not** scrape a private API. It renders
  `https://bugcrowd.com/engagements/{slug}` in headless Chrome via Playwright and
  reads the rendered text, then splits in-scope / out-of-scope host regions. This
  is deliberately the robust path: the page renders exactly as a researcher's
  would, so it survives internal-API churn that a JSON-scrape would not.
- Cookie jar is a `name=val; ...` header line or a Netscape file, referenced by
  path via `PARVSEC_BUGCROWD_COOKIE_JAR`, never committed.

### Session model: rotating cookie behind Cloudflare (the hard part)

Bugcrowd sits behind Cloudflare, uses session cookies that rotate, and enforces
CSRF on state-changing requests. This is precisely the fragile model
`scripts/ctf-session.py` was built to survive, and the revoke hazards are ones
parvsec has **already hit live on codelivly**:

- **single-active-session:** a new login elsewhere can invalidate the jar.
- **dual-refresher reuse-revoke:** two things spending the same rotating refresh
  token trips anti-abuse reuse-detection and revokes the **whole** session
  family. This is the exact failure `--refresh-lock` exists to prevent.
- **tab-left-open:** an open browser tab silently rotating the session competes
  with the automated client.

### ToS on automation for researchers

Bugcrowd offers researchers **no** sanctioned automation API. Driving the
internal `engagements.json` endpoint and rendering brief pages is unsanctioned,
Cloudflare-gated, and can break on any front-end change. This is tolerable for
low-rate **read/recon** with a human in the loop; it is not a foundation for an
automated write path.

---

## MCP design

Two separate small local **stdio** MCP servers (Python, `mcp` SDK), bundled in
the parvsec plugin. Kept separate because their auth, ToS posture, and risk
profiles are opposite.

### Transport and packaging

- Claude Code plugins bundle MCP servers two ways: **`.mcp.json` at the plugin
  root** (recommended) or an inline `mcpServers` field in `plugin.json`. Paths
  use `${CLAUDE_PLUGIN_ROOT}` so they are portable.
  Sources:
  [Plugins reference](https://code.claude.com/docs/en/plugins-reference),
  [mcp-integration SKILL](https://github.com/anthropics/claude-code/blob/main/plugins/plugin-dev/skills/mcp-integration/SKILL.md).
- Sketch (`.mcp.json`):

  ```json
  {
    "mcpServers": {
      "parvsec-hackerone": {
        "command": "python3",
        "args": ["${CLAUDE_PLUGIN_ROOT}/scripts/mcp/h1_server.py"],
        "env": {
          "H1_API_IDENTIFIER": "${H1_API_IDENTIFIER}",
          "H1_API_TOKEN": "${H1_API_TOKEN}"
        }
      },
      "parvsec-bugcrowd": {
        "command": "python3",
        "args": ["${CLAUDE_PLUGIN_ROOT}/scripts/mcp/bugcrowd_server.py"],
        "env": { "PARVSEC_BUGCROWD_COOKIE_JAR": "${PARVSEC_BUGCROWD_COOKIE_JAR}" }
      }
    }
  }
  ```

- **The servers are thin.** HackerOne wraps the REST API directly. Bugcrowd
  imports the existing `bugcrowd-adapter.py` functions (`cmd_list`, `read_brief`,
  `cmd_make_context`) and the `ctf-session.py` refresh discipline. No logic is
  reinvented; the MCP is a tool-shaped skin over machinery that already exists
  and is already tested under `tests/`.

### Where credentials live (matches safety invariant #4)

- HackerOne: `H1_API_IDENTIFIER` + `H1_API_TOKEN` as env (or `userConfig`
  `sensitive: true` fields, mirroring `ctf_token`). Never in a report artefact,
  run-state file, or context pack. Only the env var *name* is ever recorded.
- Bugcrowd: `PARVSEC_BUGCROWD_COOKIE_JAR` is a **path** to a chmod-600 jar (the
  adapter's existing convention; `ctf_cookie_jar` is already modelled this way in
  `userConfig` as non-sensitive path). Cookie values never leave the jar file.

### HackerOne MCP: `parvsec-hackerone`

READ tools (autonomous, no gate):

| Tool | Wraps | Returns |
|:--|:--|:--|
| `h1_list_programs` | GET `/programs` | accessible programs |
| `h1_get_program` | GET `/programs/{handle}` | program detail / policy |
| `h1_get_program_scope` | GET `/programs/{handle}/structured_scopes` | structured in-scope assets |
| `h1_get_program_weaknesses` | GET `/programs/{handle}/weaknesses` | accepted vuln categories |
| `h1_search_hacktivity` | GET `/hacktivity?queryString=...` | disclosed reports (Lucene) |
| `h1_list_my_reports` | GET `/me/reports` | own reports + state |
| `h1_get_report` | GET `/reports/{id}` | one report detail |

WRITE tools (default-BLOCKED, per-action human approval):

| Tool | Wraps | Risk |
|:--|:--|:--|
| `h1_create_report_intent` | POST `/report_intents` | draft, reversible, still gated |
| `h1_update_report_intent` | PUT `/report_intents/{id}` | draft edit |
| `h1_add_attachment` | POST `/report_intents/{id}/attachments` | uploads evidence |
| `h1_submit_report` | POST `/report_intents/{id}/submit` (or POST `/reports`) | **irreversible live submission** |

`add_comment` is intentionally absent (REST does not expose it; GraphQL-only,
out of scope).

### Bugcrowd MCP: `parvsec-bugcrowd`

READ tools (autonomous, no gate):

| Tool | Wraps | Returns |
|:--|:--|:--|
| `bc_list_programs` | `bugcrowd-adapter.py` list (`engagements.json`) | accessible bug-bounty programs |
| `bc_get_program_brief` | `bugcrowd-adapter.py` `read_brief` (Playwright render) | scope, RoE, safe-harbor, disclosure |
| `bc_make_context_pack` | `bugcrowd-adapter.py` `make-context` | writes a §1/§2 pack to a local path for human review |

WRITE tools:

| Tool | Status |
|:--|:--|
| `bc_submit_report` | **NOT in MVP. Recommend never.** SPA-internal endpoint behind CSRF + Cloudflare, fragile, and every automated write competes with the rotating session (revoke hazard). Researcher submission stays in the web UI. |

Bugcrowd's MCP value is read/recon only. That is honest and it is enough:
list -> brief -> context pack -> hand to the blackbox lane.

---

## Session-persistence model

| | HackerOne | Bugcrowd |
|:--|:--|:--|
| Credential | stable personal API token | rotating session cookie |
| Refresh | **none needed** | reuse `ctf-session.py` token/refresh |
| Machinery | Basic-auth header, that is all | proactive + SAFE refresh, `--refresh-lock` |
| Revoke risk | only on manual revoke | single-active-session, dual-refresher, tab-left-open |

Bugcrowd MCP session rules, lifted directly from what `ctf-session.py` already
enforces:

1. On each call, read the jar, refresh **only** when needed, and persist a
   rotation **only** on a genuine 2xx with non-empty cookies (a failed refresh
   never wipes the jar; atomic chmod-600 write).
2. **Honor `--refresh-lock`.** If a browser session owns rotation (an open tab,
   or a `browser-driver.py` session holding the lock), the MCP must **not** also
   refresh. It rides the current cookie if it has any positive TTL and otherwise
   waits for release. This is the single most important guard: it is what
   prevents the whole-session reuse-revoke observed on codelivly.
3. Never dual-run the MCP and an interactive browser tab against the same
   Bugcrowd account without the lock held by exactly one of them.

HackerOne needs none of this. Store the token, send the header, done.

---

## Safety gating (non-negotiable)

These mirror the plugin's existing safety invariants (CLAUDE.md 1 through 6) and
the `ctf-hint-guard.py` gate pattern. State them in the server code and the
orchestrator prompt.

1. **The platform is never a target.** `hackerone.com`, `api.hackerone.com`,
   `bugcrowd.com`, and all their infrastructure are off-limits. These MCPs are
   input sources and (for H1) a gated submission conduit, not attack surface.
2. **Scope stays bounded by the program.** Testing targets come only from the
   program's `structured_scopes` (H1) or the parsed brief (Bugcrowd), governed by
   its safe-harbor. The MCP feeds the pack; the pack gates the blackbox lane,
   which already refuses to touch a host outside the in-scope list.
3. **No write / submit / self-register without explicit per-action human
   approval.** Every WRITE tool is **default-BLOCKED**, mirroring
   `ctf-hint-guard.py gate` (exit 3 = BLOCKED unless human-approved). A write
   tool called without approval returns, instead of sending the request:

   ```
   BLOCKED: h1_submit_report needs operator approval.
   Would POST /report_intents/42/submit  (program: acme, title: "...").
   Approve this exact action (approve=true, or add id 42 to PARVSEC_H1_APPROVED_WRITES),
   then re-call. Nothing was sent.
   ```

   It echoes the **full payload it would have sent** so the human reviews the
   real thing, then approves per-action via: a per-call `approve=true` argument,
   an env allow-list (`PARVSEC_H1_APPROVED_WRITES`), or a state file, exactly the
   three channels `ctf-hint-guard` already offers. Approval is per-action and
   never generalized.
4. **No account creation / self-registration** on either platform, ever.
5. **Credential hygiene.** Token and cookie *values* never appear in tool
   output, logs, run-state, or context packs. Only env var names / the jar path.
6. **Bugcrowd read-only.** Given the ToS grey zone and revoke risk, the Bugcrowd
   MCP ships with no write tool at all in MVP.

The gate belongs in the MCP server itself (fail-closed at the tool boundary), not
only in a prompt instruction, so an over-eager agent physically cannot POST
without an approval token present.

---

## Effort estimate and build order

Rough, one-engineer, in parvsec's existing Python + `tests/` style.

| Order | Deliverable | Effort | Notes |
|:--|:--|:--|:--|
| 1 | **HackerOne read-only MCP** (7 READ tools) | ~1 to 1.5 days | Official API, stable token, zero session machinery. Immediate value: list programs -> pull `structured_scopes` -> auto-fill pack §2, and `hacktivity` search as a live recon/prior-art feed. |
| 2 | **HackerOne gated-write tools** (report_intents + submit) behind the `ctf-hint-guard`-style gate | ~1 day | Closes the loop: scope in -> parvsec tests -> draft composed -> human-gated `/submit`. The draft/submit split makes the irreversible step a clean second approval. |
| 3 | **Bugcrowd read MCP** wrapping `bugcrowd-adapter.py` + `ctf-session.py` refresh (3 READ tools) | ~1.5 to 2 days | Most of the code exists; the cost is Playwright/Cloudflare robustness, cookie-rotation handling, and `--refresh-lock` wiring plus tests for the revoke hazards. |
| 4 | **Bugcrowd write** | not scheduled | Recommend not building. Leave researcher submission to the web UI. |

MVP = order 1 alone (HackerOne read). It is small, sanctioned, and useful on day
one. Orders 2 and 3 are independent and can follow in either sequence; do the H1
write gate first if the goal is a full submit loop, the Bugcrowd read first if
the goal is broader program coverage.

Each server needs pytest coverage under `tests/` (the plugin's convention),
plus a `self-check.py` pass: any new env var must be declared, and the two
`plugin.json` files (Claude + Cursor mirror) bump together.

---

## Top 3 risks

1. **Bugcrowd session fragility / whole-family revoke.** Rotating cookie +
   Cloudflare + single-active-session; a dual-refresher (MCP plus an open browser
   tab) trips reuse-detection and revokes the entire session, a failure already
   seen live on codelivly. Mitigation: `--refresh-lock`, never dual-refresh, keep
   the MCP read-only, low rate.
2. **Accidental or unauthorized write by an autonomous agent.** A submitted
   report (or even a draft) created without human review is a real-world action
   with the researcher's name on it. Mitigation: fail-closed write gate at the
   tool boundary (default-BLOCKED, per-action approval, payload echoed for
   review), platform-never-a-target invariant, Bugcrowd ships no write tool.
3. **ToS and anti-automation drift.** HackerOne is low-risk (its Hacker API
   officially blesses automation). Bugcrowd is the exposure: no researcher API,
   so driving `engagements.json` and rendering briefs is unsanctioned automation
   against Cloudflare-protected internal endpoints that can change or block
   without notice. Mitigation: Bugcrowd stays read-only, low-rate, human-in-loop;
   treat the internal endpoints as unstable and expect periodic breakage.

---

## Open questions

1. **HackerOne token permission group.** Does a personal hacker token need to be
   in a specific group for `/me/reports` and for report submission, or do
   hacker-scoped routes work with a bare personal token? Confirm before building
   the write tools.
2. **GraphQL for comments.** Report-comment / messaging automation is REST-absent
   and GraphQL-only, which reintroduces the cookie-session problem and a ToS grey
   zone. Decide explicitly whether it is ever in scope; the recommendation here is
   no.
3. **Bugcrowd submission endpoint shape.** Never mapped. Building `bc_submit_report`
   would require an SPA network capture of the CSRF + Cloudflare submit flow. The
   recommendation is not to; this question stays open only if that stance changes.
4. **Rate-limit coordination.** Should the MCP honor `blackbox_max_rps` and the
   platform's own limits (H1 read 600/min, write 25/20s, scopes 50/min) with a
   shared client-side limiter, or rely on the pipeline's existing pacing?
5. **Credential storage choice.** Store the H1 token as `userConfig`
   `sensitive: true` fields (like `ctf_token`) or pure env vars? Both satisfy
   invariant #4; pick one for consistency.
6. **`context-harvester` integration.** Should Mode 2 call these MCP tools
   directly during onboarding (auto-populating §2 from `structured_scopes`),
   replacing the manual policy fetch? Likely yes for HackerOne, and it is the
   single highest-leverage payoff of the H1 read MCP.
