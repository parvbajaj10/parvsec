---
name: onboard
description: >-
  One-time engagement setup. Point parvsec at a GitHub org, a bug-bounty program
  URL, or a CTF platform and it discovers what it can from authenticated sources
  and writes a populated context pack - stack, service topology, host→repo
  mapping, CI/CD posture, scope, and rules of engagement - with every fact tagged
  by provenance. Run once per engagement, refresh quarterly.
---

# /parvsec:onboard

Turns parvsec into *that target's* security agent in one run, instead of you
hand-filling 17 sections of `context.md`.

```
/parvsec:onboard --org acme-corp
/parvsec:onboard --bugbounty https://hackerone.com/acme
/parvsec:onboard --ctf https://ctf.example.com
/parvsec:onboard --org acme-corp --refresh          # re-harvest an existing pack
/parvsec:onboard --org acme-corp --repos 25         # cap the repo sample
/parvsec:onboard --org acme-corp --dry-run          # report findings, write nothing
```

Runs `context-harvester`, which delegates per-repo analysis to the existing
`context-builder` rather than re-deriving it.

## Mode: `--org` (employer, client, or your own org)

**Prerequisite:** `gh auth status` must be authenticated with read access to the
org. Nothing else.

What it discovers:

| Source | What comes out of it |
|:--|:--|
| `orgs/<org>` + `/repos` | repo inventory, private/public split, archived count, **language histogram** |
| branch protection, secrets count, workflows, CODEOWNERS per repo | CI/CD posture, which repos hold the most secrets |
| org settings, Actions permissions, runner groups | default token permissions, self-hosted runner exposure, org creation date (pre-2023 = write-by-default token) |
| repo manifests via `context-builder` | frameworks, datastores, message infrastructure, cloud/IaC |
| ingress / CI deploy targets / config | hostnames → `host-repo-mapping.md`, which is what enables `hybrid` mode |
| issue tracker, if an MCP is available | prior findings, accepted risks |
| `security.txt` / published VDP, passive only | whether a blackbox engagement has any authorization basis at all |

It does **not** probe anything. Public-surface lookups are passive (`dig`, TLS
SANs, `security.txt`). Onboarding is not the blackbox lane.

Sets `lanes.code: true`. Leaves `lanes.blackbox: false` - discovering that an
org exists is not permission to test it.

## Mode: `--bugbounty`

The program policy is both the scope source and the authorization basis.

- In-scope assets, out-of-scope list, and prohibited techniques are copied
  **verbatim**. Scope is never paraphrased - paraphrasing scope is how people go
  out of bounds.
- Safe-harbour clause quoted into §1, with the policy URL as authority basis.
- The program's severity/bounty table goes into `severity-overrides.md`, so
  reports speak the triager's language rather than ours.
- Stated rate limits and any required identifying header become the RoE.
- `lanes.blackbox: true` only if the policy clearly authorizes active testing. A
  disclosure-only VDP does not.
- If the target has public source, the `--org` repo passes run too, so the code
  lane works as well.

## Mode: `--ctf`

Fingerprints the platform (CTFd / rCTF / custom), reads the rules page for flag
format, hint costs, event window, and team-vs-user mode, and writes §16 with the
env var *names* for credentials - never the credentials. Records that the
scoring platform is out of scope.

## Provenance tagging

Every fact is tagged, because the finding-judge credits discovered controls and
ignores assumed ones:

- `[DISCOVERED: <source>]` - read from an authenticated API or a repo file
- `[INFERRED: <basis>]` - concluded from stated evidence
- `[ASSUMED]` - convention, not evidence
- `[NEEDS-HUMAN]` - tooling cannot determine it

**Authorization and scope are always `[NEEDS-HUMAN]` for the `--org` mode.** No
API call can tell you that you are allowed to attack something.

## Output

```
~/.parvsec/contexts/<slug>/
  context.md                 populated, every fact tagged
  host-repo-mapping.md       hostname → repo, from real evidence
  severity-overrides.md      program table (bug bounty) or shipped default
  ci-audit-layout.md         only if a workflow mirror was actually found
  accepted-risk-patterns.md  seeded from tracker history if reachable
  patterns/                  empty - patterns come from findings, not onboarding
  .harvested.json            provenance record + rate-limit state
```

Then:

```bash
export PARVSEC_CONTEXT_PACK=~/.parvsec/contexts/<slug>
```

## The gap report is the point

Onboarding ends with a blunt list: blocking gaps (what stops a lane running),
quality gaps (what would most improve accuracy - usually crown-jewel ranking,
verified compensating controls, and two test accounts), and the exact command to
run next.

A pack that honestly reports five `[NEEDS-HUMAN]` sections is a success. A pack
full of confident guesses is a liability, because downstream phases will trust
it and mis-rate real findings.

## Refresh cadence

Re-run with `--refresh` quarterly, or after a reorg, a major migration, or a
change in program scope. `.harvested.json` records when it last ran; a pack
older than 90 days should be treated as drifting.
