# parvsec - one-time machine setup

Everything here is optional except step 1. parvsec's code lane works with
nothing but the plugin installed.

## 1. Install the plugin

```bash
claude --plugin-dir /path/to/parvsec
```

No API key. No `ANTHROPIC_API_KEY`. Agents run in-session on your Claude
subscription; the budget unit is reviewer/solver **steps**, not dollars.

Verify:

```bash
python3 scripts/check-pattern-wiring.py --plugin-root .
```

## 2. Onboard your first target

```bash
gh auth login                                  # for --org mode
/parvsec:onboard --org <your-org>
export PARVSEC_CONTEXT_PACK=~/.parvsec/contexts/<your-org>
```

Read the gap report it prints. Fill in anything marked `[NEEDS-HUMAN]` - for a
live-testing engagement that always includes §1 Authorization and §2 Scope,
because no API can tell you what you are permitted to attack.

Put this in your shell profile so every session picks up the active engagement:

```bash
export PARVSEC_CONTEXT_PACK=~/.parvsec/contexts/<slug>
export PARVSEC_WORKSPACE_PATH=~/code
```

## 3. CTF setup (only if you play CTFs)

```bash
scripts/install-external-skills.sh              # knowledge base, ~117 refs (MIT)
scripts/install-ctf-toolchain.sh --check        # what do I already have?
scripts/install-ctf-toolchain.sh --tier core,web,forensics
```

Add per-category tiers as you need them: `crypto`, `rev`, `pwn`, `misc`, or
`--all`. Then:

```bash
export PARVSEC_CTF_VENV=~/.parvsec/ctf-venv
export PATH="$PARVSEC_CTF_VENV/bin:$PATH"
```

### The sandbox - required for pwn/rev

```bash
docker build -t parvsec-ctf:latest sandbox/
# x86-64 challenges on Apple Silicon:
docker build --platform linux/amd64 -t parvsec-ctf:amd64 sandbox/
```

`ctf-solver` will not execute an untrusted challenge binary on the host. Without
this image it can only analyse statically. It also matters for correctness: pwn
and rev challenges target Linux glibc, and `gdb` does not work usefully on arm64
macOS.

## 4. Blackbox setup (only if you test live targets)

Nothing to install - `curl` is enough. What you need is the pack filled in:

- §1 Authorization - authorizing party + authority basis (program policy URL, SOW, "I own this")
- §2 Scope - in-scope hosts, out-of-scope, prohibited techniques
- §3 Rules of engagement - max rate, testing window, **PoC depth**
- §4 Test credentials - **two same-privilege accounts** if you can get them; that pair is what makes authorization testing possible

The lane refuses to run without §1 and §2. That is intentional.

## Updating parvsec

After `git pull` (or bumping the plugin), **restart your `claude` session** so new
or changed **agents** load - Claude Code binds agent *types* at session start, so a
newly added agent (e.g. a new reviewer) is not invocable until the next session.
Changed *prompts* on existing agents and all scripts/patterns take effect on the
next run without a restart; only new agent files require the session reload.

## Troubleshooting

**`pip install` fails with 403/404.** Your network's package firewall is
blocking or not indexing that package. Do not switch registries or fetch wheels
by hand - report the blocked package to whoever runs the proxy. Everything that
did install still works; re-run for the failed tier later.

**`No module named pytest`.** Same cause. The suite is optional; the wiring gate
and the schema validators run on plain python3 with no dependencies.

**Reviewers load zero patterns.** Check `reviewer_lane` in the pattern's
frontmatter matches an agent name, `status: active`, and that
`applicable_languages` intersects the detected stack. Run the wiring gate.

**`gdb` misbehaves on macOS.** Expected. Use `lldb` locally for triage and the
Docker sandbox for real debugging.
