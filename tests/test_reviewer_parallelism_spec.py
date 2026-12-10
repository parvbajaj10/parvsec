"""Spec-inspection tests for reviewer parallelism + fast-variant wiring.

LLM runtime behaviour isn't directly testable here, so these tests assert the
prompt text itself contains the load-bearing directives. If someone softens
the parallel-launch wording or forgets to wire fast variants, these tests
fail - the closest we can get to "reviewers really ran in parallel" without
actually spinning up the harness.
"""
from __future__ import annotations

import re
from pathlib import Path


PLUGIN_ROOT = Path(__file__).resolve().parent.parent
PARVSEC = PLUGIN_ROOT / "agents" / "parvsec.md"
AGENTS_DIR = PLUGIN_ROOT / "agents"


# ---- Parallelism directive present and specific ----

def test_parvsec_has_parallel_mandatory_header():
    text = PARVSEC.read_text(encoding="utf-8")
    assert "PARALLEL EXECUTION IS MANDATORY" in text, \
        "parvsec.md must carry a load-bearing 'parallel execution mandatory' header"


def test_parvsec_forbids_serialised_agent_wait_pattern():
    text = PARVSEC.read_text(encoding="utf-8")
    # The directive must name the failure mode explicitly
    assert "Do NOT emit `Agent()` → wait → `Agent()` → wait" in text


def test_parvsec_shows_concrete_single_turn_launch_pattern():
    text = PARVSEC.read_text(encoding="utf-8")
    # Every agent example in the "DO THIS" block uses run_in_background=true
    block_start = text.find("# Single-turn fan-out - DO THIS:")
    assert block_start != -1, "concrete parallel-launch example missing"
    block_end = text.find("# Only after ALL are launched", block_start)
    assert block_end != -1
    block = text[block_start:block_end]
    # At least 3 Agent( ... run_in_background=true ...) calls in the example
    count = len(re.findall(
        r"Agent\(subagent_type=\"[a-z-]+\"[^)]*run_in_background=true", block))
    assert count >= 3, \
        f"parallel-launch example must show ≥3 Agent calls with run_in_background=true (got {count})"


def test_parvsec_records_execution_mode_tags():
    text = PARVSEC.read_text(encoding="utf-8")
    for tag in ("sub-agent-parallel", "sub-agent-fast-parallel",
                "sub-agent-serial", "inline-single-agent"):
        assert tag in text, f"execution-mode tag '{tag}' missing from parvsec.md"


# ---- Fast variants physically present with correct frontmatter ----

FAST_REVIEWERS = [
    "java-kotlin-reviewer-fast",
    "typescript-react-reviewer-fast",
    "api-authz-reviewer-fast",
    "secrets-crypto-reviewer-fast",
]


def test_fast_variant_files_exist():
    for name in FAST_REVIEWERS:
        p = AGENTS_DIR / f"{name}.md"
        assert p.exists(), f"missing fast variant {p}"


def test_fast_variants_use_haiku():
    for name in FAST_REVIEWERS:
        text = (AGENTS_DIR / f"{name}.md").read_text()
        # Only the top of the file matters for frontmatter - but match anywhere
        # since tests should be robust to comments.
        m = re.search(r"^model:\s*(\S+)\s*$", text, re.MULTILINE)
        assert m, f"{name}.md has no model field"
        assert m.group(1) == "haiku", \
            f"{name}.md must use model=haiku, got {m.group(1)!r}"


def test_fast_variants_declare_own_name():
    for name in FAST_REVIEWERS:
        text = (AGENTS_DIR / f"{name}.md").read_text()
        m = re.search(r"^name:\s*(\S+)\s*$", text, re.MULTILINE)
        assert m and m.group(1) == name, \
            f"{name}.md frontmatter name must match filename ({name})"


def test_default_reviewers_still_use_sonnet():
    # Default variants of the four PR-fast reviewers must stay on sonnet
    for base in ("java-kotlin-reviewer", "typescript-react-reviewer",
                 "api-authz-reviewer", "secrets-crypto-reviewer"):
        text = (AGENTS_DIR / f"{base}.md").read_text()
        m = re.search(r"^model:\s*(\S+)\s*$", text, re.MULTILINE)
        assert m and m.group(1) == "sonnet", \
            f"{base}.md default variant must stay on sonnet (got {m.group(1) if m else 'none'})"


# ---- parvsec.md wires fast variants under the right flag and scope ----

def test_parvsec_gates_fast_variants_on_pr_diff_and_flag():
    text = PARVSEC.read_text(encoding="utf-8")
    # The fast-selection logic must gate on BOTH scan_mode==pr-diff AND the flag
    # Look for the FAST_ELIGIBLE_PR_REVIEWERS block
    assert "FAST_ELIGIBLE_PR_REVIEWERS" in text
    # The flag name must be the documented one
    assert "PARVSEC_PR_FAST_REVIEWERS" in text
    # Explicit gate-on-pr-diff
    assert re.search(r"scan_mode\s*==\s*\"pr-diff\"", text), \
        "fast-variant selection must be gated on scan_mode==\"pr-diff\""


def test_parvsec_never_uses_fast_for_full_repo():
    text = PARVSEC.read_text(encoding="utf-8")
    assert "Never select fast variants for `scan-repo` or `scan-path`" in text


def test_parvsec_lists_fast_variants_in_delegation_allowlist():
    text = PARVSEC.read_text(encoding="utf-8")
    for name in FAST_REVIEWERS:
        assert f"`{name}`" in text, \
            f"parvsec.md must list `{name}` in the DELEGATION RULES allowlist"


# ---- PR cache wiring in parvsec.md (Task D cross-check) ----

def test_parvsec_references_pr_context_cache_script():
    text = PARVSEC.read_text(encoding="utf-8")
    assert "pr-context-cache.py" in text
    assert "PR_CONTEXT_CACHE_DIR" in text
    assert "PR_CONTEXT_CACHE_DISABLED" in text


def test_parvsec_cache_scope_is_pr_only():
    text = PARVSEC.read_text(encoding="utf-8")
    # The cache preflight block must guard on scan_mode == pr-diff
    block_start = text.find("Phase 2.preflight - PR context cache")
    assert block_start != -1
    block = text[block_start:block_start + 2000]
    assert "pr-diff" in block
    # Explicit skip for non-PR scans
    assert "Skip entirely for full-repo" in block


def test_parvsec_caches_only_security_context_not_findings():
    text = PARVSEC.read_text(encoding="utf-8")
    # Contract: we cache security-context.md, not findings
    assert "A cache hit does NOT skip" in text  # the exhaustive pipeline
    assert "cache stores only\n`security-context.md`" in text


# ---- Review-fix regressions (P1a / P1b / P2a / P2b) ----

def test_parvsec_cache_hit_still_rebuilds_pattern_index():
    """P1a: pattern-index.json is in REQUIRED_FILES. Cache hit must still
    delegate to context-builder with an index-only directive so the grep
    index is rebuilt. Without this, the run-complete gate halts PR scans
    whose cache hit."""
    text = PARVSEC.read_text(encoding="utf-8")
    # Must have the index-only delegation block
    assert "index-only mode" in text
    assert "DO NOT rewrite it" in text
    # Must explicitly state the required-file constraint
    assert "validate-run-complete" in text
    # And must explicitly delegate on hit too - not skip
    assert "PR_CACHE_STATUS == hit" in text


def test_parvsec_uses_no_shell_date_for_timing():
    """P1b/P2b: shell `date` is (a) not in the tool allowlist and (b) GNU-specific
    (`%3N` is not BSD). The timing recipe must rely on emit-phase-timings.py
    for all timestamps."""
    text = PARVSEC.read_text(encoding="utf-8")
    # No GNU-only format specifiers
    assert "%3N" not in text, "parvsec must not use GNU-specific date format %3N"
    # No shell date substitution for timing math
    assert "date -u +%s" not in text, \
        "parvsec must not use `date -u +%s` - emit-phase-timings.py timestamps itself"
    # No `date -u -r` backflip either
    assert "date -u -r" not in text
    # Must use the self-timestamping subcommands
    assert "--phase-start" in text
    assert "--phase-end" in text


def test_parvsec_uses_copy_to_not_shell_cp():
    """P1b: `cp` is not in the Bash allowlist. Cache hit must use
    pr-context-cache.py's --copy-to."""
    text = PARVSEC.read_text(encoding="utf-8")
    assert "--copy-to" in text
    # No shell `cp ` followed by cached path
    assert "cp \"$CACHED_CTX\"" not in text
    assert "cp $CACHED_CTX" not in text


def test_parvsec_uses_no_shell_cut():
    """P1b: `cut` is not in the Bash allowlist. Parsing stdout for hit/miss
    must be replaced by exit-code branching."""
    text = PARVSEC.read_text(encoding="utf-8")
    assert " cut -" not in text, "parvsec must not use shell `cut`"
    # Should branch on exit code instead
    assert "lookup exit codes" in text or "0=hit" in text


def test_parvsec_fast_flag_always_has_explicit_value():
    """P2a: `--pr-fast-reviewers` must never be passed bare. Both the old
    broken `$(...)` hack and the variable-assembly hack are shell-portability
    traps (zsh does not word-split unquoted parameter expansions, so a
    `FAST_FLAG_ARG="--pr-fast-reviewers false"` arrives at argparse as one
    quoted token). The only correct pattern is duplicating the command body
    inside each branch."""
    text = PARVSEC.read_text(encoding="utf-8")
    # No empty-expansion hack
    assert "${PR_FAST_REVIEWERS:+true}" not in text
    # No single-variable-splice hack (zsh-unsafe)
    assert "$FAST_FLAG_ARG" not in text
    assert "FAST_FLAG_ARG=" not in text
    # Both branches must spell out an explicit value on the command line
    assert "--pr-fast-reviewers true" in text
    assert "--pr-fast-reviewers false" in text
