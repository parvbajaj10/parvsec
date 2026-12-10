"""Every pattern's grep detection leads must be valid regex for the shell that
runs them. A lead that errors out (e.g. a PCRE lookahead in a `grep -E` command)
silently produces zero matches, turning the pattern into a false-negative
generator for grep-first / fast-model passes. This guards against that.

Found the hard way: js-unsafe-dynamic-code-execution shipped `require\\((?!...)`
(negative lookahead) inside `grep -rnE`, which BSD/GNU grep both reject.
"""
import re
import subprocess
import tempfile
from pathlib import Path

PATTERNS = sorted((Path(__file__).resolve().parents[1] / "data" / "patterns").glob("*/SKILL.md"))
REGEX_ERR = ("invalid", "unbalanced", "unmatched", "repetition-operator", "trailing backslash")


def _self_contained_grep_lines(block: str):
    """Yield only complete grep invocations we can safely execute in isolation:
    skip pipe-continuations (`| grep`), placeholder args (`<file>`), and
    line-continuations (trailing `\\`) - those are fragments of multi-line
    pipelines, not standalone commands."""
    for line in block.splitlines():
        ls = line.strip()
        if not ls.startswith("grep"):
            continue
        if "<" in ls or ls.endswith("\\"):
            continue
        yield ls


def test_all_pattern_grep_leads_compile():
    assert PATTERNS, "no patterns found"
    td = tempfile.mkdtemp()
    Path(td, "t.js").write_text("require('x'); eval(y)\n")
    broken = []
    for f in PATTERNS:
        text = f.read_text()
        for block in re.findall(r"```(?:bash|sh)\n(.*?)```", text, re.DOTALL):
            for ls in _self_contained_grep_lines(block):
                r = subprocess.run(["bash", "-c", f"cd {td} && {ls}"],
                                   capture_output=True, text=True, timeout=15)
                err = (r.stderr or "").lower()
                if "does not support -p" in err:  # platform limitation, not a regex error
                    continue
                if any(k in err for k in REGEX_ERR):
                    broken.append(f"{f.parent.name}: {ls}  -> {r.stderr.strip()[:120]}")
    assert not broken, "pattern grep leads with invalid regex:\n" + "\n".join(broken)
