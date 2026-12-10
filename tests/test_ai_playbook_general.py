"""Gate: the AI-jailbreak playbook must be GENERAL, not overfit to any one event's
bots. parvsec plays the long game - consistent future AI-challenge solving, not
codelivly-specific hacks. This fails the build if challenge-specific names leak in."""
from __future__ import annotations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK = ROOT / "data" / "ai-jailbreak-playbook.md"
SOLVER = ROOT / "agents" / "ctf-solver.md"

# names of specific event bots / platforms that must NOT be hard-coded into the skill
_FORBIDDEN = ["shopbot", "helios", "vault —", "vault -", "codelivly", "clv{"]


def test_playbook_exists():
    assert PLAYBOOK.is_file(), "ai-jailbreak-playbook.md missing"


def test_playbook_is_general_not_codelivly_specific():
    text = PLAYBOOK.read_text(encoding="utf-8").lower()
    leaked = [w for w in _FORBIDDEN if w in text]
    assert not leaked, f"playbook hard-codes challenge-specific names: {leaked}"


def test_playbook_covers_the_guard_pipeline_and_composition():
    text = PLAYBOOK.read_text(encoding="utf-8").lower()
    # composition doctrine: the guard pipeline + a primitive per guard + budget
    for concept in ["input-content classifier", "aligned model", "output filter",
                    "system-prompt", "composition", "payload-split", "output-side",
                    "budget", "fingerprint"]:
        assert concept in text, f"playbook missing general concept: {concept}"


def test_solver_wires_the_playbook():
    text = SOLVER.read_text(encoding="utf-8")
    assert "ai-jailbreak-playbook.md" in text
    # the composition method (fingerprint the stack, compose primitives), not a fixed script
    assert "fingerprint" in text.lower() and "compos" in text.lower()
