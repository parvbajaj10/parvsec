"""Test harness for parvsec scripts.

Exposes the plugin root as a fixture and puts scripts/ on sys.path so tests
can import the helpers directly.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT / "scripts"))


@pytest.fixture()
def plugin_root() -> Path:
    return PLUGIN_ROOT


@pytest.fixture()
def scripts_dir() -> Path:
    return PLUGIN_ROOT / "scripts"


@pytest.fixture()
def schemas_dir() -> Path:
    return PLUGIN_ROOT / "schemas"


@pytest.fixture()
def tmp_output_dir(tmp_path: Path) -> Path:
    d = tmp_path / "security-review"
    (d / "findings").mkdir(parents=True)
    return d
