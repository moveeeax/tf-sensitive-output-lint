from pathlib import Path

import pytest

from tf_sensitive_output_lint import model as model_module
from tf_sensitive_output_lint.checks import Finding, run
from tf_sensitive_output_lint.rules import Rules

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def write_tree(tmp_path):
    """Write a {relative path: content} mapping into a temporary directory."""

    def _write(files: dict[str, str]) -> Path:
        for relative, content in files.items():
            path = tmp_path / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return tmp_path

    return _write


@pytest.fixture()
def lint(write_tree):
    """Lint a {relative path: content} mapping and return the findings."""

    def _lint(files: dict[str, str], include_redundant: bool = False) -> list[Finding]:
        root = write_tree(files)
        models = [model_module.parse_file(p) for p in sorted(root.rglob("*.tf"))]
        return run(model_module.build(models), Rules.load(), include_redundant=include_redundant)

    return _lint


@pytest.fixture(scope="session")
def examples_dir() -> Path:
    return REPO_ROOT / "examples"
