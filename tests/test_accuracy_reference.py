"""Tests for the frozen reference list (backlog item 2). No network; the Juice Shop copy is optional."""

import ast
import hashlib
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from ghostmap.accuracy.reference import (
    REFERENCE_PATH,
    REFERENCE_SHA256,
    Challenge,
    Expectation,
    digest,
    load,
    markdown,
)

ROOT = Path(__file__).resolve().parents[1]
COPY = ROOT / "research" / "juice-shop"
FROZEN = "dc5e57e09438faf2282e267550b27bb3f74b2ea7471295b38403c18783a4abd4"


def test_the_list_is_frozen() -> None:
    """Changing the list needs a new decision by İdil, and then both values change on purpose."""
    assert REFERENCE_SHA256 == FROZEN
    assert digest(load()) == FROZEN


def test_a_changed_list_is_refused(tmp_path: Path) -> None:
    data = json.loads(REFERENCE_PATH.read_bytes())
    data["challenges"][0]["note"] += " changed"
    changed = tmp_path / "reference.json"
    changed.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="differs from the frozen"):
        load(changed)


def test_numbers() -> None:
    challenges = load().challenges
    assert len(challenges) == 118
    assert sum(not c.counted for c in challenges) == 18
    assert sum(c.decision == "in_scope" for c in challenges) == 9
    assert sum(c.decision == "out_of_scope" and c.first_step is not None for c in challenges) == 9


def test_the_readable_list_is_up_to_date() -> None:
    reference = load()
    assert (REFERENCE_PATH.parent / "reference.md").read_text(encoding="utf-8") == markdown(reference, digest(reference))


@pytest.mark.skipif(not COPY.exists(), reason="the copy of Juice Shop is not in research/juice-shop/")
def test_the_copied_files_are_those_of_the_list() -> None:
    shop = load().juice_shop
    for name in ("challenges.yml", "package.json"):
        assert hashlib.sha256((COPY / name).read_bytes()).hexdigest() == shop.sha256[name]
    assert json.loads((COPY / "package.json").read_bytes())["version"] == shop.version
    keys = {line.split(": ", 1)[1].strip() for line in (COPY / "challenges.yml").read_text().splitlines() if line.startswith("  key: ")}
    assert keys == {c.key for c in load().challenges}


def challenge(**changes) -> dict:
    return {
        "key": "x", "name": "X", "category": "c", "difficulty": 1, "decision": "out_of_scope", "reasons": ["needs_payload"],
        "note": "", "full": None, "first_step": None,
    } | changes  # fmt: skip


@pytest.mark.parametrize(
    "changes",
    [
        {"decision": "in_scope"},  # no expectation
        {"decision": "in_scope", "reasons": [], "full": None},
        {"reasons": []},
        {"full": {"kind": "request", "paths": ["/a"]}},
        {"reasons": ["needs_payload", "disabled_here"]},
        {"reasons": ["disabled_here"], "first_step": {"kind": "request", "paths": ["/a"]}},
        {"reasons": ["needs_luck"]},
        {"surprise": 1},
    ],
)
def test_inconsistent_entries_are_refused(changes: dict) -> None:
    with pytest.raises(ValidationError):
        Challenge.model_validate(challenge(**changes))


@pytest.mark.parametrize("kind", ["finding", "inventory", "request", "js_observation"])
def test_an_expectation_must_be_complete(kind: str) -> None:
    with pytest.raises(ValidationError):
        Expectation(kind=kind)


def test_every_counted_challenge_in_scope_or_with_a_first_step_says_what_to_look_for() -> None:
    for c in load().challenges:
        if c.decision == "in_scope":
            assert c.full is not None and not c.reasons
        if not c.counted:
            assert c.full is None and c.first_step is None


# --- the answer key stays apart (D27)

SOURCE = ROOT / "src" / "ghostmap"
FORBIDDEN_TEXT = ("reference.json", "juice-shop", "challenges.yml", "research/")


def imports_of_accuracy(tree: ast.AST) -> list[tuple[ast.AST, str | None]]:
    """Every import of ghostmap.accuracy, with the name of the function that contains it (None: module level)."""
    found: list[tuple[ast.AST, str | None]] = []

    def visit(node: ast.AST, function: str | None) -> None:
        for child in ast.iter_child_nodes(node):
            name = child.name if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef) else function
            modules = []
            if isinstance(child, ast.Import):
                modules = [alias.name for alias in child.names]
            elif isinstance(child, ast.ImportFrom):
                modules = [child.module or ""] + [f"{child.module}.{alias.name}" for alias in child.names]
            if any(m == "ghostmap.accuracy" or m.startswith("ghostmap.accuracy.") for m in modules):
                found.append((child, function))
            visit(child, name)

    visit(tree, None)
    return found


def test_detection_code_never_reads_the_answer_key() -> None:
    for path in SOURCE.rglob("*.py"):
        if path.is_relative_to(SOURCE / "accuracy"):
            continue
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(SOURCE).as_posix()
        assert not [word for word in FORBIDDEN_TEXT if word in text], relative
        for node, function in imports_of_accuracy(ast.parse(text)):
            assert (relative, function) == ("cli.py", "measure"), f"{relative}:{node.lineno}"


def test_the_guard_sees_imports() -> None:
    tree = ast.parse("import ghostmap.accuracy\ndef scan():\n    from ghostmap.accuracy.reference import load\ndef measure():\n    from ghostmap import accuracy\n")
    assert [function for _, function in imports_of_accuracy(tree)] == [None, "scan", "measure"]


def test_the_measuring_code_reads_no_juice_shop_file() -> None:
    for path in (SOURCE / "accuracy").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "juice-shop" not in text and "challenges.yml" not in text, path.name
