"""Prevent duplicate top-level function definitions."""

import ast
from collections import Counter
from pathlib import Path


def test_no_duplicate_functions():
    root = Path(__file__).resolve().parents[1] / "src"

    for path in root.rglob("*.py"):
        tree = ast.parse(path.read_text())

        names = Counter(
            node.name for node in tree.body
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef)
            )
        )

        assert all(
            count == 1 for count in names.values()
        ), str(path)
