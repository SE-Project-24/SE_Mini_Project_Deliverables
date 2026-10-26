"""Every third-party module imported by the application must be a runtime dependency.

Dev extras are not installed by `pip install .`, so a library listed only there
crashes the installed application on import.
"""

import ast
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).parents[2]
SRC = ROOT / "src"
# Import name -> distribution name, where they differ.
DISTRIBUTION_NAMES = {"argon2": "argon2-cffi"}


def runtime_dependencies() -> set[str]:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    return {re.split(r"[\[<>=!~ ]", dep, maxsplit=1)[0].lower() for dep in project["dependencies"]}


def third_party_imports() -> set[str]:
    local = {p.name for p in SRC.iterdir() if p.is_dir() and (p / "__init__.py").exists()}
    found = set()
    for path in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            else:
                continue
            found.update(name.split(".")[0] for name in names)
    return {name for name in found if name not in local and name not in sys.stdlib_module_names}


def test_application_imports_are_runtime_dependencies():
    declared = runtime_dependencies()
    missing = {
        DISTRIBUTION_NAMES.get(name, name) for name in third_party_imports()
    } - declared
    assert not missing, f"imported by src/ but not in [project] dependencies: {sorted(missing)}"
