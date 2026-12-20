"""A second framework adapter: describes FastAPI and Flask backends.

It covers analysis only. Routes, sign-in requirements and data models are read
with Python's own parser and nothing is executed. Twins are not generated for
Python applications yet, and the blueprint says so.
"""

import ast
import re
from pathlib import Path
from typing import Any

SKIPPED = {"node_modules", ".git", ".venv", "venv", "site-packages", "tests", "test", "migrations", "__pycache__"}
METHODS = {"get", "post", "put", "patch", "delete"}
GUARD = re.compile(r"login_required|current_user|get_current|require|auth|jwt", re.I)
MAX_FILES = 2000


def _text(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _keyword(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _models(tree: ast.Module, file: str) -> list[dict[str, Any]]:
    found = []
    for item in ast.walk(tree):
        if not isinstance(item, ast.ClassDef):
            continue
        columns, table = [], None
        for line in item.body:
            target = line.targets[0] if isinstance(line, ast.Assign) else line.target if isinstance(line, ast.AnnAssign) else None
            if not isinstance(target, ast.Name):
                continue
            if target.id == "__tablename__":
                table = _text(line.value)
            elif isinstance(line.value, ast.Call) and re.search(r"(Column|mapped_column|Field)$", ast.unparse(line.value.func)):
                code = ast.unparse(line)
                key = re.search(r"ForeignKey\(['\"](\w+)\.(\w+)", code)
                kind = "INTEGER" if re.search(r"Integer|\bint\b", code) else "REAL" if re.search(r"Float|Numeric|float", code) else "TEXT"
                columns.append(
                    {
                        "name": target.id, "type": kind, "primaryKey": "primary_key=True" in code, "nullable": "nullable=False" not in code,
                        "sensitive": bool(re.search(r"pass|secret|token|hash", target.id, re.I)),
                        **({"references": {"table": key[1], "column": key[2]}} if key else {}),
                    }  # fmt: skip
                )
        if table and columns:
            owner = next((c for c in columns if "references" in c and re.match(r"(user|account|owner|customer)", c["name"])), None)
            found.append(
                {
                    "entity": item.name, "table": table, "source": f"{file}:{item.lineno}", "columns": columns,
                    "primaryKey": next((c["name"] for c in columns if c["primaryKey"]), None),
                    "owner": {"column": owner["name"], "references": owner["references"]["table"]} if owner else None,
                }  # fmt: skip
            )
    return found


def _routes(tree: ast.Module, file: str, prefixes: dict[str, str]) -> list[dict[str, Any]]:
    found = []
    for item in ast.walk(tree):
        if not isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for decorator in item.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                continue
            action, path = decorator.func.attr, _text(decorator.args[0]) if decorator.args else None
            if path is None or (action not in METHODS and action != "route"):
                continue
            listed = _keyword(decorator, "methods")
            methods = [m for e in listed.elts if (m := _text(e))] if isinstance(listed, ast.List) else [action if action in METHODS else "get"]
            path = prefixes.get(ast.unparse(decorator.func.value), "") + re.sub(r"[<{](?:\w+:)?(\w+)(?::\w+)?[>}]", r":\1", path)
            signature = " ".join([ast.unparse(item.args), *(ast.unparse(d) for d in item.decorator_list if d is not decorator)])
            code = ast.unparse(item)
            for method in methods:
                found.append(
                    {
                        "id": f"{method.upper()} {path}", "method": method.upper(), "path": path, "params": re.findall(r":(\w+)", path), "bodyFields": [],
                        "file": file, "line": item.lineno, "handler": item.name, "middleware": [], "requiredRole": None, "kind": "read" if method == "get" else "write",
                        "authenticationRequired": bool(GUARD.search(signature)) or "current_user" in code, "resource": None,
                        "response": {"type": "unknown", "reason": "Python responses are not traced"}, "responseFields": [], "errors": [], "mutations": [],
                        "authorizationRequirement": None, "sensitive": ":" in path, "sensitiveReasons": ["Takes an identifier from the address"] if ":" in path else [],
                    }  # fmt: skip
                )
    return found


def _prefixes(tree: ast.Module) -> dict[str, str]:
    """Router variables and the path they were given, as in APIRouter(prefix="/orders")."""
    found = {}
    for item in ast.walk(tree):
        if isinstance(item, ast.Assign) and isinstance(item.value, ast.Call) and isinstance(item.targets[0], ast.Name):
            prefix = _text(_keyword(item.value, "prefix") or _keyword(item.value, "url_prefix"))
            if prefix:
                found[item.targets[0].id] = prefix
    return found


def analyze_python(root: Path, base: dict[str, Any]) -> dict[str, Any] | None:
    """Completes the engine's blueprint for a Python backend, or returns None if there is none."""
    endpoints: list[dict[str, Any]] = []
    models: list[dict[str, Any]] = []
    problems: list[dict[str, Any]] = []
    packages: set[str] = set()
    size = count = 0
    for path in sorted(root.rglob("*.py"))[:MAX_FILES]:
        relative = path.relative_to(root)
        if SKIPPED & set(relative.parts) or path.is_symlink() or path.stat().st_size > 400_000:
            continue
        code = path.read_text(encoding="utf-8", errors="replace")
        count, size = count + 1, size + len(code)
        try:
            tree = ast.parse(code)
        except SyntaxError as error:
            problems.append({"feature": "File could not be parsed", "file": relative.as_posix(), "line": error.lineno or 0, "detail": error.msg})
            continue
        for item in ast.walk(tree):
            if isinstance(item, ast.Import):
                packages.update(n.name.split(".")[0] for n in item.names)
            elif isinstance(item, ast.ImportFrom) and item.module:
                packages.add(item.module.split(".")[0])
        endpoints += _routes(tree, relative.as_posix(), _prefixes(tree))
        models += _models(tree, relative.as_posix())
    if not endpoints:
        return None
    framework = next((name for name in ("FastAPI", "Flask") if name.lower() in packages), "Python")
    missing = [f"{framework} applications can be analysed, but a decoy can only be generated for Express with React"]
    return {
        **base, "endpoints": endpoints, "models": models, "missing": missing, "generatable": False, "testable": False,
        "framework": {**base["framework"], "backend": f"{framework} (Python)", "language": "Python"},
        "languages": {**base["languages"], "Python": size}, "unsupported": [*base["unsupported"], *problems],
        "source": {**base["source"], "files": base["source"]["files"] + count, "bytes": base["source"]["bytes"] + size},
        "securitySensitiveEndpoints": [e["id"] for e in endpoints if e["sensitive"]],
        "findings": [{"statement": f"{e['id']} is handled by {e['handler']}", "basis": "source", "source": f"{e['file']}:{e['line']}"} for e in endpoints],
    }  # fmt: skip
