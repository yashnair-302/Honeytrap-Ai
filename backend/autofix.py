"""Repairs that need no language model, for applications in any stack.

Two kinds, both applied only to a separate copy of the source:

- Semgrep rules that carry their own repair (backend/autofix-rules), for
  weaknesses with one safe, local fix in Python, JavaScript/TypeScript, Go,
  Java, Ruby or PHP: XML external entities, unchecked TLS, unsafe YAML, a
  shell where none is needed, debug mode, cookies scripts can read.
- SQL built by pasting values into the text, rewritten to pass the values as
  parameters: Sequelize `query` and knex `raw` in JavaScript/TypeScript, and
  `execute` with an f-string in Python.

The copy is then checked again: the repaired weaknesses must be gone and every
changed file must still parse. Logic flaws such as a missing ownership check
have no repair here, because they depend on how each application decides who
owns what. The decoy's shield blocks those meanwhile.
"""

import difflib
import json
import re
import shutil
import uuid
from pathlib import Path
from typing import Any

from .scanners import _run
from .settings import ROOT, settings

RULES = ROOT / "backend/autofix-rules/fixes.yaml"
SKIP = {"node_modules", ".git", "dist", "build", "coverage", "vendor", "__pycache__", ".venv", "venv", "target", ".next"}
# Not the running application: changing these would only add noise to the patch.
NOT_APPLICATION = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "examples", "docs", "static", "e2e", "cypress"}
CODE = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py"}
MAX_FILE = 400_000

# ---- SQL pasted into text -> parameters


def _template_end(text: str, start: int) -> tuple[int, list[tuple[int, int]]] | None:
    """For the backtick at `start`: the index of the closing backtick and the spans of each ${...}."""
    i, spans = start + 1, []
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "`":
            return i, spans
        if c == "$" and text[i + 1 : i + 2] == "{":
            depth, j = 1, i + 2
            while j < len(text) and depth:
                ch = text[j]
                if ch in "'\"":
                    k = j + 1
                    while k < len(text) and text[k] != ch:
                        k += 2 if text[k] == "\\" else 1
                    j = k
                elif ch == "`":
                    inner = _template_end(text, j)
                    if not inner:
                        return None
                    j = inner[0]
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                j += 1
            if depth:
                return None
            spans.append((i, j))
            i = j
            continue
        i += 1
    return None


def _parameterise(literal: str, spans: list[tuple[int, int]]) -> tuple[str, list[str]] | None:
    """`literal` is the template's text without backticks; spans are relative to it. Returns SQL with ? and the values."""
    sql, values, last = "", [], 0
    for begin, end in spans:
        expression = literal[begin + 2 : end - 1].strip()
        before = literal[last:begin]
        # A value inside quotes: the whole quoted piece becomes one parameter, keeping text around the value, as in '%${x}%'.
        quote = before.rfind("'")
        opened = quote != -1 and before[:quote].count("'") % 2 == 0 and "'" not in before[quote + 1 :]
        if opened:
            close = literal.find("'", end)
            if close == -1:
                return None
            following = [s for s in spans if end <= s[0] < close]
            if following:
                return None  # Two values inside one quoted piece: left alone rather than guessed.
            prefix, suffix = before[quote + 1 :], literal[end:close]
            sql += before[:quote] + "?"
            values.append(f"`{prefix}${{{expression}}}{suffix}`" if prefix or suffix else expression)
            last = close + 1
        else:
            sql += before + "?"
            values.append(expression)
            last = end
    return sql + literal[last:], values


_JS_CALL = re.compile(r"(\b(?:sequelize|knex|db|database|models\.sequelize)\s*\.\s*(query|raw))\s*\(\s*`")


def fix_js_sql(text: str) -> tuple[str, list[int]]:
    """Rewrites `sequelize.query(`...${x}...`)` and `knex.raw(`...`)` to parameters. Returns the new text and the changed lines."""
    out, lines, position = [], [], 0
    for match in _JS_CALL.finditer(text):
        if match.start() < position:
            continue
        tick = match.end() - 1
        found = _template_end(text, tick)
        if not found or not found[1]:
            continue
        close, spans = found
        literal = text[tick + 1 : close]
        result = _parameterise(literal, [(a - tick - 1, b - tick - 1) for a, b in spans])
        if not result:
            continue
        sql, values = result
        rest = text[close + 1 :]
        array = f"[{', '.join(values)}]"
        if match.group(2) == "raw":
            if not re.match(r"\s*\)", rest):
                continue
            replacement, consumed = f"`{sql}`, {array}", 0
        else:
            options = re.match(r"\s*,\s*\{", rest)
            if options:
                replacement, consumed = f"`{sql}`, {{ replacements: {array},", options.end()
            elif re.match(r"\s*\)", rest):
                replacement, consumed = f"`{sql}`, {{ replacements: {array} }}", 0
            else:
                continue
        out.append(text[position:tick] + replacement)
        position = close + 1 + consumed
        lines.append(text.count("\n", 0, tick) + 1)
    out.append(text[position:])
    return "".join(out), lines


_PY_CALL = re.compile(r"(\.execute(?:many)?\s*\(\s*)f(\"|')")


def fix_python_sql(text: str) -> tuple[str, list[int]]:
    """Rewrites `cursor.execute(f"... {x} ...")` to `cursor.execute("... ? ...", (x,))`, with %s unless the file uses sqlite3."""
    marker = "?" if re.search(r"^\s*(import|from)\s+sqlite3", text, re.M) else "%s"
    out, lines, position = [], [], 0
    for match in _PY_CALL.finditer(text):
        quote, start = match.group(2), match.end()
        end = text.find(quote, start)
        if end == -1 or "\n" in text[start:end]:
            continue
        body = text[start:end]
        parts = re.split(r"(\{[^{}]*\})", body)
        # A format spec or conversion ({x:>3}, {x!r}) changes the text, so such a call is left alone.
        if any(p.startswith("{") and (re.search(r"[!:]", p[1:-1]) or not p[1:-1].strip()) for p in parts):
            continue
        values = [p[1:-1].strip() for p in parts if p.startswith("{")]
        if not values or "{{" in body:
            continue
        sql = "".join(marker if p.startswith("{") else p for p in parts)
        # A quoted placeholder would be passed as text, so the quotes go.
        sql = sql.replace(f"'{marker}'", marker).replace(f'"{marker}"', marker)
        if not re.match(r"\s*\)", text[end + 1 :]):
            continue
        out.append(text[position : match.start()] + f"{match.group(1)}{quote}{sql}{quote}, ({', '.join(values)},)")
        position = end + 1
        lines.append(text.count("\n", 0, match.start()) + 1)
    out.append(text[position:])
    return "".join(out), lines


# ---- Working on a copy


def _copy(source: Path, target: Path) -> list[str]:
    files = []
    for path in source.rglob("*"):
        relative = path.relative_to(source)
        if any(part in SKIP or part in NOT_APPLICATION for part in relative.parts) or not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_FILE:
            continue
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
        files.append(relative.as_posix())
    return files


async def _semgrep(directory: Path, *extra: str) -> dict[str, Any]:
    tool = settings.tool("semgrep")
    if not tool:
        return {"results": [], "errors": [], "missing": True}
    _, output, errors = await _run(str(tool), "scan", "--config", str(RULES), "--json", "--quiet", "--metrics=off", "--no-git-ignore", *extra, ".", directory=directory)
    data = json.loads(output or "{}")
    if "results" not in data:
        raise ValueError(errors.strip()[-200:] or "Semgrep gave no result")
    return data


def _finding(result: dict[str, Any]) -> dict[str, Any]:
    meta = result["extra"].get("metadata") or {}
    return {
        "rule": result["check_id"].split(".")[-1], "cwe": meta.get("cwe"), "category": meta.get("category"), "file": result["path"].replace("\\", "/"),
        "line": result["start"]["line"], "message": result["extra"]["message"], "by": "Semgrep rule",
    }  # fmt: skip


def _sql_left(text: str, suffix: str) -> int:
    """How many pasted-SQL calls the fixer would still change: zero after a complete repair."""
    return len((fix_python_sql if suffix == ".py" else fix_js_sql)(text)[1])


async def autofix(source: str, category: str | None = None) -> dict[str, Any]:
    """Applies every repair that needs no model to a copy of `source`, then checks the copy again."""
    origin = Path(source)
    workspace = settings.data / "workspaces" / f"autofix-{uuid.uuid4().hex[:10]}"
    copy = workspace / "copy"
    copy.mkdir(parents=True)
    try:
        files = _copy(origin, copy)
        originals = {f: (origin / f).read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n") for f in files if Path(f).suffix in CODE | {".java", ".go", ".rb", ".php"}}
        found = await _semgrep(copy, "--autofix")
        fixes = [_finding(r) for r in found["results"] if r["extra"].get("fix") is not None or r["extra"].get("fix_regex")]
        for name in originals:
            suffix = Path(name).suffix
            if suffix not in CODE:
                continue
            path = copy / name
            text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
            if suffix == ".py":
                changed, lines = fix_python_sql(text)
            else:
                changed, lines = fix_js_sql(text)
            if lines:
                path.write_text(changed, encoding="utf-8")
                fixes += [
                    {"rule": "sql-pasted-values", "cwe": "CWE-89", "category": "SQL_INJECTION", "file": name, "line": line, "message": "Values were pasted into the SQL text; they are now passed as parameters.", "by": "SQL parameter fixer"}
                    for line in lines
                ]  # fmt: skip
        changed_files = []
        diff = []
        for name, before in originals.items():
            after = (copy / name).read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
            if after != before:
                changed_files.append({"path": name, "content": after})
                diff += difflib.unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True), f"a/{name}", f"b/{name}")
        # The same checks again on the repaired copy: nothing repaired may remain, and every changed file must still parse.
        again = await _semgrep(copy) if changed_files else {"results": [], "errors": []}
        touched = {f["path"] for f in changed_files}
        remaining = [_finding(r) for r in again["results"] if r["path"].replace("\\", "/") in touched]
        remaining += [
            {"rule": "sql-pasted-values", "file": f["path"], "count": n, "message": "Pasted SQL is still there"}
            for f in changed_files
            if Path(f["path"]).suffix in CODE and (n := _sql_left(f["content"], Path(f["path"]).suffix))
        ]
        broken = sorted({str(e.get("path", "")).replace("\\", "/") for e in again.get("errors", []) if str(e.get("path", "")).replace("\\", "/") in touched})
        matching = [f for f in fixes if category and f.get("category") == category]
        return {
            "available": not found.get("missing"), "fixes": fixes, "matching": matching, "files": changed_files,
            "originals": {f["path"]: originals[f["path"]] for f in changed_files}, "diff": "".join(diff), "remaining": remaining, "unparsable": broken,
        }  # fmt: skip
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
