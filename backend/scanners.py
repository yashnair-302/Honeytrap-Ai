"""Independent static scanners: Semgrep, ESLint, Bandit, npm audit and pip-audit.

OWASP ZAP, which attacks a running copy, is in the engine because it needs one.

Each one reports what it found or, plainly, why it did not run. Commands are
fixed lists of arguments, never text from a model or a repository.
"""

import asyncio
import json
import os
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .settings import ROOT, settings

RULES = ROOT / "backend/rules"
TIMEOUT = 120


def _result(tool: str, status: str, detail: str, findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"tool": tool, "status": status, "detail": detail, "findings": findings or []}


async def _run(*command: str, directory: Path) -> tuple[int, str, str]:
    environment = {**os.environ, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "PYTHONUTF8": "1"}
    for name in ("GITHUB_TOKEN", "ENCRYPTION_KEY", "DATABASE_URL", "ADMIN_PASSWORD"):
        environment.pop(name, None)
    # Semgrep writes its settings to the home folder, which AWS Lambda does not have.
    if not os.access(os.path.expanduser("~"), os.W_OK):
        home = settings.data / "home"
        home.mkdir(parents=True, exist_ok=True)
        environment |= {"HOME": str(home), "XDG_CONFIG_HOME": str(home), "XDG_CACHE_HOME": str(home)}
    process = await asyncio.create_subprocess_exec(
        *command, cwd=directory, env=environment, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        output, errors = await asyncio.wait_for(process.communicate(), TIMEOUT)
    except TimeoutError:
        process.kill()
        await process.wait()
        raise
    return process.returncode or 0, output.decode(errors="replace"), errors.decode(errors="replace")


def _has(directory: Path, pattern: str) -> bool:
    return any("node_modules" not in p.parts for p in directory.rglob(pattern))


async def semgrep(directory: Path) -> dict[str, Any]:
    tool = settings.tool("semgrep")
    if not tool:
        return _result("Semgrep", "NOT_INSTALLED", "Install it with: npm run setup:tools")
    _, output, errors = await _run(str(tool), "scan", "--config", str(RULES), "--json", "--quiet", "--metrics=off", "--no-git-ignore", ".", directory=directory)
    data = json.loads(output or "{}")
    if "results" not in data:
        raise ValueError(errors.strip()[-200:] or "no result")
    findings = [
        {
            "rule": r["check_id"].split(".")[-1], "severity": {"ERROR": "HIGH", "WARNING": "MEDIUM"}.get(r["extra"]["severity"], "LOW"),
            "file": r["path"].replace("\\", "/"), "line": r["start"]["line"], "message": r["extra"]["message"],
            "cwe": (r["extra"].get("metadata") or {}).get("cwe"),
        }  # fmt: skip
        for r in data["results"]
    ]
    files = len(data.get("paths", {}).get("scanned", []))
    return _result("Semgrep", "COMPLETED", f"{files} files checked with the project's own rules", findings)


_ESLINT_CWE = {
    "no-eval": "CWE-95", "no-implied-eval": "CWE-95", "no-new-func": "CWE-95", "detect-eval-with-expression": "CWE-95", "no-script-url": "CWE-79",
    "detect-child-process": "CWE-78", "detect-unsafe-regex": "CWE-1333", "detect-non-literal-regexp": "CWE-1333", "detect-pseudoRandomBytes": "CWE-338",
    "detect-possible-timing-attacks": "CWE-208", "detect-bidi-characters": "CWE-1007", "detect-disable-mustache-escape": "CWE-79",
    "detect-non-literal-require": "CWE-98",
}  # fmt: skip


async def eslint(directory: Path) -> dict[str, Any]:
    if not any(_has(directory, p) for p in ("*.js", "*.mjs", "*.cjs", "*.jsx")):
        return _result("ESLint security", "NOT_APPLICABLE", "There is no JavaScript code")
    node, program = shutil.which("node"), ROOT / "node_modules/eslint/bin/eslint.js"
    if not node or not program.exists():
        return _result("ESLint security", "NOT_INSTALLED", "Install it with: npm install")
    _, output, errors = await _run(node, str(program), "--config", str(RULES / "eslint.config.js"), "--format", "json", ".", directory=directory)
    if not output.strip().startswith("["):
        raise ValueError(errors.strip()[-200:] or "no result")
    data = json.loads(output)
    found = [
        {
            "rule": (rule := (m.get("ruleId") or "parse-error").split("/")[-1]), "severity": "HIGH" if m["severity"] == 2 else "MEDIUM",
            "file": Path(f["filePath"]).resolve().relative_to(directory.resolve()).as_posix(), "line": m.get("line", 0), "message": m["message"], "cwe": _ESLINT_CWE.get(rule),
        }  # fmt: skip
        for f in data
        for m in f["messages"]
        if m.get("ruleId")
    ]
    return _result("ESLint security", "COMPLETED", f"{len(data)} files checked with 13 security rules", found)


async def bandit(directory: Path) -> dict[str, Any]:
    if not _has(directory, "*.py"):
        return _result("Bandit", "NOT_APPLICABLE", "There is no Python code")
    tool = settings.tool("bandit")
    if not tool:
        return _result("Bandit", "NOT_INSTALLED", "Install it with: npm run setup:tools")
    _, output, _ = await _run(str(tool), "-r", ".", "-f", "json", "-q", directory=directory)
    found = [
        {"rule": r["test_id"], "severity": r["issue_severity"], "file": r["filename"].replace("\\", "/"), "line": r["line_number"], "message": r["issue_text"], "cwe": f"CWE-{r['issue_cwe']['id']}" if r.get("issue_cwe") else None}
        for r in json.loads(output)["results"]
    ]
    return _result("Bandit", "COMPLETED", "Python code checked", found)


async def npm_audit(directory: Path) -> dict[str, Any]:
    npm = shutil.which("npm")
    # The sample website shares this project's lock file.
    folder = directory if (directory / "package-lock.json").exists() else ROOT if directory == settings.sample_source else None
    if not (directory / "package.json").exists():
        return _result("npm audit", "NOT_APPLICABLE", "There is no package.json")
    if not npm or not folder:
        return _result("npm audit", "NOT_APPLICABLE", "There is no package-lock.json to check")
    scope = ["--workspace", "honeyshop"] if folder == ROOT else []
    _, output, _ = await _run(npm, "audit", "--json", "--package-lock-only", "--ignore-scripts", *scope, directory=folder)
    data = json.loads(output or "{}")
    if "vulnerabilities" not in data:
        raise ValueError(str(data.get("message") or data.get("error") or "no result")[:200])
    severity = {"critical": "HIGH", "high": "HIGH", "moderate": "MEDIUM"}
    found = [
        {"rule": name, "severity": severity.get(v["severity"], "LOW"), "file": "package-lock.json", "line": 0, "message": f"Known {v['severity']} vulnerability in {name} {v.get('range', '')}", "cwe": None}
        for name, v in data["vulnerabilities"].items()
    ]
    total = data.get("metadata", {}).get("dependencies", {}).get("total", 0)
    return _result("npm audit", "COMPLETED", f"{total} installed packages checked against the npm advisory list", found)


async def pip_audit(directory: Path) -> dict[str, Any]:
    if not (directory / "requirements.txt").exists():
        return _result("pip-audit", "NOT_APPLICABLE", "There is no requirements.txt")
    tool = settings.tool("pip-audit")
    if not tool:
        return _result("pip-audit", "NOT_INSTALLED", "Install it with: npm run setup:tools")
    # Without --no-deps and --disable-pip the packages themselves would be downloaded and built.
    _, output, errors = await _run(str(tool), "-r", "requirements.txt", "-f", "json", "--no-deps", "--disable-pip", "--progress-spinner", "off", directory=directory)
    if not output.strip():
        raise ValueError(errors.strip()[-200:] or "no result")
    found = [
        {"rule": v["id"], "severity": "MEDIUM", "file": "requirements.txt", "line": 0, "message": f"{d['name']} {d.get('version')}: {v.get('description', '')[:200]}", "cwe": None}
        for d in json.loads(output)["dependencies"]
        for v in d.get("vulns", [])
    ]
    return _result("pip-audit", "COMPLETED", "Python packages checked", found)


SCANNERS: dict[str, Callable[[Path], Any]] = {"Semgrep": semgrep, "ESLint security": eslint, "Bandit": bandit, "npm audit": npm_audit, "pip-audit": pip_audit}


async def scan(directory: str, only: list[str] | None = None) -> list[dict[str, Any]]:
    async def one(name: str) -> dict[str, Any]:
        try:
            return await SCANNERS[name](Path(directory))
        except TimeoutError:
            return _result(name, "FAILED", f"Stopped after {TIMEOUT} seconds")
        except (OSError, ValueError, KeyError) as error:
            return _result(name, "FAILED", f"{type(error).__name__}: {error}"[:300])

    return list(await asyncio.gather(*(one(name) for name in only or SCANNERS)))


def installed() -> dict[str, bool]:
    return {"Semgrep": settings.tool("semgrep") is not None, "ESLint security": (ROOT / "node_modules/eslint/bin/eslint.js").exists(), "Bandit": settings.tool("bandit") is not None, "npm audit": shutil.which("npm") is not None, "pip-audit": settings.tool("pip-audit") is not None}
