"""Text a person reads: the pull request and the downloadable remediation report."""

from typing import Any

from ..messages import PatchResult, Verdict, VerificationResult
from ..patterns import pattern


def _table(suite: dict[str, Any] | None) -> str:
    if not suite:
        return "_Not run._"
    rows = "\n".join(f"| {t['name']} | {'Pass' if t['passed'] else 'Fail'} |" for t in suite["tests"])
    return f"| Test | Result |\n|---|---|\n{rows}"


def _choice(patch: PatchResult) -> str:
    """Why this repair, and what else was weighed. Empty for a patch written without the planner."""
    if not patch.plan:
        return ""
    rows = "\n".join(f"| {o['name']} | {o['status'].capitalize()} | {'; '.join(o.get('reasons') or []) if o['status'] in ('chosen', 'possible') else o.get('problem') or ''} |" for o in patch.plan)
    rule = f"Rule the attack broke: {patch.rule_text}\n\n" if patch.rule_text else ""
    return f"\n{rule}| Repair weighed | Outcome | Why |\n|---|---|---|\n{rows}\n"


def _sections(verdict: Verdict, patch: PatchResult, result: VerificationResult) -> str:
    evidence = "\n".join(f"- {e}" for e in verdict.evidence)
    references = "\n".join(f"- [{r['title']}]({r['url']})" for r in verdict.references)
    checks = "\n".join(f"| {c.name} | {'Yes' if c.passed else 'No'} | {c.detail} |" for c in result.checks)
    return f"""## Summary
{verdict.severity.capitalize()} severity {pattern(verdict.facts.get('category', 'IDOR')).plain} ({verdict.cwe}, {verdict.owasp}) in `{verdict.endpoint}`.

## Root cause
{verdict.root_cause}

Affected code: `{verdict.function}` in `{verdict.file}`, line {verdict.line}.

## Evidence
{evidence}

## Fix
{patch.explanation}
{_choice(patch)}

```diff
{patch.diff.strip()}
```

## Verification: {result.status.replace("_", " ").lower()}
| Check | Passed | How it was checked |
|---|---|---|
{checks}

**Attack reproduction before the patch**

{_table(result.before.get("exploit"))}

**The same attack after the patch** (the test named EXPLOIT must fail)

{_table(result.after.get("exploit"))}

**Correct behaviour after the patch**

{_table(result.after.get("access"))}

**The application's own tests after the patch**

{_table(result.after.get("functional"))}

## References
{references or "- None"}

## Review
HONEYTRAP AI never merges or deploys. A person must review this change.
"""


def describe_pull_request(verdict: Verdict, patch: PatchResult, result: VerificationResult) -> tuple[str, str]:
    parts = [p for p in verdict.endpoint.split("/") if p and not p.startswith(":")]
    subject = parts[-1].removesuffix("s") if len(parts) > 1 else "record"
    change = {
        "SQL_INJECTION": f"Pass {subject} search values as SQL parameters",
        "MISSING_ROLE": f"Require the administrator role for {'/'.join(parts[-2:])}",
        "PATH_TRAVERSAL": f"Keep {subject} file names inside their folder",
    }.get(verdict.facts.get("category", "IDOR"), f"Enforce ownership on {subject} {'changes' if verdict.facts.get('changes_record') else 'access'}")
    return f"[HONEYTRAP AI] {change} ({verdict.cwe})", _sections(verdict, patch, result)


def remediation_report(application: str, verdict: Verdict, patch: PatchResult, result: VerificationResult, reasoning: str, decision: str | None) -> str:
    state = {"APPROVED": "Approved by a person", "REJECTED": "Rejected by a person"}.get(decision or "", "Waiting for a person to review it")
    return f"# Remediation report: {application}\n\n**Analysis:** {reasoning}  \n**Decision:** {state}\n\n{_sections(verdict, patch, result)}"
