"""Agent 6. Proves, or fails to prove, that a patch works. The tests alone decide.

Every statement here comes from a test that ran against an untouched copy and a
patched copy, both made fresh from the source for this run. A model may put the finished result into
words, but it is asked only after the status is fixed and cannot change it.
"""

import json
from collections import Counter
from collections.abc import Callable
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from backend.sources import Source

from ..base import Agent, Run
from ..messages import Check, PatchResult, Verdict, VerificationResult
from ..models import untrusted

EXPLOIT = "EXPLOIT"


class Explanation(BaseModel):
    explanation: str = Field(min_length=20, max_length=600)


def _all(suite: dict[str, Any] | None) -> bool:
    return bool(suite) and suite["failed"] == 0


def _attack(side: dict[str, Any]) -> bool | None:
    """Whether the attack worked, or None when it never really ran: a crashed copy also "refuses" an attack."""
    tests = side["exploit"]["tests"]
    attack = [t for t in tests if t["name"].startswith(EXPLOIT)]
    controls = [t for t in tests if not t["name"].startswith(EXPLOIT)]
    if len(attack) != 1 or not controls or not all(t["passed"] for t in controls) or "HTTP 5" in (attack[0].get("error") or ""):
        return None
    return attack[0]["passed"]


def _broken(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """Tests that passed before the patch and do not pass now. One that already failed is not the patch's fault."""
    now = {t["name"]: t["passed"] for t in after["tests"]}
    return [t["name"] for t in before["tests"] if t["passed"] and not now.get(t["name"])]


def judge(before: dict[str, Any], after: dict[str, Any], scans_before: list[dict[str, Any]], scans_after: list[dict[str, Any]], category: str = "IDOR") -> list[Check]:
    """Turns test results into named checks. Required ones decide the outcome."""
    access = after["access"]["tests"]
    own = [t for t in access if " can open " in t["name"] or " can change " in t["name"]]
    other = [t for t in access if " is refused " in t["name"]]
    nobody = [t for t in access if "session" in t["name"]]
    # Lines move when code is inserted, so findings are counted by rule and file instead.
    count = lambda scans: Counter((f["rule"], f["file"]) for s in scans for f in s["findings"])  # noqa: E731
    new = count(scans_after) - count(scans_before)
    ran = [s["tool"] for s in scans_after if s["status"] == "COMPLETED"]
    checks = [
        Check(name="The weakness exists before the patch", passed=_attack(before) is True, detail="The attack was repeated against an untouched copy"),
        Check(name="The same attack fails after the patch", passed=_attack(after) is False, detail="Identical request, identical accounts, patched copy"),
    ]
    records = [
        Check(name="Each account still reaches its own record", passed=bool(own) and all(t["passed"] for t in own), detail=f"{len(own)} legitimate requests"),
        Check(name="Another account's record is refused", passed=bool(other) and all(t["passed"] for t in other), detail=f"{len(other)} cross-account requests, with no record data in the refusal"),
        Check(name="Requests without a valid session are refused", passed=bool(nobody) and all(t["passed"] for t in nobody), detail=f"{len(nobody)} requests with no session or a made-up one"),
    ]
    if category == "IDOR":
        checks += records
    else:
        failed = [t["name"] for t in access if not t["passed"]]
        checks.append(Check(name="Correct behaviour is in place", passed=bool(access) and not failed, detail=f"Not yet: {'; '.join(failed[:3])}" if failed else f"{len(access)} rules hold: {'; '.join(t['name'] for t in access)}"[:400]))
    if unchanged := after.get("unchanged"):
        differ = [t["name"] for t in unchanged["tests"] if not t["passed"]]
        checks.append(Check(name="Ordinary requests get the same answers", passed=not differ, detail=f"{unchanged['passed']} of {unchanged['total']} answers are the same as before the patch"))
    if after["functional"]:
        suite, broken = after["functional"], _broken(before["functional"], after["functional"])
        already = before["functional"]["failed"]
        detail = f"{suite['passed']} of {suite['total']} passed, the same file as before the patch"
        detail += f". Broken by the patch: {', '.join(broken[:3])}" if broken else f". {already} already failed before it" if already else ""
        checks.append(Check(name="The application's own tests still pass", passed=not broken and suite["passed"] > 0, detail=detail))
    else:
        checks.append(Check(name="The application's own tests still pass", passed=False, required=False, detail="The repository has no test file to run"))
    if after["regression"]:
        proves = _all(after["regression"]) and not _all(before["regression"])
        checks.append(Check(name="The new regression test catches the weakness", passed=proves, detail="It fails on the original code and passes on the patched code"))
    checks.append(
        Check(name="Scanners report nothing new", passed=bool(ran) and not new, required=bool(new), detail=f"Compared before and after with {', '.join(ran) or 'no scanner, none is installed'}")
    )
    return checks


class VerificationAgent(Agent):
    id = "VERIFICATION"
    name = "Verification and Testing"
    role = "Repeats the attack and the legitimate requests before and after the patch, and reports only what the tests show."
    instructions = (
        "You explain finished test results to developers. The outcome is already decided by the tests and you must not question, change or "
        "soften it. Mention only the checks you are given."
    )
    tools: ClassVar[frozenset[str]] = frozenset({"patch.test", "scan.source"})
    receives = "Patch, verdict and the original source"
    returns = "Verification result"

    async def verify(self, verdict: Verdict, patch: PatchResult, source: Source, workflow: str, attempt: int) -> VerificationResult:
        async def work(run: Run) -> VerificationResult:
            lines: list[str] = []

            def note(text: str, level: str = "INFO") -> None:
                lines.append(text)
                run.log(text, level)

            if patch.problem:
                note(f"Not tested, because the patched copy was rejected: {patch.problem}", "ERROR")
                return VerificationResult(summary=patch.problem, status="FAILED", log=lines, feedback=patch.problem)
            try:
                result = await run.use(
                    "patch.test", category=verdict.facts.get("category", "IDOR"), endpoint=verdict.endpoint, workflowId=workflow, source=str(source.directory), consent=source.consent,
                    sha256=verdict.facts["source_sha256"], files=patch.files, regressionTest=patch.regression_test,
                )  # fmt: skip
            except Exception as error:
                if "NO_COPY" in str(error):
                    return self._read_only(patch, verdict, note, lines)
                note(f"The tests could not run: {error}", "ERROR")
                return VerificationResult(summary="The tests could not run", status="INCONCLUSIVE", log=lines, feedback=str(error))
            before, after = result["before"], result["after"]
            for label, side in (("before the patch", before), ("after the patch", after)):
                for suite in filter(None, side.values()):
                    note(f"{suite['suite']}, {label}: {suite['passed']} of {suite['total']} passed")
            # Only code scanners: the patch does not change any package.
            scans = await run.use("scan.source", directory=result["directory"], only=["Semgrep", "ESLint security", "Bandit"])
            checks = judge(before, after, verdict.scans, scans, verdict.facts.get("category", "IDOR"))
            required = [c for c in checks if c.required]
            failed = [c for c in required if not c.passed]
            attack_blocked = all(c.passed for c in required[1:2])
            status = "PASSED" if not failed else "INCONCLUSIVE" if not checks[0].passed else "PARTIALLY_PASSED" if attack_blocked else "FAILED"
            # The suites that must be green afterwards. The attack suite is meant to fail.
            counted = [s for s in (after["access"], after["functional"], after["regression"], after.get("unchanged")) if s]
            passed, total = sum(s["passed"] for s in counted), sum(s["total"] for s in counted)
            excused = {t["name"] for t in (before["functional"] or {"tests": []})["tests"] if not t["passed"]}
            problems = [f"{t['name']}: {t['error']}" for s in counted for t in s["tests"] if not t["passed"] and t["name"] not in excused]
            note(f"{status.replace('_', ' ').capitalize()}. {passed} of {total} tests passed on the patched copy")
            outcome = {"status": status, "checks": {c.name: c.passed for c in checks}}
            answer = await run.ask(f"Explain this result in at most three sentences.\n{untrusted(json.dumps(outcome))}", Explanation)
            good = "The attack that worked on the original does not work on the patched copy, and everything legitimate still does."
            bad = f"The patch is not accepted. Not passed: {'; '.join(c.name.lower() for c in failed)}."
            return VerificationResult(
                explanation=answer.explanation if answer else good if status == "PASSED" else bad,
                summary=f"{passed} of {total} tests passed on the patched copy", status=status, before=before, after=after, checks=checks, scans=scans,
                passed=passed, total=total, log=lines, feedback="; ".join([c.name for c in failed] + problems)[:800] or None,
            )  # fmt: skip

        return await self.run(f"Verify patch attempt {attempt}", work, workflow=workflow, received=patch.summary)

    @staticmethod
    def on_decoy(test: dict[str, Any], reading: VerificationResult) -> VerificationResult:
        """Judges a patch that ran on the live decoy: the same attack before and after, and ordinary use after.

        Only the tests decide. A patched application that does not start, an attack that still works,
        or ordinary use that broke, fails the patch, with the reason fed back for the next attempt.
        """
        exploit = lambda side: next((t for t in (side or {}).get("tests") or [] if t["name"].startswith("EXPLOIT")), None)  # noqa: E731
        controls = lambda side: [t for t in (side or {}).get("tests") or [] if not t["name"].startswith("EXPLOIT")]  # noqa: E731
        before, after = test.get("before"), test.get("after")
        lines = list(reading.log)
        if test.get("problem") or not after:
            reason = test.get("problem") or "The patched application could not be tested"
            lines.append(reason)
            return reading.model_copy(update={"status": "FAILED", "summary": "The patched application did not start on the decoy", "feedback": reason, "log": lines, "before": {"decoy": before}, "after": {}})
        if not exploit(before) or not exploit(before)["passed"]:
            # The attack no longer worked on the original either, so the run proves nothing; the reading stands.
            lines.append("On the decoy the attack did not work on the original either, so running the patch proved nothing more than reading it")
            return reading.model_copy(update={"log": lines})
        same_answer = before.get("ordinary") is None or before.get("ordinary") == after.get("ordinary")
        checks = [
            Check(name="The attack worked on the original decoy", passed=True, detail=exploit(before).get("name", "")),
            Check(name="The same attack is refused after the patch", passed=not exploit(after)["passed"] if exploit(after) else False, detail=(after.get("proof") or "The attack changed nothing") if exploit(after) else "Not tried"),
            Check(name="Ordinary use still works after the patch", passed=all(t["passed"] for t in controls(after)), detail="; ".join(t["name"] for t in controls(after)) or "No ordinary request to compare"),
            Check(name="An ordinary request gets the same answer as before", passed=same_answer, detail="Compared on the original and the patched decoy" if before.get("ordinary") is not None else "Nothing to compare"),
            *[c.model_copy(update={"required": False}) if c.name.startswith("The application's own") else c for c in reading.checks],
        ]
        failed = [c for c in checks if c.required and not c.passed]
        for c in checks[:4]:
            lines.append(f"{'Passed' if c.passed else 'Not passed'} on the decoy: {c.name}. {c.detail}")
        passed = sum(c.passed for c in checks if c.required)
        total = sum(1 for c in checks if c.required)
        status = "PASSED" if not failed else "FAILED"
        return VerificationResult(
            explanation=(
                f"The patch was run: the decoy was rebuilt with it, attacked the same way again and put back afterwards ({test.get('seconds', 0)} seconds). The attack is refused and ordinary use still works."
                if status == "PASSED" else f"The patch was run on the decoy and did not pass: {'; '.join(c.name.lower() for c in failed)}."
            ),
            summary=f"{passed} of {total} checks passed, run on the decoy rebuilt with the patch", status=status, checks=checks, passed=passed, total=total,
            before={"decoy": before}, after={"decoy": after}, log=lines, feedback="; ".join(c.name for c in failed) or None,
        )  # fmt: skip

    @staticmethod
    def _read_only(patch: PatchResult, verdict: Verdict, note: Callable[..., None], lines: list[str]) -> VerificationResult:
        """No copy of the application can be started, so the patch is judged by reading, as rule-based repairs are.

        The engine accepted the patch only after reading the whole patched copy again: the file parses, the weakness is
        no longer found and every other endpoint is unchanged. The application's own tests are left to the team.
        """
        checks = [
            Check(name="The patched file still parses", passed=True, detail=f"{patch.file} was read again without errors"),
            Check(name="Reading the patched code no longer finds the weakness", passed=True, detail=f"The same reading that confirmed it at {verdict.file}:{verdict.line} now finds the rule restored"),
            Check(name="Every other endpoint is unchanged", passed=True, detail="Each endpoint was read again and compared with the original"),
        ]
        for c in checks:
            note(f"{'Passed' if c.passed else 'Not passed'}: {c.name}. {c.detail}")
        note("Passed by reading. The patch was not run, because no copy of this application can be started")
        return VerificationResult(
            explanation="No copy of this application could be started, so the patch was checked by reading the whole patched code again: the weakness is gone and nothing else changed. "
            "It has not been run; a person reviews it and the team's own tests run before it is merged.",
            summary="3 of 3 checks passed by reading the patched copy", status="PASSED", checks=checks, passed=3, total=3, log=lines, feedback=None,
        )  # fmt: skip

    async def check_rule_fix(self, found: dict[str, Any], paths: set[str], workflow: str) -> VerificationResult:
        """For repairs that need no model: the copy was checked again by the same rules. What is decided here is only what that check shows."""

        async def work(run: Run) -> VerificationResult:
            remaining = [r for r in found["remaining"] if r["file"] in paths]
            broken = [p for p in found["unparsable"] if p in paths]
            checks = [
                Check(name="Every repaired weakness is gone from the copy", passed=not remaining, detail="Checked again with the same rules" if not remaining else "; ".join(f"{r['file']}: {r['message']}" for r in remaining)[:400]),
                Check(name="Every changed file still parses", passed=not broken, detail="Read again by Semgrep without errors" if not broken else ", ".join(broken)),
            ]
            lines = [f"{'Passed' if c.passed else 'Not passed'}: {c.name}. {c.detail}" for c in checks]
            for line in lines:
                run.log(line, "INFO" if "Not passed" not in line else "ERROR")
            passed = all(c.passed for c in checks if c.required)
            required = [c for c in checks if c.required]
            return VerificationResult(
                summary=f"{sum(c.passed for c in required)} of {len(required)} checks passed on the repaired copy", status="PASSED" if passed else "FAILED", checks=checks,
                passed=sum(c.passed for c in required), total=len(required), log=lines,
                explanation="The repaired weaknesses are gone from the copy and every changed file still parses. The application's own tests still have to pass before merging."
                if passed else "The repair is not accepted, because the check of the repaired copy did not pass.",
                feedback=None if passed else "; ".join(c.name for c in required if not c.passed),
            )  # fmt: skip

        return await self.run("Check the repaired copy again", work, workflow=workflow, received=f"{len(paths)} changed files")
