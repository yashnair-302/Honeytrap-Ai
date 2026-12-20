"""Agent 5. Works out how to repair a confirmed weakness, writes the patch in a copy, with a test that guards it.

There is no fixed patch per kind of weakness. The engine's repair planner reads
what the attack reached and which rule that broke, lets every repair move that
could restore the rule write its change, and ranks them by what the project
already does, what ordinary visitors would notice, size, what the attacker
tried, and how often each move passed the tests before. A model, when there is
one, gets the same facts and may write its own replacement, which competes
with the planner's options. The Verification agent, not this one, decides
whether a patch works; a failed patch sends the next option in.
"""

from collections.abc import Iterable
from typing import Any, ClassVar

from backend.database import HoneypotEvent
from backend.sources import Source

from ..base import Agent, Run
from ..detective.campaigns import identity, link
from ..messages import PatchProposal, PatchResult, RuleFix, Verdict
from ..models import untrusted


MAX_ATTEMPTS = 4
MODEL_ATTEMPTS = 2


def unpatchable(verdict: Verdict) -> str | None:
    """Why no code patch can be written, when the code reader could not follow the endpoint's code.

    The attack is still proven on the live decoy; the repair then falls to a person, the rule-based fixes and the shield.
    """
    if verdict.facts.get("route_found", True):
        return None
    place = f" It was found by its address in {verdict.file}:{verdict.line}." if verdict.file else " It is made by a library or framework, so no line of the source declares it."
    return f"The code reader could not follow the code behind {verdict.endpoint}, so no patch can be written and checked automatically.{place} The shield on the decoy stops the attack meanwhile."


def may_retry(attempt: int, patch: PatchResult) -> bool:
    """Another attempt while an option is left that has not been tried, up to MAX_ATTEMPTS. A model may write twice."""
    if attempt >= MAX_ATTEMPTS:
        return False
    untried = any(option.get("status") == "possible" for option in patch.plan)
    return untried or (patch.source == "language model" and attempt < MODEL_ATTEMPTS)


def attack_behaviour(event: HoneypotEvent | None, history: Iterable[HoneypotEvent] = ()) -> dict[str, Any]:
    """What the visitor behind the event did on the decoy: signed in or not, how many strangers' records, which spellings."""
    if event is None:
        return {}
    history = list(history)
    # The attacker's other faces count too: records spread over two accounts are still one person walking through them.
    faces = set(link(event, history).identities)
    same = [e for e in [*history, event] if identity(e) in faces or (e.actor and e.actor == event.actor) or (not e.actor and not event.actor and e.source_ip == event.source_ip)]
    same = list({e.id: e for e in same}.values())
    records = {e.target_resource for e in same if e.target_resource and e.expected_owner and e.expected_owner != e.actor}
    attacks = [e for e in same if e.classification != "NORMAL"]
    return {
        "signedIn": bool(event.actor), "records": len(records), "requests": len(same), "identities": len(faces),
        "kinds": sorted({e.event_type for e in attacks if e.event_type}), "spellings": list(dict.fromkeys(e.path for e in attacks))[:8],
    }  # fmt: skip


def patch_evidence(patch: PatchResult) -> list[str]:
    """The lines a person sees for a written patch: what changed, why this repair, and what else was weighed."""
    others = [o["name"] for o in patch.plan if o.get("status") not in ("chosen",) and o.get("id") != patch.move]
    return [
        *([f"Rule the attack broke: {patch.rule_text}"] if patch.rule_text else []), f"Chosen repair: {patch.strategy}",
        *([f"Also weighed: {', '.join(others[:4])}"] if others else []), f"Changes {patch.file}",
        *([f"Adds {patch.regression_test}"] if patch.regression_test else []), f"Written by: {patch.source}",
    ]  # fmt: skip


class RemediationAgent(Agent):
    id = "REMEDIATION"
    name = "Autonomous Remediation"
    role = "Works out a repair from what the attack did and what the project already does, and writes it with a regression test in a separate copy."
    instructions = (
        "You write minimal security patches in the language of the code you are given. Return only the replacement function, with the same name, parameters and style. "
        "Restore the rule the attack broke, on the server. Add no imports, logging, comments or secrets, change nothing unrelated and never weaken an existing check."
    )
    tools: ClassVar[frozenset[str]] = frozenset({"patch.context", "patch.create", "autofix.source"})
    receives = "Confirmed verdict, what the attacker did, and which repairs failed before"
    returns = "Patch with regression test, and the repairs it considered"

    async def patch(
        self, verdict: Verdict, source: Source, workflow: str, attempt: int, feedback: str | None,
        tried: list[str] | None = None, history: dict[str, dict[str, int]] | None = None, behaviour: dict[str, Any] | None = None,
    ) -> PatchResult:  # fmt: skip
        if verdict.status != "CONFIRMED":
            raise ValueError("Only a confirmed vulnerability can be patched")
        tried = tried or []

        async def work(run: Run) -> PatchResult:
            request: dict[str, Any] = {
                "category": verdict.facts.get("category", "IDOR"), "endpoint": verdict.endpoint, "workflowId": workflow, "source": str(source.directory), "consent": source.consent,
                "sha256": verdict.facts["source_sha256"], "behaviour": behaviour or {}, "history": history or {}, "tried": tried,
            }  # fmt: skip
            answer = None
            if self.services.model.available and tried.count("language-model") < MODEL_ATTEMPTS:
                context = await run.use("patch.context", **request)
                lines = [f"Restore this rule: {context['rule']}"]
                if context["hide"]:
                    lines.append("The attacker walked through many records, so refuse with the same answer the code gives for a record that does not exist.")
                if context["guidance"]:
                    lines.append(context["guidance"])
                if context["options"]:
                    lines.append("Repairs that would work here: " + " | ".join(context["options"]))
                if feedback:
                    lines.append(f"The previous attempt failed: {feedback}")
                # Without a function to replace, as for a check that belongs on the route, only the planner's options remain.
                answer = await run.ask("\n".join([*lines, untrusted(context["code"])]), PatchProposal) if context["code"] else None
            result = await run.use("patch.create", **request, attempt=attempt, answer=answer.model_dump() if answer else None)
            for option in result["plan"]:
                why = "; ".join(option.get("reasons") or []) or option.get("problem") or ""
                run.log(f"{option['status'].capitalize()}: {option['name']}" + (f" ({why})" if why else ""))
            if not result["files"]:
                run.log(result["problem"], "WARNING")
            changed = sum(line[:1] in "+-" and line[:3] not in ("+++", "---") for line in result["diff"].splitlines() if line)
            run.log(f"Rule to restore: {result['ruleText']} Chosen: {result['strategy']}. {changed} changed lines, counting the new test")
            return PatchResult(
                summary=f"{result['strategy']} in {result['file']}" if result["files"] else result["problem"], problem=result["problem"], strategy=result["strategy"], source=result["source"],
                explanation=result["summary"], file=result["file"], function=result["function"], start_line=result["startLine"], original_code=result["originalCode"],
                patched_code=result["patchedCode"], original_file=result["originalFile"], files=result["files"], regression_test=result["regressionTest"], diff=result["diff"],
                move=result["move"], rule=result["rule"], rule_text=result["ruleText"], plan=result["plan"], attacker=result["attacker"],
            )  # fmt: skip

        return await self.run(f"Patch {verdict.file}, attempt {attempt}", work, workflow=workflow, received=verdict.summary)

    async def rule_fix(self, source: Source, workflow: str, category: str | None) -> dict[str, Any]:
        """The repairs that need no model, in a copy: Semgrep rules that carry their fix, and SQL rewritten to parameters. Any stack."""

        async def work(run: Run) -> RuleFix:
            found = await run.use("autofix.source", source=str(source.directory), category=category)
            if not found["available"]:
                run.log("Semgrep is not installed here, so only the SQL parameter fixer ran", "WARNING")
            for fix in found["fixes"][:20]:
                run.log(f"{fix['by']}: {fix['file']}:{fix['line']} {fix['message']}")
            related = len(found["matching"])
            run.log(f"{len(found['fixes'])} repairs found, {related} for the kind of attack the decoy saw ({category or 'unknown'})")
            return RuleFix(summary=f"{related} repairs for {category or 'the attack'} in {len({f['file'] for f in found['matching']})} files", found=found)

        return (await self.run("Repairs that need no language model", work, workflow=workflow, received=f"Attack seen: {category or 'unknown'}")).found
