"""Agent 4. Decides whether a suspicion from the decoy is real in the original source.

It starts from the source, not from the Detective's word. An attack that returns
somebody else's data from an isolated copy is proof. Clearing an endpoint takes
more: the attack has to fail and the code has to show why. A model may word the
root cause, but it cannot change the verdict.
"""

from typing import Any, ClassVar

from pydantic import BaseModel, Field

from backend.sources import Source

from ..base import Agent, Run
from ..messages import Hypothesis, Intelligence, Verdict
from ..models import untrusted
from ..patterns import pattern

EXPLOIT = "EXPLOIT"


class RootCause(BaseModel):
    root_cause: str = Field(min_length=20, max_length=600)


def evidence_from(facts: dict[str, Any]) -> list[str]:
    """What the source and the isolated copy showed, one line each."""
    lines = [f"{facts['endpoint']} is handled by {facts['handler']} in {facts['file']}:{facts['line']}"]
    if facts.get("evidence"):
        # The engine put what it read into words, because each weakness is read for something else.
        lines += facts["evidence"]
        lines += [f'Protected in {c["file"]}:{c["line"]} by "{c["code"]}"' for c in facts["checks"]]
        return lines + _shown(facts)
    signed_in = facts["authentication"]
    lines.append(f"Sign-in is required by {', '.join(signed_in)}" if signed_in else "No middleware requires sign-in")
    filters = facts["query_filters"]
    lines.append(f"The record is loaded with a query filtered by {' and '.join(filters)} only" if filters else "No query selected by a path parameter was found")
    if facts["owner_column"]:
        lines.append(f"{facts['owner_column']} identifies the owner of each {facts['entity']}")
    ineffective = facts.get("ineffective_checks", [])
    if ineffective:
        lines += [f'"{c["code"]}" in {c["file"]}:{c["line"]} compares the owner, but does not stop the request before the record is returned' for c in ineffective[:3]]
    elif not facts["ownership_enforced"]:
        lines.append("No comparison between the record owner and the signed-in account was found in the handler or its middleware")
    elif facts["ownership_checks"]:
        lines += [f'Access is enforced in {c["file"]}:{c["line"]} by "{c["code"]}"' for c in facts["ownership_checks"]]
    else:
        lines.append("The query itself is limited to the signed-in account")
    return lines + _shown(facts)


def _shown(facts: dict[str, Any]) -> list[str]:
    """What the isolated copy showed, and where else the mistake is."""
    on = "on the live decoy" if facts.get("reproduced_on") == "the live decoy" else "in the isolated copy"
    lines = [f"{'Passed' if t['passed'] else 'Failed'} {on}: {t['name']}" for t in facts["tests"] or []]
    if facts.get("decoy_proof"):
        lines.append(facts["decoy_proof"])
    if facts["problem"]:
        lines.append(f"The isolated copy could not be tested: {facts['problem']}")
    for other in facts.get("siblings", []):
        proof = "and the same attack works there" if other["reproduced"] else "which changes records" if other["changes_record"] else "found by reading the code"
        lines.append(f"The same mistake is in {other['endpoint']} ({other['file']}:{other['line']}), {proof}")
    return lines


def _reproduced(facts: dict[str, Any]) -> bool:
    """One attack that worked, with every ordinary request answered as it should be."""
    tests = facts.get("tests") or []
    attack = [t for t in tests if t["name"].startswith(EXPLOIT)]
    controls = [t for t in tests if not t["name"].startswith(EXPLOIT)]
    return not facts.get("problem") and len(attack) == 1 and attack[0]["passed"] and bool(controls) and all(t["passed"] for t in controls)


def decide(facts: dict[str, Any]) -> str:
    """A reproduced attack confirms. Clearing an endpoint needs both methods to agree. Anything else is inconclusive."""
    if not facts["route_found"]:
        # The live decoy runs the application's own code, so an attack that works there again is proof in any language.
        if _reproduced(facts):
            return "CONFIRMED"
        # An endpoint found by its address, or code in a language the reader does not read, is never proof that it is safe.
        return "INCONCLUSIVE" if facts.get("unread_routes") or facts.get("unread_languages") or facts.get("located") else "NOT_CONFIRMED"
    protected = facts["protected"] if "protected" in facts else facts["ownership_enforced"]
    if facts.get("nothing_to_attack"):
        return "NOT_CONFIRMED" if protected else "INCONCLUSIVE"
    tests = facts["tests"] or []
    attack = [t for t in tests if t["name"].startswith(EXPLOIT)]
    controls = [t for t in tests if not t["name"].startswith(EXPLOIT)]
    tested = not facts["problem"] and len(attack) == 1 and bool(controls) and all(t["passed"] for t in controls)
    if not tested:
        return "INCONCLUSIVE"
    if attack[0]["passed"]:
        return "CONFIRMED"
    return "NOT_CONFIRMED" if protected else "INCONCLUSIVE"


class AuditorAgent(Agent):
    id = "AUDITOR"
    name = "Application Security Auditor"
    role = "Reads the original source and attacks an isolated copy to find out whether the suspicion is true."
    instructions = (
        "You explain confirmed findings to developers. Use only the facts given. Do not change the verdict, the severity or the affected file, "
        "and do not add findings of your own."
    )
    tools: ClassVar[frozenset[str]] = frozenset({"audit.inspect", "scan.source"})
    receives = "Hypothesis, threat intelligence and the original source"
    returns = "Verdict"

    async def audit(self, hypothesis: Hypothesis, intelligence: Intelligence | None, source: Source, workflow: str, decoy: dict[str, Any] | None = None) -> Verdict:
        known = pattern(hypothesis.category)

        async def work(run: Run) -> Verdict:
            request = {"category": known.id, "endpoint": hypothesis.endpoint or "", "workflowId": workflow, "source": str(source.directory), "consent": source.consent}
            if decoy:
                # The same attack, repeated on the live decoy: the application's own code, isolated.
                request["decoyProof"] = decoy
            facts = await run.use("audit.inspect", **request)
            if facts["route_found"] and decide(facts) == "INCONCLUSIVE":
                run.log("The first attempt was inconclusive, so it is repeated once", "WARNING")
                facts = await run.use("audit.inspect", **request)
            scans = await run.use("scan.source", directory=str(source.directory))
            for scan in scans:
                run.log(f"{scan['tool']}: {scan['status'].lower().replace('_', ' ')}. {scan['detail']}. {len(scan['findings'])} findings")
            status = decide(facts)
            common = {
                "name": known.name, "cwe": known.cwe, "owasp": known.owasp, "endpoint": hypothesis.endpoint or "", "scans": scans, "facts": facts,
                "references": [{"title": r.title, "url": r.url} for r in (intelligence.references if intelligence else [])[:5]],
            }  # fmt: skip
            if not facts["route_found"]:
                return self._unread_verdict(hypothesis, facts, status, common, known)
            evidence = evidence_from(facts)
            agreeing = [f for s in scans for f in s["findings"] if f["file"] == facts["file"] and f.get("cwe") == known.cwe]
            evidence += [f"Semgrep independently flagged {f['file']}:{f['line']}: {f['message']}" for f in agreeing]
            place = {"file": facts["file"], "function": facts["handler"], "line": facts["line"], "test_evidence": facts["tests"] or []}
            if status != "CONFIRMED":
                safe = status == "NOT_CONFIRMED"
                cause = (
                    known.safe
                    if safe
                    else f"The isolated copy could not be tested, so nothing can be concluded. {facts['problem']}"
                    if facts["problem"]
                    else "The attack was refused, but the rule that refused it could not be found in the code, so the endpoint is not cleared."
                )
                return Verdict(
                    **common, **place, summary=f"{'Not confirmed' if safe else 'Inconclusive'}: {cause}", status=status, severity="NONE", root_cause=cause,
                    evidence=evidence, confidence=0.95 if safe else 0.3, recommended_fix="No change is needed." if safe else "A person should look at this endpoint.",
                )  # fmt: skip

            write = known.id == "IDOR" and facts.get("changes_record")
            if known.id == "IDOR":
                attacker, owner = facts["accounts"][:2]
                evidence.append(f"{attacker['user_id']} {'changed' if write else 'received'} {owner['resource']}, which belongs to {owner['user_id']}")
            ineffective = facts.get("ineffective_checks")
            missing = (
                f"The check in {ineffective[0]['file']}:{ineffective[0]['line']} does not stop the request in time." if ineffective
                else "Signing in is checked; ownership is not." if facts["authentication"]
                else "Nobody even has to sign in."
            )  # fmt: skip
            cause = facts.get("cause") or (
                f"{facts['handler']} {'changes' if write else 'loads'} the {facts['entity'] or 'record'} by the identifier in the address{'' if write else ' and returns it'} without enforcing that "
                f"{facts.get('owner_column') or 'its owner'} is the signed-in account. {missing}"
            )
            if others := facts.get("siblings"):
                cause += f" The same mistake appears in {len(others)} other endpoint{'s' if len(others) > 1 else ''}: {', '.join(o['endpoint'] for o in others[:5])}."
                run.log(f"Searched every other endpoint for the same mistake and found it in {len(others)}", "WARNING")
            lines = "\n".join(evidence)
            answer = await run.ask(f"State the root cause in two plain sentences.\n{untrusted(f'Facts:{chr(10)}{lines}{chr(10)}Handler:{chr(10)}{facts["code"]}')}", RootCause)
            return Verdict(
                **common, **place, summary=f"Confirmed {known.cwe} in {facts['file']}:{facts['line']}", status=status, severity=known.severity,
                root_cause=answer.root_cause if answer else cause, evidence=evidence, confidence=0.99 if agreeing else 0.97, recommended_fix=known.secure_pattern,
            )  # fmt: skip

        return await self.run(f"Audit {hypothesis.endpoint}", work, workflow=workflow, reference=hypothesis.reference, received=hypothesis.summary)

    @staticmethod
    def _unread_verdict(hypothesis: Hypothesis, facts: dict[str, Any], status: str, common: dict[str, Any], known: Any) -> Verdict:
        """For an endpoint the code reader did not follow: in another language, or written in a way it does not read.
        Where it is comes from its address; whether it is weak comes from the attack repeated on the live decoy."""
        located = facts.get("located") or {}
        route, handler = located.get("route"), located.get("handler")
        place = handler or route
        evidence = []
        if route:
            evidence.append(f"{hypothesis.endpoint} is declared in {route['file']}:{route['line']}: {route['code'][:160]}")
        if handler:
            evidence.append(f"It is handled by {handler['name']} in {handler['file']}:{handler['line']}")
        if facts.get("unread_languages"):
            evidence.append(f"The code reader does not read {', '.join(facts['unread_languages'])}, so the endpoint was found by its address")
        evidence += [f"{'Passed' if t['passed'] else 'Failed'} on {facts.get('reproduced_on') or 'a copy'}: {t['name']}" for t in facts.get("tests") or []]
        if facts.get("decoy_proof"):
            evidence.append(facts["decoy_proof"])
        if facts.get("problem"):
            evidence.append(f"No copy could be tested: {facts['problem']}")
        where = {"file": place["file"], "line": place["line"], "function": handler["name"] if handler else ""} if place else {}
        if status == "CONFIRMED":
            at = f" in {place['file']}:{place['line']}" if place else ""
            cause = (
                f"The attack worked again on the live decoy, which runs the application's own code{at}. "
                + (f"{facts['decoy_proof']}." if facts.get("decoy_proof") else "")
            )
            return Verdict(
                **common, **where, summary=f"Confirmed {known.cwe}{at}, repeated on the live decoy", status=status, severity=known.severity, root_cause=cause.strip(),
                evidence=evidence, confidence=0.9 if place else 0.8, recommended_fix=known.secure_pattern,
            )  # fmt: skip
        if status == "INCONCLUSIVE":
            unread = facts.get("unread_routes")
            cause = (
                f"The endpoint is in {place['file']}:{place['line']}, but the attack could not be repeated on a copy, so it is not proven." if place
                else f"The endpoint was not found, but {unread} routes or files could not be read, so it may still exist." if unread
                else "The endpoint was not found, and part of the code is in a language the code reader does not read, so it may still exist."
            )  # fmt: skip
            return Verdict(
                **common, **where, summary=f"Inconclusive: {cause}", status=status, severity="NONE", root_cause=cause, evidence=evidence or [f"No route matches {hypothesis.endpoint}"],
                confidence=0.4 if place else 0.2, recommended_fix="A person should look at this endpoint.",
            )  # fmt: skip
        return Verdict(
            **common, summary="Not confirmed: the endpoint was not found in the source", status=status, severity="NONE", root_cause="The endpoint does not exist in the original source.",
            evidence=[f"No route matches {hypothesis.endpoint}"], confidence=0.9, recommended_fix="No change is needed.",
        )  # fmt: skip
