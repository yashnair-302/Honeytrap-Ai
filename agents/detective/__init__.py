"""Agent 2. Watches the decoy and turns suspicious visits into hypotheses. It never claims proof."""

import json
from datetime import datetime
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from backend.database import HoneypotEvent
from backend.security import redact

from ..base import Agent, Run
from ..messages import Evidence, Hypothesis, IncomingEvent
from ..models import untrusted
from ..patterns import pattern
from .campaigns import STAGES, Campaign, link
from .visitors import ATTACKER, CUSTOMER, SCRIPTED, Judgement, judge, signs_of, visits_of

MINIMUM_CONFIDENCE = 0.6
MAXIMUM_CONFIDENCE = 0.97  # An estimate, so never certain.
SIMULATOR = "honeytrap-simulated-"

# Strongest first.
TYPES = {
    "CROSS_ACCOUNT_ACCESS": ("SUSPICIOUS_RESOURCE_ACCESS", "Insecure direct object reference", "CWE-639"),
    "FOREIGN_RECORD_CHANGED": ("SUSPICIOUS_RESOURCE_ACCESS", "Insecure direct object reference", "CWE-639"),
    # The owner of the record is not known, so it is reported and never passed off as normal.
    "UNOWNED_RECORD_ACCESS": ("SUSPICIOUS_RESOURCE_ACCESS", "Possible insecure direct object reference", "CWE-639"),
    # What the application did, whatever the attack looked like.
    "INPUT_REACHED_ENGINE": ("INPUT_TOOK_EFFECT", "Visitor text reached a database or interpreter", "CWE-89"),
    "INPUT_UNESCAPED_IN_ANSWER": ("INPUT_TOOK_EFFECT", "Visitor markup returned in a page unescaped", "CWE-79"),
    "ANSWER_WIDENED": ("INPUT_TOOK_EFFECT", "A visitor's value widened the answer", "CWE-20"),
    "REDIRECT_TO_VISITOR_HOST": ("INPUT_TOOK_EFFECT", "Redirect to a host the visitor chose", "CWE-601"),
    "APPLICATION_BROKE": ("APPLICATION_ERROR", "The application failed on visitor input", "CWE-248"),
    "SUSPICIOUS_INPUT": ("SUSPICIOUS_INPUT", "Injection attempt", "CWE-89"),
    "IDENTIFIER_ENUMERATION": ("RESOURCE_ENUMERATION", "Unusual enumeration", "CWE-639"),
    "ADMIN_PROBE": ("ADMINISTRATIVE_PROBE", "Broken access control probe", "CWE-862"),
    "REPEATED_DENIAL": ("AUTHENTICATION_FAILURES", "Repeated refused requests", "CWE-287"),
    "UNKNOWN_ENDPOINT": ("ROUTE_ENUMERATION", "Route enumeration", "CWE-284"),
}
# What suspicious input was aimed at, so that the right guidance is looked up.
KINDS = {
    "SQL_INJECTION": ("SQL injection attempt", "CWE-89"),
    "NOSQL_INJECTION": ("NoSQL injection attempt", "CWE-943"),
    "CROSS_SITE_SCRIPTING": ("Cross-site scripting attempt", "CWE-79"),
    "PATH_TRAVERSAL": ("Path traversal attempt", "CWE-22"),
    "COMMAND_INJECTION": ("Operating system command injection attempt", "CWE-78"),
    "SSRF": ("Server-side request forgery attempt", "CWE-918"),
    "TEMPLATE_INJECTION": ("Template injection attempt", "CWE-1336"),
}
# How each activity is named when a visitor's steps are told as one story.
STEPS = {
    "ROUTE_ENUMERATION": "looked for hidden addresses (ATT&CK T1595, active scanning)",
    "AUTHENTICATION_FAILURES": "was refused again and again (ATT&CK T1110, brute force)",
    "ADMINISTRATIVE_PROBE": "reached for administrative functions",
    "SUSPICIOUS_INPUT": "sent attack input (ATT&CK T1190, exploiting a public application)",
    "INPUT_TOOK_EFFECT": "sent something the application acted on when it should not have",
    "APPLICATION_ERROR": "made the application fail",
    "RESOURCE_ENUMERATION": "tried many record identifiers",
    "PROFILE_ID_TAMPERING": "opened another account's profile",
    "SUSPICIOUS_RESOURCE_ACCESS": "opened another account's record",
}


def probes(event: HoneypotEvent) -> set[str]:
    """The kinds of attack input in one request."""
    return {i["kind"] for i in event.indicators if i.get("kind")}


def suspicion(event: HoneypotEvent) -> str | None:
    """The weakness an event points to, if it is one the audit can prove or rule out."""
    templates = {i["template"] for i in event.indicators}
    if "CROSS_ACCOUNT_ACCESS" in templates:
        return "IDOR"
    # Attack input says something about the application only if it was sent to an address the application has.
    if event.endpoint and "SUSPICIOUS_INPUT" in templates and (kinds := probes(event) & {"SQL_INJECTION", "PATH_TRAVERSAL"}):
        return min(kinds)
    # The decoy copies the original's rules. Where it refuses, the original does too.
    if event.endpoint and "ADMIN_PROBE" in templates and event.http_status < 300:
        return "MISSING_ROLE"
    return None


def by_same_visitor(event: HoneypotEvent, history: list[HoneypotEvent]) -> list[HoneypotEvent]:
    return [e for e in visits_of(event, history) if e.id != event.id]


def campaign(event: HoneypotEvent, history: list[HoneypotEvent]) -> list[str]:
    """The different things this visitor did up to now, in order. Two or more suggest a plan rather than an accident."""
    earlier = sorted((e for e in by_same_visitor(event, history) if e.created_at <= event.created_at), key=lambda e: e.created_at)
    return list(dict.fromkeys(e.event_type for e in [*earlier, event] if e.event_type in STEPS))


def behaviour(event: HoneypotEvent, history: list[HoneypotEvent]) -> dict[str, Any]:
    """How this visitor acts over time, compared with nothing but their own requests."""
    mine = [e for e in by_same_visitor(event, history) if e.created_at <= event.created_at]
    recent = sorted([*mine, event], key=lambda e: e.created_at)[-50:]
    moments = [datetime.fromisoformat(e.created_at) for e in recent]
    minute = sum((moments[-1] - m).total_seconds() <= 60 for m in moments)
    signs = []
    if minute >= 30:
        signs.append(f"{minute} requests in one minute")
    if "TOO_FAST" in signs_of(recent):
        signs.append("The same request is repeated faster than a person can click")
    if SCRIPTED.search(event.user_agent):
        signs.append("The client identifies itself as a script or tool")
    if (refused := sum(e.http_status in (401, 403) for e in recent)) >= 3:
        signs.append(f"{refused} refused requests")
    if (missing := sum(e.http_status == 404 for e in recent)) >= 5:
        signs.append(f"{missing} requests for things that do not exist")
    if len(agents := {e.user_agent for e in recent}) >= 3:
        signs.append(f"{len(agents)} different client names from one visitor")
    return {"requests": len(recent), "perMinute": minute, "refused": refused, "notFound": missing, "signs": signs}


def campaign_signs(linked: Campaign) -> list[str]:
    """What linking added, in the words a person reads."""
    signs = [f"Linked to {len(linked.identities) - 1} other identit{'y' if len(linked.identities) == 2 else 'ies'}: {reason}" for reason in linked.links[:3]] if linked.linked else []
    if linked.stage:
        signs.append(f"The attack has reached the stage of {linked.describe()['stageName']}")
    return signs


def classify(event: IncomingEvent, rules: list[dict[str, Any]], account_table: str | None) -> dict[str, Any]:
    """The stored form of a visit. Free text is redacted, and normal visits stay normal."""
    templates = [i.template for i in event.indicators]
    strongest = next((t for t in TYPES if t in templates), None)
    tables = {r["id"]: r.get("table") for r in rules}
    on_profile = strongest == "CROSS_ACCOUNT_ACCESS" and any(tables.get(i.rule) == account_table for i in event.indicators)
    severities = [i.severity for i in event.indicators]
    simulated = event.user_agent.startswith(SIMULATOR)
    return {
        **event.model_dump(exclude={"event_id", "timestamp", "indicators", "path", "user_agent", "target_resource"}),
        "id": event.event_id,
        "created_at": event.timestamp,
        "path": redact(event.path),
        "user_agent": redact(event.user_agent),
        "target_resource": redact(event.target_resource)[:120] if event.target_resource else None,
        "indicators": [i.model_dump() for i in event.indicators],
        "event_type": "NORMAL_ACTIVITY" if not strongest else "PROFILE_ID_TAMPERING" if on_profile else TYPES[strongest][0],
        "classification": "SUSPICIOUS" if strongest else "NORMAL",
        "severity": next((s for s in ("HIGH", "MEDIUM", "LOW") if s in severities), "NONE"),
        "simulated": simulated,
    }


def signals(category: str, event: HoneypotEvent, history: list[HoneypotEvent]) -> dict[str, str]:
    """The signs of one weakness this event shows, each with its reason."""
    if category == "IDOR":
        return _object_access(event, history)
    who = event.actor or "A visitor without a session"
    if category == "MISSING_ROLE":
        found = {"ADMIN_FUNCTION": f"{who} used {event.endpoint}, which is meant for administrators", "LET_IN": f"The decoy let the visitor in (HTTP {event.http_status}), because the original has no rule against it"}
        if event.actor:
            found["CUSTOMER_ACCOUNT"] = f"{event.actor} is an ordinary account"
        return found
    found = {"ATTACK_INPUT": f"{who} sent text shaped like {pattern(category).plain}", "REAL_ENDPOINT": f"{event.endpoint} exists in the application"}
    if any(category in probes(e) for e in by_same_visitor(event, history)):
        found["REPEATED"] = "The same visitor has sent such text before"
    return found


def _object_access(event: HoneypotEvent, history: list[HoneypotEvent]) -> dict[str, str]:
    if not event.expected_owner or event.actor == event.expected_owner:
        return {}
    if not event.actor:
        # Nobody is signed in, so only a record that was really handed over says anything.
        if event.http_status != 200:
            return {}
        return {
            "OWNER_MISMATCH": f"A visitor without a session requested {event.target_resource}, which belongs to {event.expected_owner}",
            "RECORD_RETURNED": "The decoy returned the record (HTTP 200) without asking for a sign-in, as the original does",
        }
    earlier = [e for e in history if e.id != event.id and e.actor == event.actor and e.endpoint == event.endpoint and e.created_at <= event.created_at]
    tried = sorted({e.target_resource for e in [event, *earlier] if e.target_resource})
    found = {
        "OWNER_MISMATCH": f"{event.actor} requested {event.target_resource}, which belongs to {event.expected_owner}",
        "AUTHENTICATED_ACTOR": f"The request was made from the signed-in session of {event.actor}",
    }
    if event.http_status == 200:
        found["RECORD_RETURNED"] = "The decoy returned the record (HTTP 200), as it is designed to"
    if any(e.expected_owner == e.actor for e in earlier):
        found["OWN_RECORD_FIRST"] = f"{event.actor} opened its own record on this endpoint first, then changed the identifier"
    if len(tried) >= 3:
        found["SEVERAL_IDENTIFIERS"] = f"{len(tried)} different identifiers were requested: {', '.join(tried[:8])}"
    return found


class Explanation(BaseModel):
    explanation: str = Field(min_length=20, max_length=700)


class DetectiveAgent(Agent):
    id = "DETECTIVE"
    name = "Honeypot Detective"
    role = "Watches the decoy, separates ordinary visits from suspicious ones and states what they might mean."
    instructions = (
        "You analyse honeypot events for a defensive security team. Explain what the activity suggests, using only the facts given. "
        "An event on a decoy is a reason to investigate, never proof that the real application is vulnerable, so do not claim proof."
    )
    tools: ClassVar[frozenset[str]] = frozenset()
    receives = "Honeypot event and the visitor's recent activity"
    returns = "Hypothesis"

    async def investigate(self, event: HoneypotEvent, history: list[HoneypotEvent], workflow: str | None, points: dict[str, float] | None = None) -> Hypothesis:
        async def work(run: Run) -> Hypothesis:
            templates = [i["template"] for i in event.indicators]
            strongest = next((t for t in TYPES if t in templates), "UNKNOWN_ENDPOINT")
            signs = event.behaviour.get("signs", [])
            story = campaign(event, history)
            if len(story) > 1:
                signs = [*signs, f"Part of a series. The same visitor {', then '.join(STEPS[s] for s in story)}"]
            run.log(f"Rules matched: {', '.join(templates).lower().replace('_', ' ')}. Behaviour: {'; '.join(signs) or 'nothing unusual'}")
            judgement = judge(visits_of(event, history), points)
            linked = link(event, history)
            visitor = {"verdict": judgement.verdict, "score": judgement.score, "reasons": judgement.reasons, "campaign": linked.describe()}
            run.log(f"{judgement.sentence}. {'. '.join(judgement.reasons) or 'Too little was seen to say more'}")
            if linked.linked:
                run.log(f"Probably one person behind {len(linked.identities)} identities: {'; '.join(linked.links[:4])}", "WARNING")
            if linked.stage:
                run.log(f"The attack has reached {linked.describe()['stageName']}. Likely next: {linked.next_move}")
            signs = [*signs, *campaign_signs(linked)]
            category = suspicion(event)
            if not category:
                return self._record_only(event, strongest, signs, len(story), judgement, linked)

            known = pattern(category)
            found = signals(category, event, history)
            evidence = [Evidence(indicator=i.id, detail=found[i.id]) for i in known.indicators if i.id in found]
            evidence += [Evidence(indicator="BEHAVIOUR", detail=s) for s in signs]
            confidence = min(MAXIMUM_CONFIDENCE, round(sum(i.weight for i in known.indicators if i.id in found), 2))
            strong = confidence >= MINIMUM_CONFIDENCE
            run.log(f"Confidence {confidence:.0%}, {'enough' if strong else 'too little'} to ask for an audit")
            explanation = (
                "A visitor who was not signed in received a record that belongs to an account. "
                f"The original {event.endpoint} should be checked for a missing sign-in and ownership rule."
                if not event.actor and category == "IDOR"
                else f"{known.suspicion} That matches {known.plain} ({known.cwe}). The source of the original {event.endpoint} should be checked."
            )
            if judgement.verdict == CUSTOMER and not linked.linked:
                explanation += " Otherwise the visitor behaves like a customer, so it may have been an accident. A weakness would be just as real."
            elif linked.linked:
                explanation += f" The same person appears to be behind {len(linked.identities)} identities, so this is part of a wider attempt."
            if linked.next_move:
                explanation += f" Watch for the next likely step: {linked.next_move}."
            facts = json.dumps({"endpoint": event.endpoint, "visitor": judgement.sentence, "evidence": [e.detail for e in evidence]})
            answer = await run.ask(f"Explain in at most three sentences why this activity suggests {known.name}.\n{untrusted(facts)}", Explanation)
            return Hypothesis(
                summary=f"Suspected {known.id if known.id == 'IDOR' else known.plain} on {event.endpoint}, confidence {confidence:.0%}", reference=event.id,
                category=known.id, visitor=visitor, cwe=known.cwe, severity=known.severity, confidence=confidence, endpoint=event.endpoint, evidence=evidence,
                explanation=answer.explanation if answer else explanation, next_action="START_AUDIT" if strong else "RECORD_ONLY",
            )  # fmt: skip

        received = f"{event.method} {event.path} by {event.actor or 'a visitor without a session'}, HTTP {event.http_status}"
        return await self.run(f"Investigate {event.event_type.lower().replace('_', ' ')}", work, workflow=workflow, reference=event.id, received=received)

    @staticmethod
    def _record_only(event: HoneypotEvent, strongest: str, signs: list[str], steps: int, judgement: Judgement, linked: Campaign | None = None) -> Hypothesis:
        _, name, cwe = TYPES[strongest]
        if strongest == "SUSPICIOUS_INPUT" and (kinds := probes(event)):
            name, cwe = KINDS[min(kinds)]
        evidence = [Evidence(indicator=i["template"], detail=f"Rule {i['rule']} matched {event.method} {event.path}") for i in event.indicators]
        evidence += [Evidence(indicator="BEHAVIOUR", detail=s) for s in signs]
        reason = "the address does not exist in the application" if not event.endpoint else "the decoy refused it, as the original does" if event.http_status in (401, 403) else "it does not point to a weakness the audit can test"
        explanation = f"{name}. The visitor was probing, but {reason}, so there is nothing specific to audit in the original application. The activity is kept for trend analysis."
        # Three techniques are a planned attack even if each is minor. A customer's wrong turn is not worth an alarm.
        severity = "LOW" if judgement.verdict == CUSTOMER else "HIGH" if steps >= 3 and judgement.verdict == ATTACKER else event.severity
        # An attack that already used a weakness, under any of its faces, is urgent even when this request was minor.
        if linked and judgement.verdict != CUSTOMER and linked.stage and STAGES.index(linked.stage) >= STAGES.index("EXPLOITATION"):
            severity = "HIGH"
        if linked and linked.next_move:
            explanation += f" Likely next step: {linked.next_move}."
        return Hypothesis(
            visitor={"verdict": judgement.verdict, "score": judgement.score, "reasons": judgement.reasons, **({"campaign": linked.describe()} if linked else {})},
            summary=f"{name}: recorded, no audit needed", reference=event.id, category=name, cwe=cwe,
            severity=severity, confidence=round(min(0.8, 0.4 + 0.1 * bool(signs) + 0.1 * max(0, steps - 1)), 2), endpoint=event.endpoint, evidence=evidence, explanation=explanation, next_action="RECORD_ONLY",
        )  # fmt: skip
