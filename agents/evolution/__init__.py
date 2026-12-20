"""Agent 7. Learns from past visits which deception works, and recommends changes a person can approve.

It chooses only among the approved templates below. An approved change alters
the synthetic data or alert thresholds of the next twin. It cannot add a route,
open a port, change a network or run code.
"""

import math
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from backend.database import HoneypotEvent, Investigation, Twin

from ..base import Agent, Run
from ..messages import Evolution, Recommendation
from ..detective.campaigns import identity, link
from ..detective.visitors import ATTACKER, CUSTOMER
from ..models import untrusted


@dataclass(frozen=True)
class Strategy:
    key: str
    title: str
    purpose: str
    options: dict[str, Any]


STRATEGIES = {
    s.key: s
    for s in [
        Strategy("balanced", "Balanced records", "Two records for each account and ordinary values", {"data": {}}),
        Strategy("rich-history", "Longer order history", "Four records for each account, so guessing a neighbour's identifier succeeds sooner", {"data": {"recordsPerAccount": 4}}),
        Strategy("high-value", "High-value records", "Amounts five times larger, to see whether value attracts more attention", {"data": {"valueMultiplier": 5}}),
        Strategy("rich-high-value", "Long history, high value", "Both changes together", {"data": {"recordsPerAccount": 4, "valueMultiplier": 5}}),
    ]
}
ENUMERATION_THRESHOLD = 4


class Rationale(BaseModel):
    reason: str = Field(min_length=20, max_length=500)


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def options_for(strategy: dict[str, Any]) -> dict[str, Any]:
    """Generator settings for a stored strategy. Unknown names and out-of-range numbers fall back to the defaults."""
    chosen = STRATEGIES.get(strategy.get("key", "balanced"), STRATEGIES["balanced"])
    threshold = strategy.get("enumerationThreshold", ENUMERATION_THRESHOLD)
    threshold = threshold if isinstance(threshold, int) else ENUMERATION_THRESHOLD
    return {**chosen.options, "rules": {"enumerationThreshold": max(2, min(10, threshold))}}


Judged = dict[tuple[str, str], str]


def key_of(event: HoneypotEvent) -> tuple[str, str]:
    return event.twin_id or "", event.actor or f"ip:{event.source_ip or 'unknown'}"


def without_customers(events: list[HoneypotEvent], judged: Judged) -> list[HoneypotEvent]:
    """Bait is for attackers, so what customers do must not decide what the next decoy looks like."""
    return [e for e in events if judged.get(key_of(e)) != CUSTOMER]


def reward(events: list[HoneypotEvent]) -> float:
    """Between 0 and 1: how many visitors engaged with the records, and how far they went."""
    visitors = {e.actor or e.source_ip for e in events}
    if not visitors:
        return 0.0
    caught = {e.actor or e.source_ip for e in events if any(i["template"] == "CROSS_ACCOUNT_ACCESS" for i in e.indicators)}
    depth = min(1.0, sum(e.classification == "SUSPICIOUS" for e in events) / 5)
    return round(0.7 * len(caught) / len(visitors) + 0.3 * depth, 3)


def rank(twins: list[Twin], events: dict[str, list[HoneypotEvent]]) -> list[dict[str, Any]]:
    """UCB1 over the approved strategies: what worked, plus a bonus for what has hardly been tried."""
    rewards: defaultdict[str, list[float]] = defaultdict(list)
    for twin in twins:
        if events.get(twin.id):
            rewards[twin.strategy].append(reward(events[twin.id]))
    trials = sum(map(len, rewards.values()))
    ranked = []
    for key, strategy in STRATEGIES.items():
        seen = rewards[key]
        mean = sum(seen) / len(seen) if seen else None
        # Untried strategies count as promising, so each one is tried before any is repeated.
        score = (mean if mean is not None else 1.0) + math.sqrt(2 * math.log(trials + 1) / (len(seen) or 1)) / 2
        ranked.append({"key": key, "title": strategy.title, "purpose": strategy.purpose, "trials": len(seen), "averageReward": round(mean, 3) if seen else None, "score": round(score, 3)})
    return sorted(ranked, key=lambda s: -s["score"])


def people(events: list[HoneypotEvent]) -> int:
    """How many different people the visitors were, once one person's several accounts and addresses are joined."""
    owner: dict[str, str] = {}

    def root(name: str) -> str:
        while owner.get(name, name) != name:
            name = owner[name]
        return name

    events = events[-2000:]  # Linking compares visits with each other; the most recent are enough.
    for event in events:
        if event.classification != "SUSPICIOUS":
            owner.setdefault(identity(event), identity(event))
            continue
        faces = link(event, events).identities
        for face in faces:
            owner.setdefault(face, face)
        for face in faces[1:]:
            owner[root(face)] = root(faces[0])
    return len({root(name) for name in owner})


def measure(events: list[HoneypotEvent], investigations: list[Investigation], routes: list[str], judged: Judged | None = None) -> dict[str, Any]:
    present = {key_of(e) for e in events}
    who = Counter(v for k, v in (judged or {}).items() if k in present)
    suspicious = [e for e in events if e.classification == "SUSPICIOUS"]
    verdicts = Counter((i.audit or {}).get("status") for i in investigations)
    decided = verdicts["CONFIRMED"] + verdicts["NOT_CONFIRMED"]
    engagement = Counter(e.endpoint for e in events if e.endpoint)
    fingerprinting = [e for e in events if any(i["template"] == "UNKNOWN_ENDPOINT" for i in e.indicators) or len(e.behaviour.get("signs", [])) >= 2]
    return {
        "events": len(events),
        "suspicious": len(suspicious),
        "simulatedShare": round(sum(e.simulated for e in events) / len(events), 2) if events else None,
        "visitors": len({e.actor or e.source_ip for e in events}),
        # Identities that linking shows to be one person are counted once.
        "people": people(events),
        "attackers": who[ATTACKER],
        "customers": who[CUSTOMER],
        "meaningfulInteractionRate": round(len(suspicious) / len(events), 3) if events else None,
        # Of the suspicions that were audited to a clear answer, how many were real.
        "detectionPrecision": round(verdicts["CONFIRMED"] / decided, 3) if decided else None,
        "falsePositiveRate": round(verdicts["NOT_CONFIRMED"] / decided, 3) if decided else None,
        "auditedSuspicions": decided,
        "techniques": dict(Counter(i["template"] for e in suspicious for i in e.indicators).most_common()),
        "routeEngagement": [{"route": r, "requests": engagement.get(r, 0)} for r in sorted(routes, key=lambda r: -engagement.get(r, 0))],
        "fingerprintingIndicators": len(fingerprinting),
    }


class EvolutionAgent(Agent):
    id = "EVOLUTION"
    name = "Honeypot Evolution"
    role = "Measures how visitors used the decoy and recommends better bait and thresholds for a person to approve."
    instructions = "You explain one honeypot recommendation to a security team. Use only the measurements given and say when there is little evidence."
    tools: ClassVar[frozenset[str]] = frozenset()
    receives = "Events, investigations and earlier twins"
    returns = "Metrics and recommendations"

    async def analyze(
        self, events: list[HoneypotEvent], investigations: list[Investigation], twins: list[Twin], routes: list[str], current: dict[str, Any], workflow: str | None,
        judged: Judged | None = None, rejected: frozenset[str] = frozenset(),
    ) -> Evolution:
        async def work(run: Run) -> Evolution:
            metrics = measure(events, investigations, routes, judged)
            hostile = without_customers(events, judged or {})
            by_twin: defaultdict[str, list[HoneypotEvent]] = defaultdict(list)
            for event in hostile:
                by_twin[event.twin_id or ""].append(event)
            strategies = rank(twins, by_twin)
            base = f"{_count(metrics['events'], 'request')} from {_count(metrics['visitors'], 'visitor')} across {_count(sum(s['trials'] for s in strategies), 'decoy')}"
            if metrics["customers"] or metrics["attackers"]:
                base += f". {_count(metrics['attackers'], 'visitor')} judged attackers; {_count(metrics['customers'], 'customer')} left out"
            if metrics["simulatedShare"]:
                base += f", {metrics['simulatedShare']:.0%} of them from the built-in attack simulator"
            found = [r for r in self._recommend(hostile, metrics, strategies, current, base, rejected) if r.title not in rejected]
            if found and found[0].change:
                answer = await run.ask(f"Explain this recommendation in at most three sentences: {found[0].title}.\n{untrusted(f'{found[0].reason} Evidence: {base}')}", Rationale)
                found[0].reason = answer.reason if answer else found[0].reason
            run.log(f"{base}. {len(found)} recommendations")
            return Evolution(summary=f"{len(found)} recommendations from {metrics['events']} events", metrics=metrics, strategies=strategies, recommendations=found)

        return await self.run("Analyse decoy performance", work, workflow=workflow, received=f"{len(events)} events, {len(investigations)} investigations, {len(twins)} twins")

    @staticmethod
    def _recommend(events: list[HoneypotEvent], metrics: dict[str, Any], strategies: list[dict[str, Any]], current: dict[str, Any], base: str, rejected: frozenset[str] = frozenset()) -> list[Recommendation]:
        found = []
        title = 'Try "{}" in the next decoy'.format
        active = current.get("key") if current.get("key") in STRATEGIES else "balanced"
        # A strategy a person has turned down is not offered again; the next best one is.
        best = next((s for s in strategies if s["key"] == active or title(s["title"]) not in rejected), strategies[0])
        if events and best["key"] != active:
            now = next(s for s in strategies if s["key"] == active)
            why = "It has not been tried yet, so trying it once teaches more than repeating the current one." if not best["trials"] else f"It has earned {best['averageReward']} on average, against {'no result' if now['averageReward'] is None else now['averageReward']} for the current one."
            found.append(Recommendation(area="Synthetic records", title=title(best["title"]), reason=f"{best['purpose']}. {why}", evidence=base, change={"key": best["key"]}))

        threshold = current.get("enumerationThreshold", ENUMERATION_THRESHOLD)
        tried: defaultdict[tuple[str, str], set[str]] = defaultdict(set)
        for event in events:
            # Opening one's own records is not enumeration.
            if event.actor and event.endpoint and event.target_resource and event.expected_owner != event.actor:
                tried[event.actor, event.endpoint].add(event.target_resource)
        most = max(map(len, tried.values()), default=0)
        if 3 <= most < threshold:
            reason = f"The busiest visitor tried {most} identifiers that were not their own on one endpoint and stayed below the alert, which needs {threshold}. Alerting at {most} would have caught it. A few more alerts about mistyped addresses are possible."
            found.append(Recommendation(area="Monitoring thresholds", title=f"Alert after {most} different identifiers instead of {threshold}", reason=reason, evidence=base, change={"enumerationThreshold": most}))

        if metrics["falsePositiveRate"]:
            reason = "Some suspicions turned out to be safe in the original application. They are still useful signals about visitors, so no rule is removed automatically. Review whether those endpoints should alert at high severity."
            found.append(Recommendation(area="Detection rules", title="Review alerts that the audit did not confirm", reason=reason, evidence=f"{metrics['falsePositiveRate']:.0%} of {metrics['auditedSuspicions']} audited suspicions"))
        quiet = [r["route"] for r in metrics["routeEngagement"] if not r["requests"]]
        if events and quiet:
            reason = f"Nobody has used {', '.join(quiet[:4])}{' and others' if len(quiet) > 4 else ''}. Linking to them more visibly, or accepting that they only add realism, are both reasonable."
            found.append(Recommendation(area="Decoy routes", title=f"{len(quiet)} decoy routes have had no visitors", reason=reason, evidence=base))
        if metrics["fingerprintingIndicators"]:
            reason = "Some requests look like an attempt to find out what the server is. Keep error messages and response times the same as the original application's."
            found.append(Recommendation(area="API response consistency", title="Watch for fingerprinting", reason=reason, evidence=f"{metrics['fingerprintingIndicators']} requests with fingerprinting signs"))
        return found
