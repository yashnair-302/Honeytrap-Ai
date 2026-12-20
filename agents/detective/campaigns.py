"""Sees one attacker behind several faces, and how far an attack has come.

A visitor is usually known by an account or an address. A careful attacker
changes both: a second account, another address, a new browser name. These
links are drawn only from what the decoy recorded, and each one says why, so a
person can check it. A link makes a visit more urgent; it never proves a
weakness, and it never turns a customer into an attacker on its own.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from backend.database import HoneypotEvent

from .visitors import _time

# Different accounts from one address are unusual only when they are close together.
SAME_PERSON_WINDOW = timedelta(hours=2)
# A shared office or mobile network may put several real customers behind one address.
MANY_ACCOUNTS = 3

# The stages of an attack, in the order they usually happen.
STAGES = ("RECONNAISSANCE", "CREDENTIAL_ATTACK", "PROBING", "EXPLOITATION", "COLLECTION")
STAGE_OF = {
    "ROUTE_ENUMERATION": "RECONNAISSANCE",
    "ADMINISTRATIVE_PROBE": "RECONNAISSANCE",
    "AUTHENTICATION_FAILURES": "CREDENTIAL_ATTACK",
    "SUSPICIOUS_INPUT": "PROBING",
    "RESOURCE_ENUMERATION": "PROBING",
    "APPLICATION_ERROR": "PROBING",
    "INPUT_TOOK_EFFECT": "EXPLOITATION",
    "PROFILE_ID_TAMPERING": "EXPLOITATION",
    "SUSPICIOUS_RESOURCE_ACCESS": "EXPLOITATION",
}
STAGE_NAMES = {
    "RECONNAISSANCE": "mapping the application",
    "CREDENTIAL_ATTACK": "attacking sign-in",
    "PROBING": "testing inputs for a weakness",
    "EXPLOITATION": "using a weakness",
    "COLLECTION": "collecting records",
}
# What attackers usually do next, so the team knows what to watch before it happens.
NEXT_MOVE = {
    "RECONNAISSANCE": "send attack input to the addresses it found, or try to sign in",
    "CREDENTIAL_ATTACK": "sign in with a guessed password and open other accounts' records",
    "PROBING": "turn the input that got a reaction into a working attack",
    "EXPLOITATION": "repeat what worked across many records, to collect data",
    "COLLECTION": "keep collecting, or try the same method on other addresses",
}
# Records of others opened before an attack counts as collection rather than a single look.
COLLECTION_FROM = 4


@dataclass
class Campaign:
    """Everything the agents could link to one visitor, and the reasons."""

    identities: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    stage: str | None = None
    stages: list[str] = field(default_factory=list)

    @property
    def linked(self) -> bool:
        return len(self.identities) > 1

    @property
    def next_move(self) -> str | None:
        return NEXT_MOVE.get(self.stage or "")

    def describe(self) -> dict[str, object]:
        return {
            "identities": self.identities, "links": self.links, "stage": self.stage,
            "stageName": STAGE_NAMES.get(self.stage or ""), "stages": self.stages, "nextMove": self.next_move,
        }  # fmt: skip


def identity(event: HoneypotEvent) -> str:
    return f"account {event.actor}" if event.actor else f"address {event.source_ip or 'unknown'}"


def fingerprint(event: HoneypotEvent) -> str | None:
    """The shape of a piece of attack input, without the values that change from one try to the next.

    Two visitors who send the same unusual shape are probably using the same tool or the same person's notes.
    """
    kinds = sorted({i["kind"] for i in event.indicators if i.get("kind")})
    if not kinds:
        return None
    query = event.path.partition("?")[2] or event.path
    shape = re.sub(r"\d+", "0", query.lower())
    shape = re.sub(r"[a-z]{6,}", "w", shape)
    # Very short shapes, such as a lone quote, are too common to say anything about who sent them.
    if len(shape) < 8:
        return None
    return f"{'+'.join(kinds)}:{shape[:120]}"


def link(event: HoneypotEvent, history: list[HoneypotEvent]) -> Campaign:
    """Finds the other faces of this visitor in the decoy's history, and where their attack has got to."""
    seen = [e for e in {e.id: e for e in [*history, event]}.values() if e.created_at <= event.created_at and e.twin_id == event.twin_id]
    me = identity(event)
    found: dict[str, list[str]] = defaultdict(list)

    # One account from several addresses: the same person moving, or several people sharing a stolen sign-in.
    if event.actor:
        addresses = sorted({e.source_ip for e in seen if e.actor == event.actor and e.source_ip})
        if len(addresses) >= 2:
            found[me].append(f"{event.actor} was used from {len(addresses)} addresses")
            for address in addresses:
                if address != event.source_ip:
                    found[f"address {address}"].append(f"also used {event.actor}")

    # One address signed in as several accounts in a short time: a second account kept to test what the first can reach.
    if event.source_ip:
        near = [e for e in seen if e.source_ip == event.source_ip and e.actor and abs(_time(e) - _time(event)) <= SAME_PERSON_WINDOW]
        accounts = sorted({e.actor for e in near if e.actor})
        if len(accounts) >= 2:
            note = f"address {event.source_ip} used {len(accounts)} accounts within two hours"
            if len(accounts) >= MANY_ACCOUNTS:
                note += ", which is unusual even for a shared network"
            for account in accounts:
                if f"account {account}" != me:
                    found[f"account {account}"].append(note)

    # The same unusual attack input from different visitors.
    mine = {f for e in seen if identity(e) == me and (f := fingerprint(e))}
    if mine:
        for other in seen:
            if identity(other) != me and (shape := fingerprint(other)) in mine:
                found[identity(other)].append(f"sent the same attack input as {me}: {shape.split(':', 1)[0].lower().replace('_', ' ')}")

    identities = [me, *sorted(k for k in found if k != me)]
    links = list(dict.fromkeys(reason for key in identities for reason in found.get(key, [])))
    group = {identities[0], *identities[1:]}
    activity = sorted((e for e in seen if identity(e) in group), key=lambda e: e.created_at)
    reached = list(dict.fromkeys(STAGE_OF[e.event_type] for e in activity if e.event_type in STAGE_OF))
    foreign = {e.target_resource for e in activity if e.event_type in ("SUSPICIOUS_RESOURCE_ACCESS", "PROFILE_ID_TAMPERING") and e.target_resource}
    if len(foreign) >= COLLECTION_FROM:
        reached.append("COLLECTION")
    stage = max(reached, key=STAGES.index) if reached else None
    return Campaign(identities=identities, links=links, stage=stage, stages=reached)
