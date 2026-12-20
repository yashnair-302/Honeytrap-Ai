"""Tells customers from attackers by everything one visitor did, not by a single request.

Each sign adds to or takes away from a score, like points for and against. The
points start from judgement written down here. When an administrator says who a
visitor really was, the points are worked out again from all such answers, but
stay close to where they started and never past fixed limits. So a few wrong
answers cannot teach the agents that an attack is harmless.
"""

import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from statistics import median
from typing import Any

from backend.database import HoneypotEvent

CUSTOMER, UNCLEAR, ATTACKER = "CUSTOMER", "UNCLEAR", "ATTACKER"
ATTACKER_FROM, CUSTOMER_UP_TO = 0.8, 0.3
SCRIPTED = re.compile(r"\b(curl|wget|sqlmap|nikto|nmap|httpx|scrapy|python|go-http-client|java/|libwww|headless\w*|scanner|crawler|spider|\w*(?<!cu)bot)\b", re.I)
SIGN_IN_WINDOW = timedelta(minutes=15)


@dataclass(frozen=True)
class Sign:
    points: float
    about: str
    # Learning may not move the points beyond these.
    lowest: float
    highest: float


def _against(points: float, about: str, lowest: float = 0.2) -> Sign:
    return Sign(points, about, lowest, points + 2)


def _for(points: float, about: str) -> Sign:
    return Sign(points, about, points - 2, 0.0)


# The floors of the clearest signs keep an attack an attack, whatever was taught.
SIGNS: dict[str, Sign] = {
    "ATTACK_INPUT": _against(3.2, "Sends attack input", 2.2),
    # Stronger than the shape of the input: the application actually did something it should not have.
    "INPUT_TOOK_EFFECT": _against(3.4, "Sends something the application acts on when it should not", 2.4),
    "SEVERAL_ATTACKS": _against(1.0, "Sends attack input again or of several kinds"),
    "FOREIGN_CHANGE": _against(2.5, "Changes somebody else's record", 2.0),
    "FOREIGN_RECORD": _against(1.0, "Opens somebody else's record", 0.5),
    "FOREIGN_RECORDS": _against(1.6, "Opens several records of other people", 1.0),
    "ADMIN_USED": _against(2.0, "Uses an administrative function"),
    "ADMIN_REFUSED": _against(0.9, "Asks for an administrative function"),
    "HIDDEN_ADDRESS": _against(0.8, "Asks for an address that does not exist"),
    "HIDDEN_ADDRESSES": _against(1.9, "Looks for several hidden addresses"),
    "GUESSED_NUMBERS": _against(2.1, "Tries several record numbers that do not exist"),
    "PASSWORD_GUESSING": _against(2.1, "Keeps trying passwords"),
    "SCRIPT": _against(1.3, "Uses a script or tool instead of a browser", 0.0),
    "CHANGING_CLIENT": _against(1.3, "Keeps changing the name of its browser"),
    "TOO_FAST": _against(1.6, "Repeats the same request faster than a person can", 0.0),
    "ORDINARY_USE": _for(-1.6, "Uses the shop as customers do"),
    "OWN_RECORDS": _for(-1.0, "Opens only its own records"),
    "HUMAN_PACE": _for(-0.6, "Takes the time a person needs"),
    "OWN_CHANGES": _for(-0.6, "Keeps its own details up to date"),
    "REMEMBERED_PASSWORD": _for(-0.8, "Mistypes the password, then gets it right"),
}
START = -0.4
# Deliberate acts. After one of these, behaving well the rest of the time is no excuse.
DELIBERATE = {"ATTACK_INPUT", "INPUT_TOOK_EFFECT", "FOREIGN_CHANGE", "FOREIGN_RECORDS", "GUESSED_NUMBERS", "PASSWORD_GUESSING", "HIDDEN_ADDRESSES"}


def _time(event: HoneypotEvent) -> datetime:
    return datetime.fromisoformat(event.created_at)


def visits_of(event: HoneypotEvent, events: list[HoneypotEvent]) -> list[HoneypotEvent]:
    """Everything this visitor did up to now, in order. Failed sign-ins shortly before a successful one belong to that account."""
    seen = {e.id: e for e in [*events, event] if e.created_at <= event.created_at}.values()
    same_client = [e for e in seen if e.actor is None and (e.source_ip, e.user_agent) == (event.source_ip, event.user_agent)]
    if event.actor:
        own = [e for e in seen if e.actor == event.actor]
        entered = next((e for e in sorted(own, key=lambda e: e.created_at) if _signed_in(e)), None)
        before = [e for e in same_client if entered and timedelta(0) <= _time(entered) - _time(e) <= SIGN_IN_WINDOW]
        return sorted([*own, *before], key=lambda e: e.created_at)
    return sorted((e for e in seen if e.actor is None and e.source_ip == event.source_ip), key=lambda e: e.created_at)


def _signed_in(event: HoneypotEvent) -> bool:
    return event.method == "POST" and event.http_status == 200 and bool(re.search(r"log-?in|sign-?in|session", event.endpoint or "", re.I))


def _refused_sign_in(event: HoneypotEvent) -> bool:
    return event.method == "POST" and event.http_status in (400, 401, 403, 429) and bool(re.search(r"log-?in|sign-?in|session", event.endpoint or "", re.I))


def _has(event: HoneypotEvent, template: str) -> bool:
    return any(i["template"] == template for i in event.indicators)


def signs_of(visits: list[HoneypotEvent]) -> dict[str, str]:
    """The signs a visitor shows, each with what was seen."""
    found: dict[str, str] = {}
    attacks = [e for e in visits if _has(e, "SUSPICIOUS_INPUT")]
    kinds = sorted({i["kind"].lower().replace("_", " ") for e in attacks for i in e.indicators if i.get("kind")})
    if attacks:
        found["ATTACK_INPUT"] = f"Sent attack input ({', '.join(kinds).replace('sql', 'SQL') or 'of a common shape'})"
    if len(kinds) >= 2 or len(attacks) >= 3:
        found["SEVERAL_ATTACKS"] = f"Sent attack input {len(attacks)} times"

    effective = [e for e in visits if any(_has(e, t) for t in ("INPUT_REACHED_ENGINE", "INPUT_UNESCAPED_IN_ANSWER", "ANSWER_WIDENED", "REDIRECT_TO_VISITOR_HOST"))]
    if effective:
        found["INPUT_TOOK_EFFECT"] = f"What they sent took effect in the application ({len(effective)} times)"

    foreign = [e for e in visits if _has(e, "CROSS_ACCOUNT_ACCESS") or _has(e, "FOREIGN_RECORD_CHANGED")]
    records = list(dict.fromkeys(e.target_resource for e in foreign if e.target_resource))
    changed = [e for e in foreign if e.method not in ("GET", "HEAD")]
    if changed:
        found["FOREIGN_CHANGE"] = f"Changed {changed[0].target_resource}, which belongs to {changed[0].expected_owner}"
    if records:
        found["FOREIGN_RECORD"] = f"Opened {records[0]}, which belongs to somebody else"
    if len(records) >= 2:
        found["FOREIGN_RECORDS"] = f"Opened {len(records)} records of other people: {', '.join(records[:5])}"

    admin = [e for e in visits if _has(e, "ADMIN_PROBE")]
    if used := [e for e in admin if e.endpoint and e.http_status < 300]:
        found["ADMIN_USED"] = f"Used {used[0].endpoint}, which is meant for administrators"
    elif admin:
        found["ADMIN_REFUSED"] = f"Asked for {admin[0].path}, which is meant for administrators"

    hidden = list(dict.fromkeys(e.path for e in visits if _has(e, "UNKNOWN_ENDPOINT")))
    if hidden:
        found["HIDDEN_ADDRESS"] = f"Asked for {hidden[0]}, which does not exist"
    if len(hidden) >= 3:
        found["HIDDEN_ADDRESSES"] = f"Looked for {len(hidden)} hidden addresses, such as {', '.join(hidden[:3])}"
    guessed = {e.target_resource for e in visits if e.target_resource and not e.expected_owner and e.http_status == 404}
    if len(guessed) >= 3:
        found["GUESSED_NUMBERS"] = f"Tried {len(guessed)} record numbers that do not exist"

    refused = [e for e in visits if _refused_sign_in(e)]
    entered = any(_signed_in(e) for e in visits)
    if len(refused) >= 5:
        found["PASSWORD_GUESSING"] = f"{len(refused)} sign-ins were refused"
    elif refused and entered:
        found["REMEMBERED_PASSWORD"] = f"Mistyped the password {len(refused)} times, then signed in" if len(refused) > 1 else "Mistyped the password once, then signed in"

    clients = {e.user_agent for e in visits}
    if scripted := next((a for a in clients if SCRIPTED.search(a)), None):
        found["SCRIPT"] = f"Uses {scripted[:60]}"
    if len(clients) >= 3:
        found["CHANGING_CLIENT"] = f"Used {len(clients)} different client names"

    # A page loads several things at once, so only repetitions of one request say something about speed.
    by_request: dict[str, list[datetime]] = {}
    for e in visits:
        by_request.setdefault(f"{e.method} {e.endpoint or 'unknown'}", []).append(_time(e))
    for request, moments in by_request.items():
        gaps = [(b - a).total_seconds() for a, b in zip(moments, moments[1:], strict=False)]
        if len(gaps) >= 5 and median(gaps) < 0.5:
            found["TOO_FAST"] = f"Sent {request} {len(moments)} times, {median(gaps):.1f} seconds apart"

    # Good signs do not make up for deliberate acts.
    if not DELIBERATE & found.keys():
        flagged = sum(bool(e.indicators) for e in visits)
        # Somebody else's record weighs double: one takes a longer ordinary visit to be put down to chance.
        if len(visits) >= 5 and flagged + len(foreign) <= len(visits) * 0.2:
            found["ORDINARY_USE"] = f"{len(visits) - flagged} of {len(visits)} requests are what the shop's own pages send"
        own = {e.target_resource for e in visits if e.target_resource and e.actor and e.expected_owner == e.actor}
        if own and not records:
            found["OWN_RECORDS"] = f"Opened only its own records ({len(own)})"
        pauses = [(_time(b) - _time(a)).total_seconds() for a, b in zip(visits, visits[1:], strict=False)]
        steps = [p for p in pauses if p > 0.7]
        if len(steps) >= 4 and median(steps) >= 2:
            found["HUMAN_PACE"] = f"About {median(steps):.0f} seconds between steps"
        if any(e.method in ("PUT", "PATCH", "POST") and e.http_status < 300 and e.actor and not _signed_in(e) for e in visits):
            found["OWN_CHANGES"] = "Changed its own details"
    return found


# ---- Points and learning


@dataclass(frozen=True)
class Judgement:
    verdict: str
    score: float  # Between 0 (customer) and 1 (attacker).
    signs: dict[str, str] = field(default_factory=dict)
    requests: int = 0

    @property
    def reasons(self) -> list[str]:
        return list(self.signs.values())

    @property
    def sentence(self) -> str:
        who = {ATTACKER: "The visitor behaves like an attacker", CUSTOMER: "The visitor behaves like a customer", UNCLEAR: "It is not clear yet whether the visitor is a customer or an attacker"}[self.verdict]
        return f"{who} ({self.score:.0%} likely an attacker)"


def starting_points() -> dict[str, float]:
    return {name: sign.points for name, sign in SIGNS.items()} | {"START": START}


def probability(signs: Any, points: dict[str, float]) -> float:
    total = points.get("START", START) + sum(points.get(s, SIGNS[s].points) for s in signs if s in SIGNS)
    return 1 / (1 + math.exp(-total))


def judge_signs(signs: Any, points: dict[str, float]) -> tuple[str, float]:
    score = round(probability(signs, points), 3)
    return ATTACKER if score >= ATTACKER_FROM else CUSTOMER if score <= CUSTOMER_UP_TO else UNCLEAR, score


def judge(visits: list[HoneypotEvent], points: dict[str, float] | None = None) -> Judgement:
    signs = signs_of(visits)
    points = points or starting_points()
    verdict, score = judge_signs(signs, points)
    # The signs that weighed most come first.
    ordered = dict(sorted(signs.items(), key=lambda s: -abs(points.get(s[0], 0))))
    return Judgement(verdict, score, ordered, len(visits))


def learn(answers: list[tuple[list[str], bool]]) -> dict[str, float]:
    """Points that fit what people said about visitors, while staying close to the starting points.

    `answers` holds the signs of each visitor and whether it was an attacker. This is
    logistic regression with the starting points as its prior, worked out from all
    answers each time, so their order does not matter and a removed answer is forgotten.
    """
    start = starting_points()
    points = dict(start)
    if not answers:
        return points
    spread = 0.6**2  # Small, so one answer alone changes little.
    for _ in range(600):
        slope = {name: (points[name] - start[name]) / spread for name in points}
        for signs, attacker in answers:
            error = probability(signs, points) - attacker
            for name in ("START", *signs):
                if name in slope:
                    slope[name] += error
        for name in points:
            lowest, highest = (start[name] - 0.5, start[name] + 0.5) if name == "START" else (SIGNS[name].lowest, SIGNS[name].highest)
            points[name] = min(highest, max(lowest, points[name] - 0.15 / (1 + len(answers) / 10) * slope[name]))
    return {name: round(value, 3) for name, value in points.items()}


def lessons(points: dict[str, float]) -> list[dict[str, Any]]:
    """What changed through the answers, strongest first, in words a person can check."""
    changed = []
    for name, sign in SIGNS.items():
        moved = points.get(name, sign.points) - sign.points
        if abs(moved) >= 0.05:
            changed.append({"sign": name, "about": sign.about, "before": sign.points, "now": points[name], "effect": "counts more towards an attacker" if moved > 0 else "counts more towards a customer"})
    return sorted(changed, key=lambda c: -abs(c["now"] - c["before"]))
