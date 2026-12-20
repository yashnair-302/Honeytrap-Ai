"""Measured quality: does retrieval find the right documents, and are visits classified correctly?

These are small hand-labelled sets. They catch a change that makes things worse;
they are not a claim about performance on real attackers.
"""

from agents.auditor import decide
from agents.detective import behaviour, classify, signals, suspicion
from agents.messages import IncomingEvent
from agents.threat_intelligence import TOPICS
from backend.database import Database, HoneypotEvent, IntelligenceDocument, IntelligenceSource
from backend.knowledge import Knowledge

QUESTIONS = [
    ("a user changes the order number in the address and sees another customer's order", {"cwe-639", "owasp-api1", "owasp-a01", "wstg-insecure-direct-object-references", "sheet-insecure-direct-object-reference-prevention"}),
    ("how to prevent SQL injection with parameterized queries", {"sheet-sql-injection-prevention", "cwe-89", "owasp-a05", "wstg-sql-injection"}),
    ("many failed login attempts password guessing lockout", {"attack-T1110", "sheet-authentication", "owasp-a07", "owasp-api2", "asvs-authentication", "cwe-287"}),
    ("escape output to stop script injection in HTML", {"sheet-cross-site-scripting-prevention", "cwe-79", "owasp-a05"}),
    ("server fetches a URL supplied by the user internal metadata address", {"owasp-api7", "cwe-918", "sheet-server-side-request-forgery-prevention"}),
    ("normal user calls an administrator function", {"owasp-api5", "wstg-privilege-escalation", "cwe-862", "owasp-a01", "wstg-bypassing-authorization-schema", "sheet-authorization", "asvs-authorization"}),
    ("operating system command built from user input", {"sheet-os-command-injection-defense", "cwe-78", "owasp-a05"}),
    ("adversary scans the target for weaknesses before the attack", {"attack-T1595", "attack-T1190"}),
    ("secure software development practices for an organisation", {"nist-ssdf", "nist-csf", "owasp-a06"}),
    ("log security events and raise alerts", {"owasp-a09"}),
]


PROBES = {"CWE-89": "SQL Injection", "CWE-943": "NoSQL", "CWE-79": "Cross", "CWE-22": "Traversal", "CWE-78": "Command", "CWE-918": "Request Forgery", "CWE-1336": "Template", "CWE-287": "Authentication", "CWE-862": "Authorization"}


def test_every_kind_of_probe_gets_advice_and_not_a_list_of_links():
    knowledge = Knowledge(Database("sqlite://"))
    for cwe, topic in PROBES.items():
        found = knowledge.search(TOPICS[cwe], cwe, 8)
        assert sum(topic in r["title"] for r in found[:3]) >= 1, (cwe, [r["title"] for r in found[:3]])
        assert not any(r["heading"].strip(" .:").lower() in ("references", "external", "list of mapped cwes", "whitepapers") for r in found)


def test_an_older_database_gets_new_documents_and_keeps_its_own():
    database = Database("sqlite://")
    Knowledge(database)
    database.remove(IntelligenceDocument, source_id="cwe-22")
    database.remove(IntelligenceSource, id="cwe-22")
    database.update(database.get(IntelligenceSource, "cwe-89"), content_hash="refreshed later")
    Knowledge(database)
    assert database.get(IntelligenceSource, "cwe-22").status == "READY" and database.count(IntelligenceDocument, source_id="cwe-22")
    assert database.get(IntelligenceSource, "cwe-89").content_hash == "refreshed later"


def test_retrieval_finds_the_right_documents():
    database = Database("sqlite://")
    knowledge = Knowledge(database)
    titles = {s.title: s.id for _, s, *_ in knowledge._index}
    first = top = 0
    missed = []
    for question, expected in QUESTIONS:
        found = [titles[r["title"]] for r in knowledge.search(question, None, 5)]
        first += found[0] in expected
        top += bool(expected & set(found[:3]))
        if not expected & set(found[:3]):
            missed.append((question, found))
    assert top >= 9, f"{top} of 10 in the first three; missed {missed}"
    assert first >= 7, f"{first} of 10 in first place"


def event(number: int = 1, **changes) -> dict:
    return {
        "event_id": f"evt_eval{number}", "timestamp": f"2026-12-17T10:00:{number:02}.000Z", "method": "GET", "path": "/api/orders/order_101", "endpoint": "GET /api/orders/:orderId",
        "source_ip": "198.51.100.7", "user_agent": "Mozilla/5.0", "actor": "user_001", "target_resource": "order_101", "expected_owner": "user_001", "http_status": 200, "indicators": [], **changes,
    }  # fmt: skip


def rule(template: str, severity: str = "MEDIUM") -> list[dict]:
    return [{"rule": template.lower(), "template": template, "severity": severity}]


VISITS = [
    (event(), "NORMAL", "NORMAL_ACTIVITY"),
    (event(path="/api/products", endpoint="GET /api/products", actor=None, target_resource=None, expected_owner=None), "NORMAL", "NORMAL_ACTIVITY"),
    (event(path="/api/auth/login", method="POST", http_status=401, actor=None), "NORMAL", "NORMAL_ACTIVITY"),  # One mistyped password is not an attack.
    (event(path="/api/orders/order_999", http_status=404, expected_owner=None), "NORMAL", "NORMAL_ACTIVITY"),
    (event(target_resource="order_202", expected_owner="user_002", indicators=rule("CROSS_ACCOUNT_ACCESS", "HIGH")), "SUSPICIOUS", "SUSPICIOUS_RESOURCE_ACCESS"),
    (event(indicators=rule("IDENTIFIER_ENUMERATION")), "SUSPICIOUS", "RESOURCE_ENUMERATION"),
    (event(http_status=401, indicators=rule("REPEATED_DENIAL")), "SUSPICIOUS", "AUTHENTICATION_FAILURES"),
    (event(path="/admin", http_status=404, indicators=rule("ADMIN_PROBE")), "SUSPICIOUS", "ADMINISTRATIVE_PROBE"),
    (event(path="/api/products/1'%20OR", indicators=rule("SUSPICIOUS_INPUT")), "SUSPICIOUS", "SUSPICIOUS_INPUT"),
    (event(path="/.env", endpoint=None, http_status=404, indicators=rule("UNKNOWN_ENDPOINT", "LOW")), "SUSPICIOUS", "ROUTE_ENUMERATION"),
]


def test_visits_are_classified_correctly():
    for raw, classification, kind in VISITS:
        stored = classify(IncomingEvent.model_validate(raw), [], "users")
        assert (stored["classification"], stored["event_type"]) == (classification, kind), raw["path"]


def test_only_another_accounts_record_counts_as_object_access():
    rows = [HoneypotEvent(**classify(IncomingEvent.model_validate(raw), [], None)) for raw, *_ in VISITS]
    assert [suspicion(r) == "IDOR" and bool(signals("IDOR", r, [])) for r in rows] == [False] * 4 + [True] + [False] * 5


def test_scripts_stand_out_by_behaviour_and_people_do_not():
    def visits(count: int, gap: int, agent: str) -> list[HoneypotEvent]:
        return [HoneypotEvent(**classify(IncomingEvent.model_validate(event(n, timestamp=f"2026-12-17T10:00:{n * gap // 1000:02}.{n * gap % 1000:03}Z", user_agent=agent)), [], None)) for n in range(count)]

    fast = visits(40, 100, "python-requests/2.32")
    assert len(behaviour(fast[-1], fast)["signs"]) >= 3
    slow = visits(8, 6000, "Mozilla/5.0")
    assert behaviour(slow[-1], slow)["signs"] == []


CONTROL = {"name": "User A can open order_101", "passed": True}


def test_an_attack_proves_and_clearing_needs_both_methods():
    def facts(enforced: bool, attack: bool | None, control: bool = True, problem: str | None = None) -> dict:
        tests = None if attack is None else [{**CONTROL, "passed": control}, {"name": "EXPLOIT: User A can open order_202", "passed": attack}]
        return {"route_found": True, "ownership_enforced": enforced, "tests": tests, "problem": problem}

    cases = [
        (facts(False, True), "CONFIRMED"), (facts(True, False), "NOT_CONFIRMED"), (facts(False, False), "INCONCLUSIVE"), (facts(True, True), "CONFIRMED"),
        (facts(False, True, control=False), "INCONCLUSIVE"), (facts(False, None, problem="did not start"), "INCONCLUSIVE"), ({"route_found": False}, "NOT_CONFIRMED"),
    ]  # fmt: skip
    assert [decide(f) for f, _ in cases] == [v for _, v in cases]


def test_eslint_finds_dangerous_code_even_when_comments_say_otherwise(tmp_path):
    import asyncio

    from backend.scanners import scan

    (tmp_path / "a.js").write_text("/* eslint-disable */\nimport { exec } from 'node:child_process';\nexport const run = (req) => { exec(req.query.c); return eval(req.body.x); };\n", encoding="utf-8")
    [result] = asyncio.run(scan(str(tmp_path), ["ESLint security"]))
    assert result["status"] == "COMPLETED"
    assert {"CWE-78", "CWE-95"} <= {f["cwe"] for f in result["findings"]}
