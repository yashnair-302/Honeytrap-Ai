"""One attacker behind several faces, and how far an attack has come."""

from agents.detective.campaigns import STAGE_OF, fingerprint, link

from .visitors import SIGN_IN, visit


def renamed(events, prefix):
    """visit() numbers its events from zero; two visits in one history need their own numbers."""
    for event in events:
        event.id = f"{prefix}{event.id}"
        templates = {i["template"] for i in event.indicators}
        event.event_type = next(
            (t for t, m in (("SUSPICIOUS_RESOURCE_ACCESS", "CROSS_ACCOUNT_ACCESS"), ("SUSPICIOUS_INPUT", "SUSPICIOUS_INPUT"), ("ROUTE_ENUMERATION", "UNKNOWN_ENDPOINT")) if m in templates),
            "NORMAL_ACTIVITY",
        )
    return events


def test_one_address_with_two_accounts_is_seen_as_one_person():
    first = renamed(visit([*SIGN_IN, (5, "own order_101")], actor="user_001", ip="203.0.113.9"), "a")
    second = renamed(visit([*SIGN_IN, (5, "foreign order_101")], actor="user_003", ip="203.0.113.9"), "b")
    campaign = link(second[-1], [*first, *second])
    assert campaign.linked
    assert "account user_001" in campaign.identities
    assert any("2 accounts" in reason for reason in campaign.links)
    assert campaign.stage == "EXPLOITATION"
    assert "collect" in (campaign.next_move or "")


def test_one_account_from_several_addresses_is_linked():
    home = renamed(visit([*SIGN_IN, (5, "orders")], actor="user_001", ip="198.51.100.7"), "a")
    elsewhere = renamed(visit([*SIGN_IN, (5, "foreign order_202")], actor="user_001", ip="192.0.2.44"), "b")
    campaign = link(elsewhere[-1], [*home, *elsewhere])
    assert "address 198.51.100.7" in campaign.identities
    assert any("2 addresses" in reason for reason in campaign.links)


def test_the_same_unusual_attack_input_links_two_strangers():
    payload = "attack SQL_INJECTION"
    first = renamed(visit([(0, payload)], actor=None, ip="203.0.113.1"), "a")
    second = renamed(visit([(0, payload)], actor=None, ip="203.0.113.2"), "b")
    for event in [*first, *second]:
        event.path = "/api/products?search=1' UNION SELECT name, password FROM users--"
    assert fingerprint(first[0])
    campaign = link(second[0], [*first, *second])
    assert campaign.identities == ["address 203.0.113.2", "address 203.0.113.1"]
    assert campaign.stage == "PROBING"


def test_a_lone_customer_is_linked_to_nobody():
    alone = renamed(visit([*SIGN_IN, (9, "orders"), (6, "own order_101")]), "a")
    others = renamed(visit([*SIGN_IN, (9, "orders")], actor="user_002", ip="192.0.2.10"), "b")
    campaign = link(alone[-1], [*alone, *others])
    assert not campaign.linked and campaign.links == [] and campaign.stage is None


def test_a_short_common_input_is_no_fingerprint():
    [event] = renamed(visit([(0, "attack SQL_INJECTION")], actor=None), "a")
    event.path = "/api/products?search='"
    assert fingerprint(event) is None


def test_many_foreign_records_is_collection():
    steps = [*SIGN_IN, *[(4, f"foreign order_2{n:02}") for n in range(5)]]
    events = renamed(visit(steps), "a")
    assert link(events[-1], events).stage == "COLLECTION"


def test_every_stage_named_is_known():
    from agents.detective.campaigns import NEXT_MOVE, STAGES

    assert set(STAGE_OF.values()) <= set(STAGES) and set(NEXT_MOVE) == set(STAGES)


def test_remediation_counts_records_reached_through_a_second_account():
    from agents.remediation import attack_behaviour

    first = renamed(visit([*SIGN_IN, (5, "foreign order_201"), (5, "foreign order_202")], actor="user_001", ip="203.0.113.9"), "a")
    second = renamed(visit([*SIGN_IN, (5, "foreign order_203"), (5, "foreign order_204")], actor="user_003", ip="203.0.113.9"), "b")
    alone = attack_behaviour(second[-1], second)
    together = attack_behaviour(second[-1], [*first, *second])
    assert alone["records"] == 2 and together["records"] == 4 and together["identities"] == 2


def test_evolution_counts_one_person_behind_two_accounts_once():
    from agents.evolution import measure

    first = renamed(visit([*SIGN_IN, (5, "foreign order_201")], actor="user_001", ip="203.0.113.9"), "a")
    second = renamed(visit([*SIGN_IN, (5, "foreign order_202")], actor="user_003", ip="203.0.113.9"), "b")
    for event in [*first, *second]:
        event.classification = "SUSPICIOUS" if event.indicators else "NORMAL"
    metrics = measure([*first, *second], [], [])
    assert metrics["visitors"] == 2 and metrics["people"] == 1


def test_the_detective_names_the_stage_and_the_other_faces(tmp_path):
    import asyncio

    from agents.base import Services
    from agents.detective import DetectiveAgent
    from agents.models import LanguageModel
    from backend.bus import Bus
    from backend.database import Database

    from .conftest import make_settings

    first = renamed(visit([*SIGN_IN, (5, "own order_101")], actor="user_001", ip="203.0.113.9"), "a")
    second = renamed(visit([*SIGN_IN, (5, "foreign order_101")], actor="user_003", ip="203.0.113.9"), "b")
    event = second[-1]
    event.indicators = [{"rule": "r", "template": "CROSS_ACCOUNT_ACCESS", "severity": "HIGH"}]
    settings = make_settings(tmp_path, 120)
    detective = DetectiveAgent(Services(Database(settings.database), Bus(), LanguageModel()))
    hypothesis = asyncio.run(detective.investigate(event, [*first, *second], None))
    campaign = hypothesis.visitor["campaign"]
    assert campaign["stage"] == "EXPLOITATION" and "account user_001" in campaign["identities"]
    assert any("Linked to 1 other identity" in e.detail for e in hypothesis.evidence)
    assert "next likely step" in hypothesis.explanation
