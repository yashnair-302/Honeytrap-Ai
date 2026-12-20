"""Customers and attackers: told apart, learned from answers, and not fooled by wrong ones."""

import pytest
from fastapi.testclient import TestClient

from agents.detective.visitors import ATTACKER, CUSTOMER, SIGNS, judge, learn, lessons, starting_points, visits_of
from agents.evolution import key_of, measure, without_customers
from backend.api import create_app
from backend.database import Database

from .conftest import LOCAL, make_settings, wait_for
from .visitors import ATTACKERS, BROWSING, CUSTOMERS, SIGN_IN, UNSEEN_ATTACKERS, UNSEEN_CUSTOMERS, visit


def judged(events, points=None):
    return judge(visits_of(events[-1], events), points)


@pytest.mark.parametrize("name", CUSTOMERS | UNSEEN_CUSTOMERS)
def test_a_customer_is_not_taken_for_an_attacker(name):
    result = judged((CUSTOMERS | UNSEEN_CUSTOMERS)[name])
    assert result.verdict == CUSTOMER, (result.score, result.signs)


@pytest.mark.parametrize("name", ATTACKERS | UNSEEN_ATTACKERS)
def test_an_attacker_is_not_taken_for_a_customer(name):
    result = judged((ATTACKERS | UNSEEN_ATTACKERS)[name])
    assert result.verdict == ATTACKER, (result.score, result.signs)


def test_too_little_to_tell_is_said_so():
    assert judged(visit([(0, "products")], actor=None)).verdict == "UNCLEAR"
    assert judged(visit([*SIGN_IN, (4, "own order_101"), (3, "foreign order_202")])).verdict == "UNCLEAR"


PARTNER = "python-requests/2.32 (stock sync)"


def test_it_learns_that_a_partners_script_is_harmless_and_still_sees_attacks_with_one():
    def partner(pause):
        return visit([(0, "login ok"), *[(pause, w) for w in ["products", "orders"] * 12]], agent=PARTNER)

    before = judged(partner(0.2))
    assert before.verdict != CUSTOMER
    answers = [(list(judged(partner(p)).signs), False) for p in (0.1, 0.15, 0.2, 0.25)]
    points = learn(answers)
    assert judged(partner(0.3), points).verdict == CUSTOMER
    assert {c["sign"] for c in lessons(points)} >= {"SCRIPT", "TOO_FAST"}
    # What was learned about scripts does not excuse what else a script does.
    for name in ("a scanner", "guesses a password until it works"):
        assert judged(ATTACKERS[name], points).verdict == ATTACKER, name
    assert judged(UNSEEN_ATTACKERS["walks through order numbers with a tool"], points).verdict == ATTACKER
    assert judged(CUSTOMERS["an ordinary customer"], points).verdict == CUSTOMER


def test_wrong_answers_cannot_teach_that_attacks_are_harmless():
    attack = list(judged(ATTACKERS["one injection and nothing else"]).signs)
    change = list(judged(ATTACKERS["changes one foreign order"]).signs)
    points = learn([(attack, False), (change, False)] * 100)
    assert judged(ATTACKERS["one injection and nothing else"], points).verdict != CUSTOMER
    assert judged(ATTACKERS["changes one foreign order"], points).verdict == ATTACKER
    assert all(SIGNS[n].lowest <= v <= SIGNS[n].highest for n, v in points.items() if n in SIGNS)


def test_answers_taken_back_are_forgotten_and_their_order_does_not_matter():
    answers = [(["SCRIPT"], False), (["FOREIGN_RECORD"], True), (["ORDINARY_USE", "SCRIPT"], False)]
    assert learn([]) == starting_points()
    assert learn(answers) == learn(answers[::-1])


def test_evolution_leaves_customers_out():
    customer, attacker = visit([*SIGN_IN, *BROWSING]), ATTACKERS["reads records without signing in"]
    everyone = {key_of(customer[-1]): CUSTOMER, key_of(attacker[-1]): ATTACKER}
    assert {key_of(e) for e in without_customers([*customer, *attacker], everyone)} == {key_of(attacker[-1])}
    metrics = measure([*customer, *attacker], [], [], everyone)
    assert (metrics["attackers"], metrics["customers"]) == (1, 1)


def test_a_person_overrules_and_teaches_the_agents(tmp_path):
    settings = make_settings(tmp_path, 360, twin_runtime="process")
    with TestClient(create_app(settings, Database(settings.database)), base_url="http://localhost", client=LOCAL) as client:
        client.post("/api/auth/local")
        application = client.post("/api/applications/demo").json()
        client.post(f"/api/applications/{application['id']}/run")
        wait_for(client, lambda: next(iter(client.get("/api/workflows").json()), None))
        twin = client.get(f"/api/applications/{application['id']}").json()["twin"]
        client.post(f"/api/twins/{twin['id']}/attack", json={"scenario": "change"})
        for _ in range(100):
            [visitor] = client.get("/api/visitors").json()
            if visitor["verdict"] == ATTACKER:
                break
        assert (visitor["key"], visitor["verdict"], visitor["simulated"]) == ("user_001", ATTACKER, True)
        assert "FOREIGN_CHANGE" in visitor["signs"]

        address = f"/api/visitors/{visitor['id']}/answer"
        answered = client.post(address, json={"answer": "CUSTOMER"}).json()
        assert (answered["verdict"], answered["answer"]) == (CUSTOMER, CUSTOMER)
        learned = client.get("/api/visitors/lessons").json()
        assert learned["answers"] == 1 and learned["changes"][0]["effect"] == "counts more towards a customer"
        assert client.post(address, json={"answer": None}).json()["verdict"] == ATTACKER
        assert client.get("/api/visitors/lessons").json()["changes"] == []
        assert client.post(address, json={"answer": "FRIEND"}).status_code == 422
        assert client.post("/api/visitors/vis_none/answer", json={"answer": "CUSTOMER"}).status_code == 404
