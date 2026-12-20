"""The auditor's verdict for endpoints the code reader did not follow: other languages, or code written in a way it does not read."""

from agents.auditor import AuditorAgent, decide
from agents.patterns import pattern

ATTACK = [
    {"name": "Ordinary text is answered without an error", "passed": True},
    {"name": "EXPLOIT: a condition sent as \"q\" is carried out by the database", "passed": True},
]
LOCATED = {
    "route": {"file": "app/routes/products.py", "line": 4, "code": '@bp.route("/search")'},
    "handler": {"file": "app/routes/products.py", "line": 5, "name": "search_products"},
    "exact": False,
}


def facts(**changes):
    return {"route_found": False, "unread_routes": 0, "unread_languages": [], "located": None, "tests": None, "problem": None, **changes}


def test_an_attack_repeated_on_the_live_decoy_confirms_in_any_language():
    assert decide(facts(located=LOCATED, unread_languages=[".py"], tests=ATTACK, reproduced_on="the live decoy")) == "CONFIRMED"


def test_an_endpoint_found_only_by_its_address_is_never_cleared():
    assert decide(facts(located=LOCATED, problem="No copy of the application could be tested")) == "INCONCLUSIVE"
    failed = [ATTACK[0], {**ATTACK[1], "passed": False}]
    assert decide(facts(located=LOCATED, tests=failed)) == "INCONCLUSIVE"


def test_code_in_a_language_the_reader_does_not_read_means_absence_proves_nothing():
    assert decide(facts(unread_languages=[".java"])) == "INCONCLUSIVE"


def test_an_endpoint_that_exists_nowhere_is_not_confirmed():
    assert decide(facts()) == "NOT_CONFIRMED"


def test_a_broken_control_request_means_the_attack_proves_nothing():
    broken = [{**ATTACK[0], "passed": False}, ATTACK[1]]
    assert decide(facts(located=LOCATED, tests=broken)) == "INCONCLUSIVE"


def test_the_verdict_names_where_the_endpoint_is_and_how_it_was_proven():
    known = pattern("SQL_INJECTION")
    common = {"name": known.name, "cwe": known.cwe, "owasp": known.owasp, "endpoint": "GET /api/products/search", "scans": [], "facts": {}, "references": []}

    class Hypothesis:
        endpoint = "GET /api/products/search"

    proof = facts(located=LOCATED, unread_languages=[".py"], tests=ATTACK, reproduced_on="the live decoy", decoy_proof='"zq7\' OR 1=1 -- " in query.q changed what the database returned')
    verdict = AuditorAgent._unread_verdict(Hypothesis, proof, "CONFIRMED", common, known)
    assert (verdict.file, verdict.line, verdict.function) == ("app/routes/products.py", 5, "search_products")
    assert "live decoy" in verdict.summary
    assert any("does not read .py" in line for line in verdict.evidence)

    unproven = AuditorAgent._unread_verdict(Hypothesis, facts(located=LOCATED, problem="none"), "INCONCLUSIVE", common, known)
    assert unproven.file == "app/routes/products.py" and "not proven" in unproven.root_cause


def test_a_live_decoy_may_say_which_field_carried_the_attack_but_not_more():
    import pytest
    from pydantic import ValidationError

    from agents.messages import Indicator

    flagged = Indicator(rule="live-input", template="SUSPICIOUS_INPUT", severity="MEDIUM", kind="SQL_INJECTION", field="query.q")
    assert flagged.model_dump()["field"] == "query.q"
    assert "field" not in Indicator(rule="live-admin", template="ADMIN_PROBE", severity="MEDIUM").model_dump()
    with pytest.raises(ValidationError):
        Indicator(rule="live-input", template="SUSPICIOUS_INPUT", severity="MEDIUM", field="query.q=' OR 1=1--")


def test_a_record_taken_on_the_decoy_that_names_another_owner_confirms_an_idor():
    taken = [
        {"name": "A bait account is signed in", "passed": True},
        {"name": "The record names its owner (user_4), who is not the bait account", "passed": True},
        {"name": "EXPLOIT: one account receives the record of another", "passed": True},
    ]
    found = facts(route_found=True, protected=False, ownership_enforced=False, tests=taken, reproduced_on="the live decoy")
    assert decide(found) == "CONFIRMED"


def test_an_endpoint_the_reader_could_not_follow_is_handed_to_a_person_not_failed():
    from types import SimpleNamespace

    from agents.remediation import unpatchable

    made_by_library = SimpleNamespace(facts={"route_found": False}, file=None, line=None, endpoint="GET /api/BasketItems/:id")
    assert "made by a library" in unpatchable(made_by_library)
    assert unpatchable(SimpleNamespace(facts={"route_found": True}, file="routes/search.ts", line=23, endpoint="GET /rest/products/search")) is None


def test_a_patch_for_an_application_that_cannot_be_started_is_checked_by_reading():
    from types import SimpleNamespace

    from agents.verification import VerificationAgent

    lines: list[str] = []
    patch = SimpleNamespace(file="routes/search.ts")
    verdict = SimpleNamespace(file="routes/search.ts", line=23)
    result = VerificationAgent._read_only(patch, verdict, lambda text, level="INFO": lines.append(text), lines)
    assert result.status == "PASSED"
    assert "not run" in result.explanation.lower() or "has not been run" in result.explanation
    # A check that was never run is not shown as if it passed.
    assert not any("own tests" in c.name for c in result.checks)
    assert len(result.checks) == 3


def _decoy_side(attack_works, ordinary="200 [1,2]"):
    return {"tests": [{"name": "Ordinary text is answered without an error", "passed": True}, {"name": "EXPLOIT: a condition sent as \"q\" is carried out by the database", "passed": attack_works}], "ordinary": ordinary}


def _reading():
    from types import SimpleNamespace

    from agents.verification import VerificationAgent

    lines: list[str] = []
    return VerificationAgent._read_only(SimpleNamespace(file="server.js"), SimpleNamespace(file="server.js", line=6), lambda text, level="INFO": lines.append(text), lines)


def test_a_patch_run_on_the_decoy_passes_only_when_the_attack_is_refused_and_ordinary_use_is_unchanged():
    from agents.verification import VerificationAgent

    good = VerificationAgent.on_decoy({"before": _decoy_side(True), "after": _decoy_side(False), "problem": None, "seconds": 9}, _reading())
    assert good.status == "PASSED" and "run on the decoy" in good.summary
    still_open = VerificationAgent.on_decoy({"before": _decoy_side(True), "after": _decoy_side(True), "problem": None}, _reading())
    assert still_open.status == "FAILED" and "refused" in still_open.feedback
    changed = VerificationAgent.on_decoy({"before": _decoy_side(True), "after": _decoy_side(False, "200 []"), "problem": None}, _reading())
    assert changed.status == "FAILED" and "same answer" in changed.feedback
    broken = VerificationAgent.on_decoy({"before": _decoy_side(True), "after": None, "problem": "The patched application did not start: crashed"}, _reading())
    assert broken.status == "FAILED" and "did not start" in broken.feedback
    nothing_to_prove = VerificationAgent.on_decoy({"before": _decoy_side(False), "after": _decoy_side(False), "problem": None}, _reading())
    assert nothing_to_prove.summary.endswith("by reading the patched copy"), "without the attack working before, the reading stands"
