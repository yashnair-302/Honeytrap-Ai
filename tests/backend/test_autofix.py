"""Repairs that need no language model, for applications in any stack."""

import asyncio

import pytest

from agents.orchestrator.states import check
from backend.autofix import autofix, fix_js_sql, fix_python_sql
from backend.settings import settings


def test_sequelize_values_become_replacements_keeping_text_around_them():
    code = "models.sequelize.query(`SELECT * FROM Products WHERE name LIKE '%${criteria}%' AND id = ${id}`).then(done)\n"
    fixed, lines = fix_js_sql(code)
    assert lines == [1]
    assert fixed == "models.sequelize.query(`SELECT * FROM Products WHERE name LIKE ? AND id = ?`, { replacements: [`%${criteria}%`, id] }).then(done)\n"


def test_existing_sequelize_options_are_kept_and_nested_quotes_survive():
    code = "sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${hash(req.body.password || '')}'`, { plain: true })"
    fixed, _ = fix_js_sql(code)
    assert fixed == "sequelize.query(`SELECT * FROM Users WHERE email = ? AND password = ?`, { replacements: [req.body.email || '', hash(req.body.password || '')], plain: true })"


def test_knex_raw_gets_bindings_and_unclear_cases_are_left_alone():
    assert fix_js_sql("knex.raw(`DELETE FROM t WHERE id = ${id}`)")[0] == "knex.raw(`DELETE FROM t WHERE id = ?`, [id])"
    for untouched in ("sequelize.query(`SELECT 1`)", "sequelize.query(`SELECT * FROM t WHERE a = '${x} and ${y}'`)", "other.query(`SELECT ${x}`)"):
        assert fix_js_sql(untouched) == (untouched, [])


def test_python_fstrings_become_parameters_with_the_right_placeholder():
    sqlite = "import sqlite3\ncur.execute(f\"SELECT * FROM users WHERE name = '{name}' AND id = {uid}\")\n"
    assert fix_python_sql(sqlite)[0] == 'import sqlite3\ncur.execute("SELECT * FROM users WHERE name = ? AND id = ?", (name, uid,))\n'
    assert fix_python_sql('cur.execute(f"SELECT * FROM t WHERE a = {a}")')[0] == 'cur.execute("SELECT * FROM t WHERE a = %s", (a,))'
    for untouched in ('cur.execute(f"SELECT {a:>3}")', 'cur.execute(f"SELECT {a!r}")', 'cur.execute("SELECT 1")'):
        assert fix_python_sql(untouched) == (untouched, [])


@pytest.mark.skipif(settings.tool("semgrep") is None, reason="Semgrep is not installed")
def test_a_copy_of_any_stack_is_repaired_checked_again_and_the_original_is_untouched(tmp_path):
    source = tmp_path / "app"
    (source / "routes").mkdir(parents=True)
    (source / "tests").mkdir()
    search = "module.exports = (q) => sequelize.query(`SELECT * FROM p WHERE name LIKE '%${q}%'`)\n"
    (source / "routes/search.js").write_text(search)
    (source / "tests/search.test.js").write_text(search)  # Tests are not the application, so they are not changed.
    (source / "loader.py").write_text("import yaml\n\ndef read(text):\n    return yaml.load(text)\n")
    (source / "client.go").write_text('package main\n\nimport "crypto/tls"\n\nvar c = &tls.Config{InsecureSkipVerify: true}\n')
    found = asyncio.run(autofix(str(source), "SQL_INJECTION"))
    rules = {(f["rule"], f["file"]) for f in found["fixes"]}
    assert {("sql-pasted-values", "routes/search.js"), ("autofix-python-yaml-load", "loader.py"), ("autofix-go-insecure-skip-verify", "client.go")} <= rules
    assert [f["file"] for f in found["matching"]] == ["routes/search.js"]
    contents = {f["path"]: f["content"] for f in found["files"]}
    assert "replacements: [`%${q}%`]" in contents["routes/search.js"] and "yaml.safe_load(text)" in contents["loader.py"] and "InsecureSkipVerify: false" in contents["client.go"]
    assert "tests/search.test.js" not in contents
    assert found["remaining"] == [] and found["unparsable"] == []
    assert (source / "routes/search.js").read_text() == search


def test_an_audit_that_could_not_repair_may_still_lead_to_a_rule_repair():
    check("AUDIT_INCONCLUSIVE", "REMEDIATION_STARTED")
    check("VULNERABILITY_NOT_CONFIRMED", "REMEDIATION_STARTED")


@pytest.mark.skipif(settings.tool("semgrep") is None, reason="Semgrep is not installed")
def test_after_an_inconclusive_audit_the_rule_repair_is_checked_and_waits_for_a_person(tmp_path):
    from backend.api import create_app
    from backend.database import Application, CodePatch, Database, Investigation, Remediation, Verification, Workflow
    from backend.settings import Settings
    from backend.sources import Source
    from backend.sources.github import GitHub

    config = Settings()
    config.data, config.twins, config.database = tmp_path / "data", tmp_path / "twins", f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
    config.data.mkdir()
    config.twins.mkdir()
    database = Database(config.database)
    core = create_app(config, database, GitHub(config, database)).state.core
    source = tmp_path / "shop"
    (source / "routes").mkdir(parents=True)
    (source / "routes/search.ts").write_text("export const search = (q: string) => models.sequelize.query(`SELECT * FROM p WHERE name LIKE '%${q}%'`)\n")
    core.sources.current = lambda application: Source(source, "abc", {})
    application = database.add(Application(name="shop", mode="GITHUB", framework="Unknown", language="TypeScript", analysis_status="ANALYZED", authorized_by="test"))
    workflow = database.add(Workflow(application_id=application.id, ai_mode="rules"))
    investigation = database.add(Investigation(application_id=application.id, workflow_id=workflow.id, endpoint="GET /rest/products/search", category="SQL_INJECTION", status="INCONCLUSIVE", hypothesis={"category": "SQL_INJECTION"}))

    async def run() -> None:
        for state in ("HONEYPOT_ACTIVE", "SUSPICIOUS_EVENT_RECEIVED", "DETECTIVE_ANALYSIS_STARTED", "HYPOTHESIS_CREATED", "THREAT_INTELLIGENCE_RETRIEVED", "AUDIT_STARTED"):
            await core.move(workflow, state, "TEST", state)
        await core.move(workflow, "AUDIT_INCONCLUSIVE", "TEST", "The code reader does not read this stack", status="CLOSED")
        await core._rule_fix(application, workflow, investigation)
        # The same repair is not offered twice.
        await core._rule_fix(application, workflow, investigation)

    asyncio.run(run())
    assert workflow.status == "AWAITING_APPROVAL"
    patch = database.first(CodePatch)
    assert patch.source == "Rules (no language model)" and "replacements: [`%${q}%`]" in patch.diff
    assert database.first(Verification).status == "PASSED"
    assert len(database.list(Remediation, limit=10)) == 1
    assert (source / "routes/search.ts").read_text().count("'%${q}%'") == 1
