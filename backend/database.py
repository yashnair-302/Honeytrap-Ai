"""Tables and the small amount of query code the platform shares.

SQLite by default; set DATABASE_URL for PostgreSQL. Columns that are searched or
counted are real columns, and nested results are JSON.
"""

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any, TypeVar

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Integer, String, Text, create_engine, delete, event, func, inspect, select
from sqlalchemy import text as sql
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


class Base(DeclarativeBase):
    PREFIX = "row"
    HIDDEN: frozenset[str] = frozenset()

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    created_at: Mapped[str] = mapped_column(String(30), default=now, index=True)

    def __init__(self, **values: Any) -> None:
        for name, value in {"id": new_id(self.PREFIX), **values}.items():
            if name not in self.__table__.columns:
                raise TypeError(f"{type(self).__name__} has no column {name}")
            setattr(self, name, value)

    def public(self, *without: str) -> dict[str, Any]:
        return {c.key: getattr(self, c.key) for c in self.__table__.columns if c.key not in self.HIDDEN and c.key not in without}


def text(default: str | None = None, size: int = 200, index: bool = False) -> Any:
    return mapped_column(String(size), default=default, nullable=default is None, index=index)


def link(target: str) -> Any:
    return mapped_column(ForeignKey(f"{target}.id", ondelete="CASCADE"), nullable=True, index=True)


def blob(default: Any = dict) -> Any:
    return mapped_column(JSON, default=default, nullable=True)


class User(Base):
    __tablename__, PREFIX, HIDDEN = "users", "user", frozenset({"password_hash"})
    username: Mapped[str] = mapped_column(String(60), unique=True)
    password_hash: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = text("viewer", 20)


class UserSession(Base):
    __tablename__, PREFIX = "user_sessions", "session"
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[str | None] = link("users")
    expires_at: Mapped[str] = mapped_column(String(30))


class RepositoryConnection(Base):
    __tablename__, PREFIX = "repository_connections", "repo"
    full_name: Mapped[str] = text("", index=True)
    private: Mapped[bool] = mapped_column(Boolean, default=False)
    default_branch: Mapped[str] = text("main")
    branch: Mapped[str] = text("main")
    subfolder: Mapped[str] = text("")
    status: Mapped[str] = text("CONNECTED", 30)
    can_write: Mapped[bool] = mapped_column(Boolean, default=False)
    details: Mapped[dict[str, Any]] = blob()


class Application(Base):
    __tablename__, PREFIX = "applications", "app"
    name: Mapped[str] = text("")
    mode: Mapped[str] = text("DEMO", 20)
    repository_id: Mapped[str | None] = link("repository_connections")
    branch: Mapped[str | None] = text()
    revision: Mapped[str | None] = text(size=80)
    framework: Mapped[str | None] = text()
    language: Mapped[str | None] = text()
    analysis_status: Mapped[str] = text("NOT_ANALYZED", 30)
    last_analyzed_at: Mapped[str | None] = text(size=30)
    authorized_by: Mapped[str | None] = text()
    # The approved evolution strategy, used the next time a twin is generated.
    strategy: Mapped[dict[str, Any]] = blob()


class SourceAnalysis(Base):
    __tablename__, PREFIX = "source_analyses", "analysis"
    application_id: Mapped[str | None] = link("applications")
    status: Mapped[str] = text("RUNNING", 30)
    finished_at: Mapped[str | None] = text(size=30)
    revision: Mapped[str | None] = text(size=80)
    sha256: Mapped[str | None] = text(size=64)
    files: Mapped[int] = mapped_column(Integer, default=0)
    bytes: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class Blueprint(Base):
    __tablename__, PREFIX = "blueprints", "blueprint"
    application_id: Mapped[str | None] = link("applications")
    analysis_id: Mapped[str | None] = link("source_analyses")
    confidence: Mapped[float] = mapped_column(Float, default=0)
    generatable: Mapped[bool] = mapped_column(Boolean, default=False)
    content: Mapped[dict[str, Any]] = blob()


class Twin(Base):
    __tablename__, PREFIX = "twins", "twin"
    application_id: Mapped[str | None] = link("applications")
    blueprint_id: Mapped[str | None] = link("blueprints")
    status: Mapped[str] = text("GENERATED", 30)
    strategy: Mapped[str] = text("balanced", 60)
    url: Mapped[str | None] = text()
    generated: Mapped[dict[str, Any]] = blob()
    validation: Mapped[dict[str, Any] | None] = blob(None)


class TwinDeployment(Base):
    __tablename__, PREFIX = "twin_deployments", "deploy"
    twin_id: Mapped[str | None] = link("twins")
    purpose: Mapped[str] = text("LIVE", 20)
    runtime: Mapped[str] = text("", 40)
    container: Mapped[str | None] = text()
    image: Mapped[str | None] = text()
    port: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = text("STARTING", 20)
    stopped_at: Mapped[str | None] = text(size=30)
    log: Mapped[list[dict[str, str]]] = blob(list)


class SyntheticEntity(Base):
    __tablename__, PREFIX = "synthetic_entities", "entity"
    twin_id: Mapped[str | None] = link("twins")
    entity: Mapped[str] = text("")
    table: Mapped[str] = text("")
    rows: Mapped[int] = mapped_column(Integer, default=0)


class Workflow(Base):
    __tablename__, PREFIX = "workflows", "wf"
    application_id: Mapped[str | None] = link("applications")
    twin_id: Mapped[str | None] = link("twins")
    investigation_id: Mapped[str | None] = text(size=40, index=True)
    state: Mapped[str | None] = text(size=60)
    status: Mapped[str] = text("RUNNING", 30)
    updated_at: Mapped[str] = text("", 30)
    ai_mode: Mapped[str] = text("")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The Step Functions execution, when the investigation ran on AWS.
    execution: Mapped[str | None] = text(size=300)


class WorkflowTransition(Base):
    __tablename__, PREFIX = "workflow_transitions", "step"
    workflow_id: Mapped[str | None] = link("workflows")
    sequence: Mapped[int] = mapped_column(Integer, default=0)
    state: Mapped[str] = text("", 60)
    agent: Mapped[str] = text("", 40)
    message: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[list[str]] = blob(list)


class HoneypotEvent(Base):
    __tablename__, PREFIX = "honeypot_events", "evt"
    twin_id: Mapped[str | None] = link("twins")
    application_id: Mapped[str | None] = link("applications")
    method: Mapped[str] = text("", 10)
    path: Mapped[str] = text("", 400)
    endpoint: Mapped[str | None] = text()
    source_ip: Mapped[str | None] = text(size=64)
    user_agent: Mapped[str] = text("")
    actor: Mapped[str | None] = text(size=120)
    target_resource: Mapped[str | None] = text(size=120)
    expected_owner: Mapped[str | None] = text(size=120)
    http_status: Mapped[int] = mapped_column(Integer, default=0)
    event_type: Mapped[str] = text("", 60)
    classification: Mapped[str] = text("NORMAL", 20, index=True)
    severity: Mapped[str] = text("NONE", 10)
    status: Mapped[str] = text("CAPTURED", 20)
    simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    indicators: Mapped[list[dict[str, str]]] = blob(list)
    behaviour: Mapped[dict[str, Any]] = blob()
    investigation_id: Mapped[str | None] = text(size=40)


class Visitor(Base):
    """One visitor of one decoy, and who the agents take them for."""

    __tablename__, PREFIX = "visitors", "vis"
    twin_id: Mapped[str | None] = link("twins")
    application_id: Mapped[str | None] = link("applications")
    # The synthetic account, or the address of somebody who is not signed in.
    key: Mapped[str] = text("", 130, index=True)
    verdict: Mapped[str] = text("UNCLEAR", 20)
    score: Mapped[float] = mapped_column(Float, default=0.5)
    signs: Mapped[dict[str, str]] = blob()
    requests: Mapped[int] = mapped_column(Integer, default=0)
    user_agent: Mapped[str] = text("")
    simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    last_seen: Mapped[str | None] = text(size=40)
    # What an administrator said. It overrules the agents and teaches them.
    answer: Mapped[str | None] = text(size=20)
    answered_by: Mapped[str | None] = text(size=60)


class Investigation(Base):
    __tablename__, PREFIX = "investigations", "inv"
    application_id: Mapped[str | None] = link("applications")
    workflow_id: Mapped[str | None] = link("workflows")
    event_ids: Mapped[list[str]] = blob(list)
    endpoint: Mapped[str | None] = text()
    category: Mapped[str] = text("", 60)
    severity: Mapped[str] = text("NONE", 10)
    status: Mapped[str] = text("OPEN", 30)
    confidence: Mapped[float] = mapped_column(Float, default=0)
    hypothesis: Mapped[dict[str, Any] | None] = blob(None)
    intelligence: Mapped[dict[str, Any] | None] = blob(None)
    audit: Mapped[dict[str, Any] | None] = blob(None)


class Vulnerability(Base):
    __tablename__, PREFIX = "vulnerabilities", "vuln"
    application_id: Mapped[str | None] = link("applications")
    investigation_id: Mapped[str | None] = link("investigations")
    name: Mapped[str] = text("")
    status: Mapped[str] = text("CONFIRMED", 30)
    severity: Mapped[str] = text("", 10)
    cwe: Mapped[str] = text("", 20)
    owasp: Mapped[str] = text("")
    endpoint: Mapped[str] = text("")
    file: Mapped[str] = text("", 300)
    function: Mapped[str] = text("")
    line: Mapped[int] = mapped_column(Integer, default=0)
    confidence: Mapped[float] = mapped_column(Float, default=0)
    root_cause: Mapped[str] = mapped_column(Text, default="")
    remediation_status: Mapped[str] = text("NOT_STARTED", 30)


class IntelligenceSource(Base):
    __tablename__, PREFIX = "intelligence_sources", "source"
    organization: Mapped[str] = text("", 60)
    title: Mapped[str] = text("", 300)
    url: Mapped[str] = text("", 400)
    version: Mapped[str] = text("", 60)
    license: Mapped[str] = text("", 120)
    published: Mapped[str | None] = text(size=30)
    retrieved_at: Mapped[str | None] = text(size=30)
    content_hash: Mapped[str | None] = text(size=64)
    status: Mapped[str] = text("PENDING", 20)
    error: Mapped[str | None] = text(size=300)
    chunks: Mapped[int] = mapped_column(Integer, default=0)


class IntelligenceDocument(Base):
    __tablename__, PREFIX = "intelligence_documents", "doc"
    source_id: Mapped[str | None] = link("intelligence_sources")
    heading: Mapped[str] = text("", 300)
    content: Mapped[str] = mapped_column(Text, default="")
    cwe: Mapped[list[str]] = blob(list)
    owasp: Mapped[list[str]] = blob(list)
    category: Mapped[str] = text("")
    technology: Mapped[list[str]] = blob(list)
    embedding: Mapped[list[float] | None] = blob(None)


class AgentExecution(Base):
    __tablename__, PREFIX = "agent_executions", "run"
    workflow_id: Mapped[str | None] = text(size=40, index=True)
    agent: Mapped[str] = text("", 40, index=True)
    task: Mapped[str] = text("")
    status: Mapped[str] = text("RUNNING", 20)
    finished_at: Mapped[str | None] = text(size=30)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    input_reference: Mapped[str | None] = text()
    output_reference: Mapped[str | None] = text()
    input_summary: Mapped[str] = text("", 600)
    output_summary: Mapped[str] = text("", 600)
    tools: Mapped[list[dict[str, Any]]] = blob(list)
    reasoning: Mapped[str] = text("rules", 60)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class AgentLog(Base):
    __tablename__, PREFIX = "agent_logs", "log"
    execution_id: Mapped[str | None] = link("agent_executions")
    agent: Mapped[str] = text("", 40, index=True)
    level: Mapped[str] = text("INFO", 10)
    message: Mapped[str] = mapped_column(Text, default="")


class Remediation(Base):
    __tablename__, PREFIX = "remediations", "fix"
    application_id: Mapped[str | None] = link("applications")
    vulnerability_id: Mapped[str | None] = link("vulnerabilities")
    workflow_id: Mapped[str | None] = link("workflows")
    status: Mapped[str] = text("RUNNING", 30)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    branch: Mapped[str | None] = text()
    decision: Mapped[str | None] = text(size=20)
    decided_by: Mapped[str | None] = text(size=60)
    decided_at: Mapped[str | None] = text(size=30)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class CodePatch(Base):
    __tablename__, PREFIX = "code_patches", "patch"
    remediation_id: Mapped[str | None] = link("remediations")
    attempt: Mapped[int] = mapped_column(Integer, default=1)
    source: Mapped[str] = text("", 40)
    strategy: Mapped[str] = text("", 300)
    summary: Mapped[str] = mapped_column(Text, default="")
    file: Mapped[str] = text("", 300)
    start_line: Mapped[int] = mapped_column(Integer, default=0)
    original_code: Mapped[str] = mapped_column(Text, default="")
    patched_code: Mapped[str] = mapped_column(Text, default="")
    original_file: Mapped[str] = mapped_column(Text, default="")
    files: Mapped[list[dict[str, str]]] = blob(list)
    regression_test: Mapped[str | None] = text(size=300)
    diff: Mapped[str] = mapped_column(Text, default="")
    problem: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Which repair move this is, the rule it restores, and every option the planner weighed.
    move: Mapped[str | None] = text(size=60)
    rule: Mapped[str | None] = text(size=300)
    plan: Mapped[list[dict[str, Any]]] = blob(list)


class Verification(Base):
    __tablename__, PREFIX = "verification_results", "verify"
    remediation_id: Mapped[str | None] = link("remediations")
    patch_id: Mapped[str | None] = link("code_patches")
    status: Mapped[str] = text("INCONCLUSIVE", 30)
    before: Mapped[dict[str, Any]] = blob()
    after: Mapped[dict[str, Any]] = blob()
    checks: Mapped[list[dict[str, Any]]] = blob(list)
    scans: Mapped[list[dict[str, Any]]] = blob(list)
    passed: Mapped[int] = mapped_column(Integer, default=0)
    total: Mapped[int] = mapped_column(Integer, default=0)
    log: Mapped[list[str]] = blob(list)
    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)


class SecurityScan(Base):
    __tablename__, PREFIX = "security_scans", "scan"
    application_id: Mapped[str | None] = link("applications")
    tool: Mapped[str] = text("", 60)
    status: Mapped[str] = text("RUNNING", 30)
    detail: Mapped[str] = mapped_column(Text, default="")
    findings: Mapped[list[dict[str, Any]]] = blob(list)
    finished_at: Mapped[str | None] = text(size=30)


class PullRequest(Base):
    __tablename__, PREFIX = "pull_requests", "pull"
    remediation_id: Mapped[str | None] = link("remediations")
    application_id: Mapped[str | None] = link("applications")
    repository: Mapped[str] = text("")
    branch: Mapped[str] = text("")
    title: Mapped[str] = text("", 300)
    body: Mapped[str] = mapped_column(Text, default="")
    number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    url: Mapped[str | None] = text(size=400)
    state: Mapped[str] = text("open", 20)


class EvolutionReport(Base):
    __tablename__, PREFIX = "evolution_reports", "evo"
    application_id: Mapped[str | None] = link("applications")
    workflow_id: Mapped[str | None] = text(size=40)
    metrics: Mapped[dict[str, Any]] = blob()
    strategies: Mapped[list[dict[str, Any]]] = blob(list)
    summary: Mapped[str] = mapped_column(Text, default="")


class EvolutionRecommendation(Base):
    __tablename__, PREFIX = "evolution_recommendations", "rec"
    report_id: Mapped[str | None] = link("evolution_reports")
    application_id: Mapped[str | None] = link("applications")
    area: Mapped[str] = text("", 60)
    title: Mapped[str] = text("", 300)
    reason: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[str] = text("", 300)
    change: Mapped[dict[str, Any] | None] = blob(None)
    status: Mapped[str] = text("PENDING", 20)
    decided_by: Mapped[str | None] = text(size=60)
    decided_at: Mapped[str | None] = text(size=30)


class AuditLog(Base):
    __tablename__, PREFIX = "audit_logs", "audit"
    actor: Mapped[str] = text("", 60)
    action: Mapped[str] = text("", 80)
    detail: Mapped[str] = mapped_column(Text, default="")


class Preference(Base):
    """One setting an administrator changed in the dashboard. The id is its name."""

    __tablename__, PREFIX = "preferences", "pref"
    content: Mapped[dict[str, Any]] = blob()


class Credential(Base):
    """Encrypted secrets only. `value` can be read by the server process and nothing else."""

    __tablename__, PREFIX, HIDDEN = "credentials", "cred", frozenset({"value"})
    name: Mapped[str] = mapped_column(String(60), unique=True)
    value: Mapped[str] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = blob()


Row = TypeVar("Row", bound=Base)


class Database:
    def __init__(self, url: str) -> None:
        options: dict[str, Any] = {}
        if url.startswith("sqlite"):
            options["connect_args"] = {"check_same_thread": False}
            if url in ("sqlite://", "sqlite:///:memory:"):
                options["poolclass"] = StaticPool
        self.engine = create_engine(url, **options)
        if url.startswith("sqlite"):

            @event.listens_for(self.engine, "connect")
            def _configure(connection: Any, _: Any) -> None:
                connection.execute("PRAGMA foreign_keys=ON")
                connection.execute("PRAGMA journal_mode=WAL")

        self.kind = self.engine.dialect.name
        self._sessions = sessionmaker(self.engine, expire_on_commit=False)
        Base.metadata.create_all(self.engine)
        self._add_missing_columns()

    def _add_missing_columns(self) -> None:
        """Keeps databases from earlier versions working. New columns are always optional, so adding them is enough."""
        found = inspect(self.engine)
        with self.engine.begin() as connection:
            for table in Base.metadata.sorted_tables:
                present = {c["name"] for c in found.get_columns(table.name)}
                for column in table.columns:
                    if column.name not in present and column.nullable:
                        kind = column.type.compile(self.engine.dialect)
                        connection.execute(sql(f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {kind}'))

    @contextmanager
    def session(self) -> Iterator[Session]:
        with self._sessions() as session, session.begin():
            yield session

    def add(self, row: Row) -> Row:
        with self.session() as session:
            session.add(row)
        return row

    def update(self, row: Row, **changes: Any) -> Row:
        """Writes the changed columns and refreshes the caller's copy."""
        with self.session() as session:
            stored = session.get(type(row), row.id)
            if stored is None:
                raise LookupError(f"{row.id} no longer exists")
            for name, value in changes.items():
                setattr(stored, name, value)
                setattr(row, name, value)
        return row

    def get(self, model: type[Row], row_id: str | None) -> Row | None:
        if not row_id:
            return None
        with self.session() as session:
            return session.get(model, row_id)

    def list(self, model: type[Row], *where: Any, limit: int = 200, oldest_first: bool = False, **equal: Any) -> list[Row]:
        order = model.created_at.asc() if oldest_first else model.created_at.desc()
        with self.session() as session:
            return list(session.scalars(select(model).where(*where).filter_by(**equal).order_by(order, model.id).limit(limit)))

    def first(self, model: type[Row], *where: Any, **equal: Any) -> Row | None:
        return next(iter(self.list(model, *where, limit=1, **equal)), None)

    def count(self, model: type[Row], *where: Any, **equal: Any) -> int:
        with self.session() as session:
            return session.scalar(select(func.count()).select_from(select(model.id).where(*where).filter_by(**equal).subquery())) or 0

    def remove(self, model: type[Row], *where: Any, **equal: Any) -> None:
        conditions = [*where, *(getattr(model, k) == v for k, v in equal.items())]
        with self.session() as session:
            session.execute(delete(model).where(*conditions))
