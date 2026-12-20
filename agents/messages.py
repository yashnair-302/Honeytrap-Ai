"""The structured messages agents receive and return. Nothing else passes between them."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_serializer

Severity = Literal["HIGH", "MEDIUM", "LOW", "NONE"]


class Message(BaseModel):
    """`summary` and `reference` label the result in the run history."""

    summary: str = ""
    reference: str | None = None


# ---- Digital Twin Generator


class BlueprintResult(Message):
    content: dict[str, Any]
    confidence: float = Field(ge=0, le=1)
    generatable: bool
    reasons: list[str] = []


class TwinResult(Message):
    generated: dict[str, Any]


class ValidationResult(Message):
    passed: bool
    checks: list[dict[str, Any]]
    counts: dict[str, int]


# ---- Detective


class Indicator(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule: str = Field(max_length=80)
    template: Literal[
        # What the visitor did
        "CROSS_ACCOUNT_ACCESS", "UNOWNED_RECORD_ACCESS", "IDENTIFIER_ENUMERATION", "REPEATED_DENIAL", "ADMIN_PROBE", "UNKNOWN_ENDPOINT", "SUSPICIOUS_INPUT",
        # What the application did with it. These say nothing about the shape of the attack.
        "FOREIGN_RECORD_CHANGED", "INPUT_UNESCAPED_IN_ANSWER", "INPUT_REACHED_ENGINE", "ANSWER_WIDENED", "REDIRECT_TO_VISITOR_HOST", "APPLICATION_BROKE",
    ]  # fmt: skip
    severity: Literal["HIGH", "MEDIUM", "LOW"]
    # What suspicious input looked like. Never the input itself.
    kind: Literal["SQL_INJECTION", "NOSQL_INJECTION", "CROSS_SITE_SCRIPTING", "PATH_TRAVERSAL", "COMMAND_INJECTION", "SSRF", "TEMPLATE_INJECTION"] | None = None
    # Which field carried it (query.q, body.email or path), so the attack can be repeated on the live decoy. Never its value.
    field: str | None = Field(default=None, max_length=120, pattern=r"^(path|(query|body)\.[\w.\-\[\]]{1,100})$")

    @model_serializer(mode="wrap")
    def _without_empty_kind(self, write: Any) -> dict[str, Any]:
        return {k: v for k, v in write(self).items() if v is not None}


class IncomingEvent(BaseModel):
    """Strict on purpose: an event carrying a body, cookie or token field is rejected, not trimmed."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(pattern=r"^evt_[\w-]{4,40}$")
    timestamp: str = Field(pattern=r"^\d{4}-\d\d-\d\dT[\d:.]+Z$", max_length=30)
    method: str = Field(pattern=r"^[A-Z]{3,7}$")
    path: str = Field(pattern=r"^/", max_length=200)
    endpoint: str | None = Field(max_length=200)
    source_ip: str | None = Field(max_length=64)
    user_agent: str = Field(max_length=200)
    actor: str | None = Field(max_length=120)
    target_resource: str | None = Field(max_length=200)
    expected_owner: str | None = Field(max_length=120)
    http_status: int = Field(ge=100, le=599)
    indicators: list[Indicator] = Field(max_length=10)


class Evidence(BaseModel):
    indicator: str
    detail: str


class Hypothesis(Message):
    category: str
    # Who the visitor seems to be. It changes how urgent a visit is, never whether a weakness is real.
    visitor: dict[str, Any] | None = None
    cwe: str | None = None
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    endpoint: str | None
    evidence: list[Evidence]
    explanation: str
    # The decoy answers these requests on purpose, so an event is never proof.
    proof: Literal[False] = False
    next_action: Literal["START_AUDIT", "RECORD_ONLY"]


# ---- Threat Intelligence


class Reference(BaseModel):
    title: str
    organization: str
    heading: str
    url: str
    version: str
    license: str
    cwe: list[str]
    excerpt: str
    relevance: str
    score: float


class Intelligence(Message):
    query: str
    method: str
    references: list[Reference]
    application: str = Field(description="How the knowledge applies to this investigation")


# ---- Auditor


class Verdict(Message):
    status: Literal["CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE"]
    name: str
    severity: Severity
    cwe: str
    owasp: str
    endpoint: str
    file: str | None = None
    function: str | None = None
    line: int | None = None
    root_cause: str
    evidence: list[str]
    test_evidence: list[dict[str, Any]] = []
    scans: list[dict[str, Any]] = []
    confidence: float = Field(ge=0, le=1)
    recommended_fix: str
    references: list[dict[str, str]] = []
    facts: dict[str, Any] = {}


# ---- Remediation


class PatchProposal(BaseModel):
    """What a model may contribute: one replacement function."""

    replacement: str = Field(min_length=20, max_length=6000, description="The complete replacement function")
    summary: str = Field(min_length=10, max_length=600, description="What changed and why, in plain words")


class PatchResult(Message):
    problem: str | None
    strategy: str
    source: str
    explanation: str
    file: str
    function: str
    start_line: int
    original_code: str
    patched_code: str
    original_file: str
    files: list[dict[str, str]]
    regression_test: str | None
    diff: str
    # How the repair was chosen: the rule the attack broke, every option considered and why, and what the attacker did.
    move: str | None = None
    rule: str | None = None
    rule_text: str | None = None
    plan: list[dict[str, Any]] = []
    attacker: dict[str, Any] = {}
    # The audited text of every other changed file, when a repair spans several.
    originals: dict[str, str] = {}


class RuleFix(Message):
    """What the repairs that need no model did to a copy of the source."""

    found: dict[str, Any]


# ---- Verification


class Check(BaseModel):
    name: str
    passed: bool
    required: bool = True
    detail: str


class VerificationResult(Message):
    status: Literal["PASSED", "FAILED", "PARTIALLY_PASSED", "INCONCLUSIVE"]
    before: dict[str, Any] = {}
    after: dict[str, Any] = {}
    checks: list[Check] = []
    scans: list[dict[str, Any]] = []
    passed: int = 0
    total: int = 0
    log: list[str] = []
    explanation: str = ""
    feedback: str | None = None


# ---- Evolution


class Recommendation(BaseModel):
    area: str
    title: str
    reason: str
    evidence: str
    # Applied to the next twin only, and only after a person approves. None means advice.
    change: dict[str, Any] | None = None


class Evolution(Message):
    metrics: dict[str, Any]
    strategies: list[dict[str, Any]]
    recommendations: list[Recommendation]
