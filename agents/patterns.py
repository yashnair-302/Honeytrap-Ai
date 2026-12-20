"""What is known about each kind of weakness the agents can handle."""

import json
from functools import cache

from pydantic import BaseModel, ConfigDict, Field

from backend.settings import ROOT


class Signal(BaseModel):
    id: str
    weight: float
    description: str


class Pattern(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    id: str
    name: str
    severity: str
    cwe: str
    owasp: str = Field(alias="owaspCategory")
    indicators: list[Signal]
    reproduction: list[str]
    secure_pattern: str = Field(alias="securePattern")
    # How the suspicion, the question for the audit and an all-clear are put into words.
    suspicion: str
    question: str
    safe: str

    @property
    def plain(self) -> str:
        """The name inside a sentence. SQL stays SQL."""
        return self.name if self.name[1].isupper() else self.name[0].lower() + self.name[1:]


@cache
def pattern(category: str) -> Pattern:
    for path in (ROOT / "knowledge-base/patterns").glob("*.json"):
        entry = json.loads(path.read_text(encoding="utf-8"))
        if entry["id"] == category:
            return Pattern.model_validate(entry)
    raise ValueError(f"There is no knowledge entry for {category}")
