"""The two ways an application enters the platform, reduced to one shape.

Everything after this module works with `Source` and cannot tell, or need to
know, whether the code came from GitHub or from the built-in sample.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..database import Application, Database, RepositoryConnection
from ..settings import Settings
from .github import GitHub, GitHubError


@dataclass(frozen=True)
class Source:
    """An authorised application's code, ready to read."""

    directory: Path
    revision: str
    # Passed to the engine, which refuses source nobody has authorised.
    consent: dict[str, Any]


class Sources:
    def __init__(self, settings: Settings, database: Database, github: GitHub) -> None:
        self._settings, self._database, self._github = settings, database, github

    def directory(self, application: Application) -> Path:
        """Where the application's root is, taking a chosen subfolder into account."""
        if application.mode == "DEMO":
            return self._settings.sample_source
        base = (self._settings.data / "sources" / application.id).resolve()
        connection = self._database.get(RepositoryConnection, application.repository_id)
        chosen = (base / (connection.subfolder if connection else "")).resolve()
        if not chosen.is_relative_to(base):
            raise GitHubError("That folder is outside the repository")
        return chosen

    def current(self, application: Application) -> Source:
        """The copy that was analysed. It is not refreshed here, so an audit sees the same code."""
        directory = self.directory(application)
        if not directory.is_dir():
            raise GitHubError("The source is no longer here. Analyse the application again.")
        return Source(directory, application.revision or "built-in", self._consent(application))

    async def fetch(self, application: Application) -> tuple[Source, str]:
        """Gets the newest source and says in a few words what was received."""
        if application.mode == "DEMO":
            return Source(self._settings.sample_source, "built-in", self._consent(application)), "Built-in sample website"
        connection = self._database.get(RepositoryConnection, application.repository_id)
        if not connection:
            raise GitHubError("The repository connection was removed")
        revision = await self._github.revision(connection.full_name, connection.branch)
        received = await self._github.download(connection.full_name, revision, self._settings.data / "sources" / application.id)
        directory = self.directory(application)
        if not directory.is_dir():
            raise GitHubError(f"The folder {connection.subfolder} does not exist on {connection.branch}")
        left_out = f", {received['skipped']} left out (dependencies, builds, links or possible secrets)" if received["skipped"] else ""
        note = f"{connection.full_name}@{connection.branch}, commit {revision[:7]}: {received['files']} files{left_out}"
        return Source(directory, revision, self._consent(application)), note

    @staticmethod
    def _consent(application: Application) -> dict[str, Any]:
        return {"authorized": application.authorized_by is not None, "application": application.name}


def manifest(directory: Path) -> dict[str, Any] | None:
    try:
        return json.loads((directory / "honeytrap.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
