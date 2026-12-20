"""The complete demonstration in a terminal: python -m backend.demo"""

import asyncio
import logging
import sys

from agents.models import LanguageModel
from agents.orchestrator import Orchestrator

from .bus import Bus
from .database import CodePatch, Database, Verification, WorkflowTransition
from .knowledge import Knowledge
from .settings import settings
from .sources import Sources
from .sources.github import GitHub


async def main() -> int:
    logging.disable(logging.CRITICAL)
    settings.step_delay = 0
    settings.sample_port += 50  # So it can run next to the dashboard.
    settings.decoy_port += 50
    database = Database("sqlite://")
    github = GitHub(settings, database)
    core = Orchestrator(settings, database, Bus(), LanguageModel.from_environment(), Knowledge(database), github, Sources(settings, database, github))
    await core.start()
    try:
        application = core.add_demo("terminal")
        workflow = await core.run_everything(application.id, "terminal")
        for step in sorted(database.list(WorkflowTransition, workflow_id=workflow.id), key=lambda s: s.sequence):
            print(f"{step.created_at[11:19]}  {step.agent:20} {step.state:34} {step.message}")
        if patch := database.first(CodePatch):
            print(f"\n{patch.diff}")
        if tested := database.first(Verification):
            for check in tested.checks:
                print(f"{'PASS' if check['passed'] else 'FAIL'}  {check['name']}")
        await core.remove(application.id, "terminal")
        return 0 if workflow.status == "AWAITING_APPROVAL" else 1
    finally:
        await core.stop()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
