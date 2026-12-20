"""Agent 3. Finds what OWASP, MITRE, NIST and NVD say about a suspicion and why it matters here."""

import asyncio
import re
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from ..base import Agent, Run
from ..messages import Hypothesis, Intelligence, Reference
from ..models import untrusted
from ..patterns import pattern


class Application(BaseModel):
    application: str = Field(min_length=20, max_length=900)


TOPICS = {
    "CWE-89": "prevent SQL injection with parameterized queries and prepared statements",
    "CWE-943": "prevent NoSQL injection by rejecting query operators and validating types",
    "CWE-79": "prevent cross-site scripting with output encoding and sanitization",
    "CWE-22": "prevent path traversal by validating file names and canonical paths",
    "CWE-78": "prevent command injection by avoiding shell commands with user input",
    "CWE-918": "prevent server-side request forgery with an allow list of hosts and blocked internal addresses",
    "CWE-1336": "prevent template injection, never evaluate user input as a template expression",
    "CWE-287": "repeated failed login attempts, brute force, password guessing, throttling and account lockout",
    "CWE-862": "function level authorization, deny by default, role check for administrative functions",
    "CWE-284": "attacker scans for hidden pages, default files and forced browsing, deny by default",
}


def relevance(passage: dict[str, Any], hypothesis: Hypothesis) -> str:
    """One sentence on what this passage adds, judged from its tags and wording."""
    heading, body = passage["heading"].lower(), passage["text"].lower()
    subject = hypothesis.cwe or hypothesis.category
    if passage["organization"] == "NVD":
        return f"A published case of the same weakness ({subject}) in real software"
    if re.search(r"prevent|mitigat|remediat|defen[cs]e", heading):
        return "Describes the server-side control whose absence the audit should look for"
    if re.search(r"\btest|\bdetect", heading) or (re.search(r"\b(two|second|another|different) (user|account|session)", body) and re.search(r"\btest", body)):
        return "Describes how to test for this with two accounts, which is how the isolated copy is tested"
    if hypothesis.cwe and hypothesis.cwe in passage["cwe"]:
        return f"Defines or discusses {hypothesis.cwe}, the suspected weakness"
    return "Background on the same class of weakness"


class ThreatIntelligenceAgent(Agent):
    id = "THREAT_INTELLIGENCE"
    name = "Threat Intelligence"
    role = "Keeps the vulnerability library current and brings the relevant guidance to each investigation."
    instructions = (
        "You connect published security guidance to one investigation. Use only the passages given and name the document each point comes from. "
        "Say what the guidance implies should be checked in the source code. Do not say that a vulnerability exists."
    )
    tools: ClassVar[frozenset[str]] = frozenset({"knowledge.search", "knowledge.refresh"})
    receives = "Hypothesis"
    returns = "Intelligence with references"

    async def research(self, hypothesis: Hypothesis, workflow: str | None) -> Intelligence:
        async def work(run: Run) -> Intelligence:
            topic = "signed-in user reads another account's record by changing the identifier, ownership check missing" if hypothesis.category == "IDOR" else ""
            # The name of a probe says little about the defence, so the words a guide would use are added.
            query = f"{hypothesis.category} {topic or TOPICS.get(hypothesis.cwe or '', '')}".strip()
            passages = await run.use("knowledge.search", query=query, cwe=hypothesis.cwe, limit=8)
            run.log(f"{len(passages)} passages found for {hypothesis.cwe or hypothesis.category}")
            references = [
                Reference(
                    **{k: p[k] for k in ("title", "organization", "heading", "url", "version", "license", "cwe", "score")},
                    excerpt=" ".join(p["text"].split())[:420], relevance=relevance(p, hypothesis),
                )  # fmt: skip
                for p in passages
            ]
            guidance = list(dict.fromkeys(r.title for r in references if r.organization != "NVD"))
            others = f" and {len(guidance) - 1} other document{'s' if len(guidance) > 2 else ''}"
            application = (
                f"{guidance[0]}{others} cover this kind of weakness. The test that matters here: "
                f"for {hypothesis.endpoint}, {pattern(hypothesis.category).question}."
                if hypothesis.next_action == "START_AUDIT" and len(guidance) > 1
                else "The references below describe this kind of activity and how to defend against it."
            )
            campaign = (hypothesis.visitor or {}).get("campaign") or {}
            if campaign.get("stage"):
                # Guidance on the attacker's next likely step, so the defence is ready before it comes.
                application += f" The attack has reached {campaign['stageName']}; the next likely step is to {campaign['nextMove']}."
                ahead = await run.use("knowledge.search", query=f"detect and prevent attackers who {campaign['nextMove']}", cwe=None, limit=2)
                known = {(r.title, r.heading) for r in references}
                references += [
                    Reference(
                        **{k: p[k] for k in ("title", "organization", "heading", "url", "version", "license", "cwe", "score")},
                        excerpt=" ".join(p["text"].split())[:420], relevance="Guidance for the attacker's next likely step",
                    )  # fmt: skip
                    for p in ahead if (p["title"], p["heading"]) not in known
                ]
            excerpts = "\n\n".join(f"{r.title}, {r.heading}: {r.excerpt}" for r in references[:5])
            # Probes that lead to no audit are not worth a paid question.
            question = f"Suspicion: {hypothesis.category} on {hypothesis.endpoint}. In at most four sentences, say how this guidance applies.\n{untrusted(excerpts)}"
            loop = asyncio.get_running_loop()

            def search_library(query: str) -> str:
                """Search the library of official OWASP, MITRE, NIST and NVD documents.

                Args:
                    query: Words describing the weakness, technique or defence to look up.
                """
                # The model runs in a worker thread; the search goes through this agent's own permission check and record.
                found = asyncio.run_coroutine_threadsafe(run.use("knowledge.search", query=query[:300], cwe=None, limit=4), loop).result(30)
                return untrusted("\n\n".join(f"{p['title']}, {p['heading']}: {p['text'][:500]}" for p in found) or "Nothing was found")

            answer = await run.ask(question, Application, [search_library]) if hypothesis.next_action == "START_AUDIT" else None
            return Intelligence(
                summary=f"{len(references)} references, led by {references[0].title}" if references else "No reference was found", query=query,
                method=run_method(self.services.tools), references=references, application=answer.application if answer else application,
            )  # fmt: skip

        return await self.run(f"Research {hypothesis.category}", work, workflow=workflow, reference=hypothesis.reference, received=hypothesis.summary)

    async def refresh(self) -> Any:
        async def work(run: Run) -> Any:
            totals = await run.use("knowledge.refresh")
            run.log(f"{totals['updated']} documents updated, {totals['unchanged']} unchanged, {totals['failed']} failed")
            return Intelligence(summary=f"{totals['updated']} updated, {totals['unchanged']} unchanged, {totals['failed']} failed", query="", method="", references=[], application="")

        return await self.run("Update the vulnerability library", work)


def run_method(tools: dict[str, Any]) -> str:
    owner = getattr(tools["knowledge.search"], "__self__", None)
    return getattr(owner, "method", "keyword ranking")
