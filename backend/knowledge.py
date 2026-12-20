"""The vulnerability library: fetch, extract, clean, split, tag, store and search.

Only the official addresses in the catalogue are ever fetched. A snapshot ships
with the project so the library works offline; a refresh replaces a document only
when its content has changed. Search ranks by BM25, which needs no model. When
Bedrock embeddings are configured, their similarity is added to the ranking.
"""

import asyncio
import gzip
import hashlib
import json
import math
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlparse

import httpx

from .database import Database, IntelligenceDocument, IntelligenceSource, now
from .settings import ROOT

FOLDER = ROOT / "knowledge-base"
SNAPSHOT = FOLDER / "snapshot.json.gz"
HOSTS = {"raw.githubusercontent.com", "cwe-api.mitre.org", "attack.mitre.org", "csrc.nist.gov", "www.nist.gov", "services.nvd.nist.gov"}
MAX_DOCUMENT = 4_000_000

_OWASP = "https://raw.githubusercontent.com/OWASP"
CC_BY_SA = "CC BY-SA 4.0"


@dataclass(frozen=True)
class Entry:
    key: str
    organization: str
    title: str
    url: str
    version: str
    license: str
    page: str  # Where a person would read it.
    category: str
    cwe: tuple[str, ...] = ()
    owasp: tuple[str, ...] = ()
    technology: tuple[str, ...] = ()

    @property
    def published(self) -> str | None:
        """When this edition came out, where the publisher states it. Living documents have none."""
        prefixes = {"owasp-api": "2023-06-05", "asvs-": "2025-05-30", "nist-ssdf": "2022-02-03", "nist-csf": "2024-02-26"}
        return next((date for prefix, date in prefixes.items() if self.key.startswith(prefix)), None)


def _top10(number: str, name: str, *cwe: str) -> Entry:
    file = f"{number}_2025-{name.replace(' ', '_')}"
    url = f"{_OWASP}/Top10/master/2025/docs/en/{file}.md"
    return Entry(f"owasp-{number.lower()}", "OWASP", f"Top 10 {number}:2025 {name}", url, "2025", CC_BY_SA, f"https://owasp.org/Top10/2025/{file}/", name, cwe, (f"{number}:2025",))


def _api(number: int, slug: str, name: str, *cwe: str) -> Entry:
    url = f"{_OWASP}/API-Security/master/editions/2023/en/0xa{number}-{slug}.md"
    page = f"https://owasp.org/API-Security/editions/2023/en/0xa{number}-{slug}/"
    return Entry(f"owasp-api{number}", "OWASP", f"API Security Top 10 API{number}:2023 {name}", url, "2023", CC_BY_SA, page, name, cwe, (f"API{number}:2023",), ("REST API",))


def _sheet(file: str, category: str, *cwe: str) -> Entry:
    title = file.replace("_Cheat_Sheet", "").replace("_", " ")
    url = f"{_OWASP}/CheatSheetSeries/master/cheatsheets/{file}.md"
    return Entry(f"sheet-{title.lower().replace(' ', '-')}", "OWASP", f"Cheat Sheet: {title}", url, "current", CC_BY_SA, f"https://cheatsheetseries.owasp.org/cheatsheets/{file}.html", category, cwe)


def _wstg(path: str, title: str, category: str, *cwe: str) -> Entry:
    url = f"{_OWASP}/wstg/master/document/{path}.md"
    return Entry(f"wstg-{title.lower().replace(' ', '-')}", "OWASP", f"Web Security Testing Guide: {title}", url, "latest", CC_BY_SA, f"https://github.com/OWASP/wstg/blob/master/document/{path}.md", category, cwe)


def _asvs(file: str, title: str, *cwe: str) -> Entry:
    url = f"{_OWASP}/ASVS/master/5.0/en/{file}.md"
    return Entry(f"asvs-{title.lower().replace(' ', '-')}", "OWASP", f"ASVS 5.0: {title}", url, "5.0", CC_BY_SA, f"https://github.com/OWASP/ASVS/blob/master/5.0/en/{file}.md", title, cwe)


def _cwe(number: int, name: str, *owasp: str) -> Entry:
    url = f"https://cwe-api.mitre.org/api/v1/cwe/weakness/{number}"
    page = f"https://cwe.mitre.org/data/definitions/{number}.html"
    return Entry(f"cwe-{number}", "MITRE", f"CWE-{number}: {name}", url, "current", "CWE Terms of Use", page, name, (f"CWE-{number}",), owasp)


def _attack(technique: str, name: str) -> Entry:
    url = f"https://attack.mitre.org/techniques/{technique}/"
    return Entry(f"attack-{technique}", "MITRE", f"ATT&CK {technique}: {name}", url, "current", "ATT&CK Terms of Use", url, name)


def _nvd(number: int) -> Entry:
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cweId=CWE-{number}&resultsPerPage=15"
    page = f"https://nvd.nist.gov/vuln/search?cwe_id=CWE-{number}"
    return Entry(f"nvd-{number}", "NVD", f"CVE records for CWE-{number}", url, "current", "Public domain", page, "CVE records", (f"CWE-{number}",))


def _nist(key: str, title: str, url: str, version: str) -> Entry:
    return Entry(key, "NIST", title, url, version, "Public domain", url, "Secure development" if "218" in title else "Risk management")


_ACCESS = ("CWE-639", "CWE-862", "CWE-863", "CWE-284", "CWE-285")
CATALOGUE = [
    _top10("A01", "Broken Access Control", *_ACCESS, "CWE-918"),
    _top10("A02", "Security Misconfiguration"),
    _top10("A05", "Injection", "CWE-79", "CWE-89", "CWE-78", "CWE-943", "CWE-1336"),
    _top10("A06", "Insecure Design"),
    _top10("A07", "Authentication Failures", "CWE-287"),
    _top10("A09", "Security Logging and Alerting Failures"),
    _api(1, "broken-object-level-authorization", "Broken Object Level Authorization", "CWE-639", "CWE-285"),
    _api(2, "broken-authentication", "Broken Authentication", "CWE-287"),
    _api(3, "broken-object-property-level-authorization", "Broken Object Property Level Authorization", "CWE-285"),
    _api(5, "broken-function-level-authorization", "Broken Function Level Authorization", "CWE-285", "CWE-862"),
    _api(7, "server-side-request-forgery", "Server Side Request Forgery", "CWE-918"),
    _sheet("Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet", "Object access", "CWE-639"),
    _sheet("Authorization_Cheat_Sheet", "Authorization", *_ACCESS),
    _sheet("Authentication_Cheat_Sheet", "Authentication", "CWE-287"),
    _sheet("SQL_Injection_Prevention_Cheat_Sheet", "Injection", "CWE-89"),
    _sheet("Cross_Site_Scripting_Prevention_Cheat_Sheet", "Injection", "CWE-79"),
    _sheet("OS_Command_Injection_Defense_Cheat_Sheet", "Injection", "CWE-78"),
    _sheet("NoSQL_Security_Cheat_Sheet", "Injection", "CWE-943"),
    _sheet("Input_Validation_Cheat_Sheet", "Injection", "CWE-22"),
    _sheet("Server_Side_Request_Forgery_Prevention_Cheat_Sheet", "Request forgery", "CWE-918"),
    _wstg("09-Authorization/04-Insecure_Direct_Object_References", "Insecure Direct Object References", "Object access", "CWE-639"),
    _wstg("09-Authorization/02-Bypassing_Authorization_Schema", "Bypassing Authorization Schema", "Authorization", "CWE-862", "CWE-863"),
    _wstg("09-Authorization/03-Privilege_Escalation", "Privilege Escalation", "Authorization", "CWE-862"),
    _wstg("11-Injection/01-SQL_Injection", "SQL Injection", "Injection", "CWE-89"),
    _wstg("11-Injection/02-NoSQL_Injection", "NoSQL Injection", "Injection", "CWE-943"),
    _wstg("11-Injection/07-Server-side_Template_Injection", "Template Injection", "Injection", "CWE-1336"),
    _wstg("09-Authorization/01-Directory_Traversal_File_Include", "Directory Traversal and File Include", "Injection", "CWE-22"),
    _asvs("0x17-V8-Authorization", "Authorization", *_ACCESS),
    _asvs("0x15-V6-Authentication", "Authentication", "CWE-287"),
    _cwe(639, "Authorization Bypass Through User-Controlled Key", "A01:2025", "API1:2023"),
    _cwe(862, "Missing Authorization", "A01:2025"),
    _cwe(863, "Incorrect Authorization", "A01:2025"),
    _cwe(284, "Improper Access Control", "A01:2025"),
    _cwe(285, "Improper Authorization", "A01:2025"),
    _cwe(287, "Improper Authentication", "A07:2025"),
    _cwe(79, "Cross-site Scripting", "A05:2025"),
    _cwe(89, "SQL Injection", "A05:2025"),
    _cwe(78, "OS Command Injection", "A05:2025"),
    _cwe(918, "Server-Side Request Forgery", "A01:2025"),
    _cwe(22, "Path Traversal", "A01:2025"),
    _cwe(943, "NoSQL and Other Query Injection", "A05:2025"),
    _cwe(1336, "Template Injection", "A05:2025"),
    _attack("T1190", "Exploit Public-Facing Application"),
    _attack("T1078", "Valid Accounts"),
    _attack("T1110", "Brute Force"),
    _attack("T1595", "Active Scanning"),
    _nist("nist-ssdf", "SP 800-218: Secure Software Development Framework", "https://csrc.nist.gov/pubs/sp/800/218/final", "1.1"),
    _nist("nist-csf", "Cybersecurity Framework", "https://www.nist.gov/cyberframework", "2.0"),
    _nvd(639),
    _nvd(862),
    _nvd(89),
]


# ---- Extract and clean


class _Text(HTMLParser):
    """Keeps headings, paragraphs and list items of a page's main content."""

    KEPT = {"h1", "h2", "h3", "h4", "p", "li", "td", "dd"}
    DROPPED = {"script", "style", "nav", "header", "footer", "noscript", "svg", "form", "button"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.lines: list[str] = []
        self._skip = 0
        self._current: list[str] = []

    def _flush(self, prefix: str = "") -> None:
        line = " ".join("".join(self._current).split())
        if len(line) > 2:
            self.lines.append(prefix + line)
        self._current = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self.DROPPED:
            self._skip += 1
        elif tag in self.KEPT:
            self._flush()

    def handle_endtag(self, tag: str) -> None:
        if tag in self.DROPPED:
            self._skip = max(0, self._skip - 1)
        elif tag in self.KEPT:
            self._flush("## " if tag in ("h1", "h2", "h3", "h4") else "")

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self._current.append(data)


def _html(raw: str) -> str:
    parser = _Text()
    parser.feed(raw)
    return "\n".join(dict.fromkeys(parser.lines))


def _markdown(raw: str) -> str:
    raw = re.sub(r"<!--[\s\S]*?-->|^---\n[\s\S]*?\n---\n", "", raw)
    raw = re.sub(r"!\[[^\]]*\]\([^)]*\)(\{[^}]*\})?", "", raw)
    raw = re.sub(r"\[([^\]]+)\]\([^)]*\)(\{[^}]*\})?", r"\1", raw)
    raw = re.sub(r"</?[a-zA-Z][^>]*>", "", raw)
    return re.sub(r"\n{3,}", "\n\n", raw).strip()


def _weakness(raw: str) -> str:
    item = json.loads(raw)["Weaknesses"][0]
    parts = [f"## CWE-{item['ID']}: {item['Name']}", item["Description"], item.get("ExtendedDescription", "")]
    if found := item.get("CommonConsequences"):
        parts += ["## Consequences", *(f"{', '.join(c.get('Scope', []))}: {', '.join(c.get('Impact', []))}. {c.get('Note', '')}" for c in found)]
    if found := item.get("PotentialMitigations"):
        parts += ["## Mitigations", *(f"{', '.join(m.get('Phase', []))}: {m['Description']}" for m in found)]
    if found := item.get("ObservedExamples"):
        parts += ["## Observed examples", *(f"{e['Reference']}: {e['Description']}" for e in found[:12])]
    return _markdown("\n".join(parts))


def _records(raw: str) -> str:
    parts = []
    for item in json.loads(raw)["vulnerabilities"]:
        cve = item["cve"]
        english = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
        scores = [m["cvssData"]["baseScore"] for kind in cve.get("metrics", {}).values() for m in kind if "cvssData" in m]
        parts.append(f"## {cve['id']}\nPublished {cve['published'][:10]}. {f'CVSS {max(scores)}. ' if scores else ''}{english}")
    return "\n\n".join(parts)


def extract(entry: Entry, raw: str) -> str:
    host = urlparse(entry.url).hostname
    reader = {"cwe-api.mitre.org": _weakness, "services.nvd.nist.gov": _records, "raw.githubusercontent.com": _markdown}.get(host or "", _html)
    return reader(raw)


def split(text: str, limit: int = 1400) -> list[tuple[str, str]]:
    """Sections under their headings, each short enough to quote to an agent."""
    chunks: list[tuple[str, str]] = []
    heading, buffer = "Introduction", ""

    def keep() -> None:
        nonlocal buffer
        if len(buffer.strip()) > 60:
            chunks.append((heading[:300], buffer.strip()))
        buffer = ""

    for block in re.split(r"\n(?=#{1,4} )|\n\n", text):
        if match := re.match(r"#{1,4} (.+)", block):
            keep()
            heading = re.sub(r"[*`_]|\{.*\}$", "", match[1]).strip()
            block = block[match.end() :]
        for start in range(0, len(block), limit):
            part = block[start : start + limit].strip()
            if len(buffer) + len(part) > limit:
                keep()
            buffer += part + "\n\n"
    keep()
    return chunks


# ---- Search

# Sections that only point to other pages. They repeat every keyword and say nothing.
_LINKS = re.compile(r"^(references|external|owasp|related\b.*|list of mapped cwes|whitepapers|books|tools|further reading)\W*$", re.I)
_WORD = re.compile(r"[a-z][a-z0-9]+|\d{2,}")
_COMMON = frozenset("the and for that this with are from not can has have was its been but they will into which when than then also such any all may use used using one their other more should must each only does".split())


def words(text: str) -> list[str]:
    found = []
    for word in _WORD.findall(text.lower()):
        if word in _COMMON:
            continue
        for ending in ("ations", "ation", "ing", "ies", "ed", "es", "s"):
            if word.endswith(ending) and len(word) - len(ending) >= 4:
                word = word[: -len(ending)]
                break
        found.append(word)
    return found


Embed = Callable[[list[str]], list[list[float] | None]]


class Knowledge:
    def __init__(self, database: Database, embed: Embed | None = None) -> None:
        self._database = database
        self._embed = embed
        self._index: list[tuple[IntelligenceDocument, IntelligenceSource, Counter[str], int]] = []
        self._frequency: Counter[str] = Counter()
        self._refreshing = asyncio.Lock()
        # An older database also gets documents that were added to the library since. What it already has stays as it is.
        known = {s.id for s in database.list(IntelligenceSource, limit=1000) if s.content_hash}
        if missing := {entry.key for entry in CATALOGUE} - known:
            self._restore(missing)
        self._reindex()

    @property
    def method(self) -> str:
        stored = any(document.embedding for document, *_ in self._index[:50])
        return "BM25 keyword ranking with embeddings" if self._embed and stored else "BM25 keyword ranking"

    @property
    def refreshing(self) -> bool:
        return self._refreshing.locked()

    def _restore(self, missing: set[str]) -> None:
        saved = unpack_snapshot(SNAPSHOT.read_bytes()) if SNAPSHOT.exists() else {}
        self.load({key: document for key, document in saved.items() if key in missing}, reindex=False)

    def load(self, saved: dict[str, dict[str, str]], reindex: bool = True) -> int:
        """Takes documents from a snapshot, skipping those that are already here unchanged."""
        loaded = 0
        for entry in CATALOGUE:
            document = saved.get(entry.key)
            source = self._row(entry)
            if document and hashlib.sha256(document["text"].encode()).hexdigest() != source.content_hash:
                self._store(source, entry, document["text"], document["retrieved"])
                loaded += 1
            elif document and document["retrieved"] > (source.retrieved_at or ""):
                self._database.update(source, retrieved_at=document["retrieved"])
        if reindex and loaded:
            self._reindex()
        return loaded

    def _row(self, entry: Entry) -> IntelligenceSource:
        row = self._database.get(IntelligenceSource, entry.key)
        if row and row.published != entry.published:
            self._database.update(row, published=entry.published)
        return row or self._database.add(
            IntelligenceSource(id=entry.key, organization=entry.organization, title=entry.title, url=entry.page, version=entry.version, license=entry.license, published=entry.published)
        )

    def _store(self, source: IntelligenceSource, entry: Entry, text: str, retrieved: str) -> int:
        chunks = split(text)
        if not chunks:
            raise ValueError("No readable text was found")
        vectors = self._embed([f"{entry.title}. {h}. {t}" for h, t in chunks]) if self._embed else [None] * len(chunks)
        self._database.remove(IntelligenceDocument, source_id=source.id)
        with self._database.session() as session:
            for (heading, content), vector in zip(chunks, vectors, strict=True):
                found = set(re.findall(r"CWE-\d{2,4}", content)) if entry.organization != "NVD" else set()
                session.add(
                    IntelligenceDocument(
                        source_id=source.id, heading=heading, content=content, cwe=sorted({*entry.cwe, *found}), owasp=list(entry.owasp),
                        category=entry.category, technology=list(entry.technology), embedding=vector,
                    )  # fmt: skip
                )
        digest = hashlib.sha256(text.encode()).hexdigest()
        self._database.update(source, status="READY", error=None, content_hash=digest, chunks=len(chunks), retrieved_at=retrieved)
        return len(chunks)

    def _reindex(self) -> None:
        sources = {s.id: s for s in self._database.list(IntelligenceSource, limit=1000)}
        self._index, self._frequency = [], Counter()
        for document in self._database.list(IntelligenceDocument, limit=20_000):
            if _LINKS.match(document.heading):
                continue
            source = sources[document.source_id or ""]
            counts = Counter(words(f"{source.title} {document.heading} {document.heading} {document.content}"))
            self._index.append((document, source, counts, counts.total()))
            self._frequency.update(counts.keys())

    def due(self, days: int) -> bool:
        """Whether the oldest document was fetched longer ago than the schedule allows."""
        dates = [s.retrieved_at for s in self._database.list(IntelligenceSource, limit=1000) if s.retrieved_at]
        limit = (datetime.now(UTC) - timedelta(days=days)).isoformat()
        return days > 0 and (not dates or min(dates) < limit)

    async def refresh(self, changed: Callable[[str], None] = lambda _: None) -> dict[str, int]:
        """Fetches every catalogue entry. One that fails keeps its previous text and says why."""
        totals = Counter(updated=0, unchanged=0, failed=0)
        async with self._refreshing:
            async with httpx.AsyncClient(timeout=40, follow_redirects=True, headers={"user-agent": "security-knowledge-fetcher"}) as client:
                for entry in CATALOGUE:
                    source = self._row(entry)
                    try:
                        text = extract(entry, await self._fetch(client, entry.url))
                        if hashlib.sha256(text.encode()).hexdigest() == source.content_hash:
                            self._database.update(source, retrieved_at=now(), status="READY", error=None)
                            totals["unchanged"] += 1
                        else:
                            await asyncio.to_thread(self._store, source, entry, text, now())
                            totals["updated"] += 1
                    except (httpx.HTTPError, ValueError, KeyError, IndexError) as error:
                        reason = f"{type(error).__name__}: {error}"[:290]
                        self._database.update(source, status="READY" if source.content_hash else "FAILED", error=reason)
                        totals["failed"] += 1
                    changed(entry.title)
            self._reindex()
        return dict(totals)

    @staticmethod
    async def _fetch(client: httpx.AsyncClient, url: str) -> str:
        if urlparse(url).hostname not in HOSTS:
            raise ValueError("That address is not in the catalogue")
        if "nvd" in url:
            await asyncio.sleep(6)  # NVD allows five requests in thirty seconds.
        answer = await client.get(url)
        answer.raise_for_status()
        if answer.url.host not in HOSTS or len(answer.content) > MAX_DOCUMENT:
            raise ValueError("The answer came from another site or was too large")
        return answer.text

    def search(self, query: str, cwe: str | None = None, limit: int = 8, per_source: int = 2) -> list[dict[str, Any]]:
        """The best passages. A matching CWE raises a passage, and no source fills the whole list."""
        wanted = set(words(query))
        if not self._index or not (wanted or cwe):
            return []
        total = len(self._index)
        average = sum(length for *_, length in self._index) / total
        target = self._embed([query])[0] if self._embed else None
        ranked = []
        for document, source, counts, length in self._index:
            score = 0.0
            for word in wanted & counts.keys():
                rarity = math.log(1 + (total - self._frequency[word] + 0.5) / (self._frequency[word] + 0.5))
                score += rarity * counts[word] * 2.2 / (counts[word] + 1.2 * (0.25 + 0.75 * length / average))
            if target and document.embedding and len(target) == len(document.embedding):
                score += 12 * max(0.0, sum(a * b for a, b in zip(target, document.embedding, strict=True)))
            if cwe and cwe in document.cwe:
                score = score * 1.5 + 2
            if score > 0:
                ranked.append((score, document, source))
        ranked.sort(key=lambda item: -item[0])
        taken: Counter[str] = Counter()
        results = []
        for score, document, source in ranked:
            if taken[source.id] >= per_source:
                continue
            taken[source.id] += 1
            results.append(self._result(score, document, source))
            if len(results) == limit:
                break
        return results

    @staticmethod
    def _result(score: float, document: IntelligenceDocument, source: IntelligenceSource) -> dict[str, Any]:
        return {
            "id": document.id, "score": round(score, 2), "organization": source.organization, "title": source.title, "heading": document.heading,
            "text": document.content, "url": source.url, "version": source.version, "license": source.license, "cwe": document.cwe,
            "owasp": document.owasp, "category": document.category, "retrievedAt": source.retrieved_at,
        }  # fmt: skip

    def weaknesses(self) -> list[dict[str, Any]]:
        """The tracked weaknesses with their official descriptions."""
        found = []
        for entry in CATALOGUE:
            if not entry.key.startswith("cwe-"):
                continue
            first = self._database.first(IntelligenceDocument, IntelligenceDocument.heading.startswith("CWE-"), source_id=entry.key)
            related = [s.title for d, s, *_ in self._index if entry.cwe[0] in d.cwe and s.organization != "NVD" and s.id != entry.key]
            records = [d for d, s, *_ in self._index if s.id == f"nvd-{entry.key[4:]}"]
            found.append(
                {
                    "cwe": entry.cwe[0], "name": entry.category, "description": first.content if first else "", "owasp": list(entry.owasp), "url": entry.page,
                    "references": sorted(set(related)), "cves": [{"id": d.heading, "summary": d.content[:400]} for d in records],
                }  # fmt: skip
            )
        return found


def pack_snapshot(documents: dict[str, dict[str, str]]) -> bytes:
    return gzip.compress(json.dumps(documents).encode(), mtime=0)


def unpack_snapshot(body: bytes) -> dict[str, dict[str, str]]:
    return json.loads(gzip.decompress(body))


async def collect() -> tuple[dict[str, dict[str, str]], list[str]]:
    """Fetches every document in the catalogue and returns the texts and the keys that failed."""
    found, failed = {}, []
    async with httpx.AsyncClient(timeout=40, follow_redirects=True, headers={"user-agent": "security-knowledge-fetcher"}) as client:
        for entry in CATALOGUE:
            try:
                found[entry.key] = {"text": extract(entry, await Knowledge._fetch(client, entry.url)), "retrieved": now()}
            except (httpx.HTTPError, ValueError, KeyError, IndexError):
                failed.append(entry.key)
    return found, failed


async def build_snapshot() -> None:
    """`python -m backend.knowledge` refreshes the copy that ships with the project."""
    saved, failed = await collect()
    SNAPSHOT.write_bytes(pack_snapshot((unpack_snapshot(SNAPSHOT.read_bytes()) if SNAPSHOT.exists() else {}) | saved))
    knowledge = Knowledge(Database("sqlite://"))
    print(f"{len(saved)} documents, {len(failed)} failed, {SNAPSHOT.stat().st_size // 1024} KB, {len(knowledge._index)} passages")


if __name__ == "__main__":
    asyncio.run(build_snapshot())
