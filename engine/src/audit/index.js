import { join } from 'node:path';
import { BackendAnalyzer } from '../source-analyzer/backend.js';
import { readManifest } from '../source-analyzer/index.js';
import { Project } from '../source-analyzer/project.js';
import { messageOf } from '../utils/log.js';
import { createWorkspace, exploitWorked, runExploit, startCopy } from '../verification/index.js';
import { concerns, suitesOf, weaknessOf } from '../weaknesses/index.js';
import { locateAnywhere } from './locate.js';

// Folders whose code never serves requests; what cannot be read there hides no route.
const NOT_APPLICATION = /(^|\/)(test|tests|__tests__|spec|specs|fixtures|examples|docs|static|e2e|cypress)\//i;

/** The repeat on the live decoy, when it is about the same weakness. */
const usable = (proof, category) => (proof?.category === category && proof.tests?.length ? proof : null);
const onDecoy = (proof) => ({ suite: 'Attack reproduction on the live decoy', total: proof.tests.length, passed: proof.tests.filter((t) => t.passed).length, tests: proof.tests });

/** Reads the source afresh and looks at one endpoint for one weakness, without using the stored blueprint. */
export function locate(endpointId, source, consent, category = 'IDOR') {
  const manifest = readManifest(source, consent);
  const analyzer = new BackendAnalyzer(new Project(source));
  const route = analyzer.routes.find((r) => `${r.method} ${r.path}` === endpointId);
  return { analyzer, manifest, category, route, ...(route && look(analyzer, route, manifest, category)) };
}

function look(analyzer, route, manifest, category) {
  const weakness = weaknessOf(category);
  const endpoint = analyzer.describe(route);
  const model = analyzer.models.find((m) => m.entity === endpoint.resource);
  const parent = endpoint.path.slice(0, endpoint.path.lastIndexOf('/:'));
  const listed = endpoint.path.includes('/:') && analyzer.routes.some((r) => r.method === 'GET' && r.path === parent);
  const resourceKey = model?.table ?? '';
  const target = { category, endpoint, listPath: listed ? parent : null, resourceKey, resource: manifest.testAccounts[0]?.resources[resourceKey] ?? null, manifest };
  const context = { analyzer, route, endpoint, target };
  const finding = weakness.inspect(context);
  Object.assign(target, { suites: suitesOf(weakness, context), config: finding.config, destructive: finding.destructive });
  return { endpoint, target, finding, weakness };
}

/** Route file, its local imports, and the files behind them: everything on the request path. */
function filesOnPath({ analyzer, route }) {
  const seen = new Set();
  const add = (path, depth) => {
    if (!path || seen.has(path) || depth > 2) return;
    seen.add(path);
    for (const entry of analyzer.project.files.get(path)?.imports.values() ?? []) add(entry.file, depth + 1);
  };
  add(route.handler.file.path, 0);
  for (const m of route.middleware) add(m.file.path, 1);
  return [...seen, ...new Set(analyzer.models.map((m) => m.source))].sort();
}

/** The same mistake is rarely made once, so every other endpoint is read for it too. */
function siblingsOf({ analyzer, manifest, category, route }) {
  const found = [];
  for (const other of analyzer.routes) {
    if (other === route || !concerns(category, analyzer, other)) continue;
    const about = look(analyzer, other, manifest, category);
    if (about.finding.state === 'absent') found.push(about);
  }
  return found.slice(0, 10);
}

/** Attacks an isolated copy. A copy that cannot be tested is reported, not hidden. */
async function reproduce(workflowId, source, { manifest, target, finding }, siblings, proof) {
  const testable = siblings.filter((s) => s.finding.config && !s.finding.problem).slice(0, 5);
  const possible = finding.config && !finding.problem;
  // Without a copy of its own, the live decoy is the copy: the same code, isolated, with synthetic records.
  if ((!manifest.entry || manifest.testAccounts.length < 2) && proof) return { suite: onDecoy(proof), problem: null, decoy: true };
  if (!possible && !testable.length) return { suite: null, problem: finding.problem };
  if (!manifest.entry || manifest.testAccounts.length < 2)
    return { suite: null, problem: proofProblem(proof) ?? 'The repository has no honeytrap.json with an entry point and two test accounts, so no copy could be started' };
  try {
    const workspace = createWorkspace(join(workflowId, 'audit'), source);
    // Every attack gets a newly started copy, because an earlier one may have changed the data.
    const attack = async (about) => {
      const copy = await startCopy(workspace, manifest);
      try {
        return await runExploit(copy.url, about);
      } finally {
        await copy.stop();
      }
    };
    const suite = possible ? await attack(target) : null;
    for (const other of testable) other.reproduced = await attack(other.target).then(exploitWorked, () => null);
    return { suite, problem: finding.problem };
  } catch (error) {
    return { suite: null, problem: messageOf(error) };
  }
}

/** Gathers facts for the Auditor: it reads the original source and attacks an isolated copy. It gives no verdict. */
export async function inspect({ endpoint: endpointId, workflowId, source, consent, category = 'IDOR', decoyProof = null }) {
  const context = locate(endpointId, source, consent, category);
  const proof = usable(decoyProof, category);
  if (!context.route) {
    // Routes that could not be read may include this one, so its absence proves nothing.
    const { analyzer } = context;
    const unread =
      analyzer.unsupported.filter((u) => /route/i.test(u.feature) && !NOT_APPLICATION.test(u.file)).length + analyzer.project.parseErrors.filter((e) => !NOT_APPLICATION.test(e.file)).length;
    // The code reader reads JavaScript and TypeScript. In any other language the endpoint is found by its address.
    const located = locateAnywhere(source, endpointId);
    return {
      category,
      endpoint: endpointId,
      route_found: false,
      unread_routes: unread,
      unread_languages: located.unreadLanguages,
      located: located.route && { route: located.route, handler: located.handler, exact: located.exact },
      tests: proof?.tests ?? null,
      reproduced: Boolean(proof && exploitWorked(onDecoy(proof))),
      reproduced_on: proof ? 'the live decoy' : null,
      decoy_proof: proof?.proof ?? null,
      accounts: proof?.accounts ?? [],
      problem: proof ? null : (proofProblem(decoyProof) ?? 'No copy of the application could be tested'),
      // The repair and its verification are bound to exactly this source, as for any other verdict.
      source_sha256: analyzer.project.sha256,
    };
  }
  const { analyzer, route, endpoint, finding } = context;
  const siblings = siblingsOf(context);
  const { suite, problem, decoy } = await reproduce(workflowId, source, context, siblings, proof);
  const reproduced = suite !== null && exploitWorked(suite);
  const refusal = suite?.tests.find((t) => t.name.startsWith('EXPLOIT'))?.error?.match(/HTTP (\d{3})/)?.[1];
  return {
    category,
    endpoint: endpointId,
    route_found: true,
    handler: finding.name,
    file: finding.file.path,
    line: finding.line,
    entity: analyzer.models.find((m) => m.entity === endpoint.resource)?.entity ?? null,
    authentication: route.middleware.filter((m) => m.kind === 'authentication').map((m) => `${m.name} (${m.file.path})`),
    middleware: endpoint.middleware,
    input_fields: [...endpoint.params.map((p) => `path: ${p}`), ...endpoint.queryFields.map((f) => `query: ${f}`), ...endpoint.bodyFields.map((f) => `body: ${f}`)],
    protected: finding.state === 'enforced',
    state: finding.state,
    checks: finding.checks,
    evidence: finding.evidence,
    cause: finding.cause,
    nothing_to_attack: !finding.config && !finding.problem,
    siblings: siblings.map(({ endpoint: e, finding: f, target: t, reproduced: worked = null }) => ({
      endpoint: e.id,
      file: f.file.path,
      line: f.line,
      handler: f.name,
      changes_record: t.destructive,
      reproduced: worked,
    })),
    tests: suite?.tests ?? null,
    reproduced,
    reproduced_on: suite ? (decoy ? 'the live decoy' : 'an isolated copy') : null,
    decoy_proof: decoy ? (proof.proof ?? null) : null,
    http_status: reproduced ? 200 : Number(refusal) || null,
    problem,
    code: analyzer.project.text(finding.file, finding.node),
    code_line: finding.node.loc.start.line,
    files_inspected: filesOnPath(context),
    source_sha256: analyzer.project.sha256,
    ...finding.facts,
    // The decoy's bait accounts stand in for test accounts the repository did not name.
    ...(decoy && proof.accounts && { accounts: proof.accounts }),
  };
}

function proofProblem(proof) {
  return proof?.problem ? `It could not be repeated on the live decoy either: ${proof.problem}` : null;
}
