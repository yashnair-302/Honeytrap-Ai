import { existsSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { z } from 'zod';
import { validateBlueprint } from '../blueprint/schema.js';
import { BackendAnalyzer } from './backend.js';
import { FrontendAnalyzer } from './frontend.js';
import { inventory } from './inventory.js';
import { Project } from './project.js';
import { detectStack } from './stack.js';

const manifestSchema = z.object({
  application: z.string().min(1),
  authorization: z.object({ ownerConsent: z.boolean(), scope: z.string() }),
  entry: z.string(),
  tests: z.string(),
  login: z.object({ method: z.string(), path: z.string() }),
  testAccounts: z
    .array(z.object({ label: z.string(), userId: z.string(), email: z.string(), password: z.string(), role: z.string().optional(), resources: z.record(z.string(), z.string()) }))
    .min(2),
});

/**
 * Analysis is refused unless the owner has agreed: through honeytrap.json in the
 * source, or through the confirmation an operator gives when connecting a
 * repository. The file also says how to run and test the application; without
 * it, an application can be analysed but not tested.
 */
export function readManifest(root, { authorized = false, application } = {}) {
  let raw;
  if (!existsSync(join(root, 'honeytrap.json'))) {
    if (!authorized) throw new Error('No readable honeytrap.json was found, so this source is not authorised for analysis');
    return { application: application ?? basename(root), entry: null, tests: null, login: null, testAccounts: [] };
  }
  try {
    raw = JSON.parse(readFileSync(join(root, 'honeytrap.json'), 'utf8'));
  } catch {
    throw new Error('honeytrap.json could not be read');
  }
  const manifest = manifestSchema.parse(raw);
  if (!manifest.authorization.ownerConsent) throw new Error('The owner has not authorised analysis of this source');
  return manifest;
}

/** Whether a frontend URL such as /orders/:id can reach a route such as /orders/:orderId. */
function reaches(url, route) {
  const [a, b] = [url.split('/'), route.split('/')];
  return a.length === b.length && b.every((part, i) => (part.startsWith(':') ? a[i] !== '' : part === a[i]));
}

function workflowsOf(pages) {
  const workflows = [];
  for (const page of pages) {
    for (const form of page.forms) {
      workflows.push({
        name: page.title ?? page.component,
        steps: [`Open ${page.path}`, `Fill in ${form.fields.map((f) => f.name).join(', ')}`, `Submit to ${form.submitsTo ?? 'an unresolved handler'}`],
      });
    }
    if (page.params.length) continue;
    for (const target of pages.filter((p) => p.params.length && page.links.some((l) => reaches(l, p.path)))) {
      workflows.push({ name: `${page.component} to ${target.component}`, steps: [`Open ${page.path}`, 'Choose an entry', `View ${target.path}`] });
    }
  }
  return workflows;
}

/** The column used to look an account up at sign-in, traced from the login handler. */
function identityFieldOf(login) {
  const account = login?.response.type === 'object' ? Object.values(login.response.props).find((s) => s.type === 'row') : undefined;
  if (account?.type !== 'row') return null;
  const lookup = account.query.params[0];
  return lookup?.from === 'row' && lookup.row.type === 'row' ? (lookup.row.query.filters[0]?.column ?? null) : (account.query.filters[0]?.column ?? null);
}

export function analyzeSource(root, consent) {
  const manifest = readManifest(root, consent);
  const project = new Project(root);
  const backend = new BackendAnalyzer(project);
  const frontend = new FrontendAnalyzer(project);
  const { models } = backend;
  const { pages } = frontend;
  const endpoints = backend.routes.map((r) => backend.describe(r));
  const login = endpoints.find((e) => e.kind === 'login');
  // What the generator needs. Anything missing is reported, and no twin is claimed.
  const stack = detectStack(root);
  // What the code reader would need to write a decoy from the source alone.
  const sourceGaps = [
    !endpoints.length && 'No Express routes were found',
    !pages.length && 'No React Router pages were found',
    !models.length && 'No SQL table definitions were found',
    !login && 'No sign-in endpoint could be traced',
    !backend.principalTable && 'The signed-in account could not be traced to a table',
  ].filter(Boolean);
  // A decoy written from the source when it can be; otherwise the application itself, started in isolation.
  const decoyMode = !sourceGaps.length ? 'source' : stack.runnable.possible ? 'live' : null;
  const missing = decoyMode ? [] : [...sourceGaps, stack.runnable.reason];

  const endpointFor = (call) => {
    const candidates = endpoints.filter((e) => e.method === call.method);
    return (candidates.find((e) => e.path === call.path) ?? candidates.find((e) => reaches(call.path, e.path)))?.id ?? `${call.method} ${call.path}`;
  };
  const sqlite = [...project.files.values()].some((f) => [...f.imports.values()].some((i) => /sqlite/.test(i.source)));
  const declaredRoles = models.flatMap((m) => m.columns.filter((c) => /role/i.test(c.name)).flatMap((c) => c.values ?? []));
  const requiredRoles = endpoints.map((e) => e.requiredRole).filter((r) => r !== null);

  return validateBlueprint({
    version: 1,
    application: manifest.application,
    generatedAt: new Date().toISOString(),
    framework: {
      backend: decoyMode === 'live' ? stack.backend : endpoints.length ? 'Express (Node.js)' : stack.backend,
      frontend: decoyMode === 'live' ? stack.frontend : (frontend.framework ?? stack.frontend),
      router: frontend.router,
      database: sqlite ? 'SQLite' : stack.database,
      language: [...project.files.keys()].some((p) => /\.tsx?$/.test(p)) ? 'TypeScript' : (stack.languages[0] ?? 'JavaScript'),
    },
    stack,
    decoyMode,
    sourceGaps,
    ...inventory(root, project),
    generatable: decoyMode !== null,
    missing,
    testable: Boolean(manifest.entry && manifest.testAccounts.length >= 2),
    source: { files: project.files.size + project.assets.size, bytes: project.bytes, sha256: project.sha256 },
    pages,
    endpoints,
    models,
    relationships: models.flatMap((m) =>
      m.columns
        .filter((c) => c.references)
        .map((c) => ({
          from: m.entity,
          to: models.find((x) => x.table === c.references.table)?.entity ?? c.references.table,
          via: `${m.table}.${c.name}`,
          kind: 'belongs_to',
        })),
    ),
    roles: [...new Set([...declaredRoles, ...requiredRoles])],
    authentication: backend.principal
      ? {
          mechanism: backend.cookie ? 'Session cookie' : 'Unknown',
          cookie: backend.cookie,
          principal: `req.${backend.principal.property}`,
          principalTable: backend.principalTable,
          principalKey: models.find((m) => m.table === backend.principalTable)?.primaryKey ?? null,
          identityField: identityFieldOf(login),
        }
      : null,
    workflows: workflowsOf(pages),
    dependencies: pages.flatMap((p) => p.apiCalls.map((c) => ({ page: p.path, endpoint: endpointFor(c) }))),
    securitySensitiveEndpoints: endpoints.filter((e) => e.sensitive).map((e) => e.id),
    components: frontend.components,
    helpers: frontend.helpers,
    stylesheet: [...project.assets]
      .filter(([p]) => p.endsWith('.css'))
      .map(([, css]) => css)
      .join('\n'),
    findings: [
      ...endpoints.map((e) => ({ statement: `${e.id} is handled by ${e.handler}`, basis: 'source', source: `${e.file}:${e.line}` })),
      ...models.map((m) => ({ statement: `${m.entity} is stored in ${m.table} with ${m.columns.length} columns`, basis: 'source', source: m.source })),
      ...models
        .filter((m) => m.owner)
        .map((m) => ({ statement: `${m.entity} rows belong to the account in ${m.table}.${m.owner.column}`, basis: 'inferred', source: m.source })),
      ...endpoints
        .filter((e) => e.authorizationRequirement)
        .map((e) => ({ statement: `${e.id}: ${e.authorizationRequirement}`, basis: e.requiredRole ? 'source' : 'inferred', source: `${e.file}:${e.line}` })),
    ],
    unsupported: [...backend.unsupported, ...frontend.unsupported, ...project.parseErrors.map((e) => ({ feature: 'File could not be parsed', ...e }))],
  });
}
