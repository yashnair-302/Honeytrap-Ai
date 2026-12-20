import { errorField, importEdit, indentAt, textIn } from '../weaknesses/common.js';

/**
 * Checks that belong on the route: reusing one the project already puts on
 * similar routes, or writing a role check into the handler.
 */

/** How alike two routes are: same file, same kind of record, same start of the address. */
function closeness(analyzer, route, other) {
  const [a, b] = [analyzer.describe(route), analyzer.describe(other)];
  const prefix = (p) => p.split('/').filter((s) => s && !s.startsWith(':')).slice(0, 2).join('/');
  return (route.file === other.file ? 2 : 0) + (a.resource && a.resource === b.resource ? 2 : 0) + (prefix(a.path) === prefix(b.path) ? 1 : 0);
}

/** Middleware that other routes use and this one lacks, closest routes first, with how many routes use it. */
export function peerChecks(analyzer, route, wanted) {
  const found = new Map();
  for (const other of analyzer.routes) {
    if (other === route) continue;
    for (const m of other.middleware) {
      if (!wanted(m, other) || route.middleware.some((own) => own.node === m.node)) continue;
      const entry = found.get(m.node) ?? { middleware: m, routes: 0, closeness: 0 };
      entry.routes++;
      entry.closeness = Math.max(entry.closeness, closeness(analyzer, route, other));
      found.set(m.node, entry);
    }
  }
  return [...found.values()].sort((a, b) => b.closeness - a.closeness || b.routes - a.routes);
}

/** How to write one middleware into a route of `file`, with the import it may need. */
export function useIn(project, file, middleware) {
  const args = middleware.made.nodes.map((n) => textIn(middleware.made.file, n));
  const call = (name) => (middleware.made.nodes.length ? `${name}(${args.join(', ')})` : name);
  for (const name of [...file.imports.keys(), ...file.declarations.keys()]) if (project.resolve(file, name)?.node === middleware.node) return { text: call(name), edit: null };
  for (const [exported, value] of middleware.file.exports) {
    const same = value === middleware.node || (value.type === 'Identifier' && project.resolve(middleware.file, value.name)?.node === middleware.node);
    if (!same || exported === 'default') continue;
    const found = importEdit(project, file, exported, middleware.file.path);
    if (found) return { text: call(found.local), edit: found.edit };
  }
  return null;
}

/** Two names added to the same import start at the same place, so they become one edit. */
function merge(edits) {
  const byPlace = new Map();
  for (const e of edits) {
    const key = `${e.start}-${e.end}`;
    byPlace.set(key, byPlace.has(key) ? { ...e, text: byPlace.get(key).text + e.text } : e);
  }
  return [...byPlace.values()];
}

/**
 * A route that anybody can use also needs a sign-in before any other check.
 * The project's own sign-in check is reused; nothing new is invented for it.
 */
function signInFirst(analyzer, route) {
  if (route.middleware.some((m) => m.kind === 'authentication')) return { text: null, edit: null };
  const [found] = peerChecks(analyzer, route, (m) => m.kind === 'authentication');
  if (!found) return { problem: 'Nobody has to sign in for this endpoint, and no sign-in check was found elsewhere that could be reused.' };
  const written = useIn(analyzer.project, route.file, found.middleware);
  return written ?? { problem: 'The sign-in check used elsewhere cannot be imported here.' };
}

/** Puts middleware in front of the handler, after anything already there. */
function onRoute(route, written) {
  const listed = written.map((w) => w.text).filter(Boolean);
  const edits = written.map((w) => w.edit).filter(Boolean);
  if (listed.length) edits.push({ start: route.handlerNode.start, end: route.handlerNode.start, text: `${listed.join(', ')}, ` });
  return merge(edits);
}

/** Which middleware restores a rule. Ownership middleware is tied to one kind of record, so it only counts on the same kind. */
const RESTORES = {
  privilege: () => (m) => m.kind === 'authorization' && Boolean(m.role),
  owner: (analyzer, route) => (m, other) => m.kind === 'authorization' && !m.role && other.path.includes(':') && analyzer.describe(other).resource === analyzer.describe(route).resource,
};

export function reusePeerCheck(context, trace) {
  const { analyzer, route, endpoint } = context;
  const restores = RESTORES[trace.rule]?.(analyzer, route);
  if (!restores) return { problem: 'Checks on the route cannot restore this rule.' };
  const [best, ...others] = peerChecks(analyzer, route, restores);
  if (!best) return { problem: 'No similar route has a check of this kind that could be reused.' };
  const signIn = signInFirst(analyzer, route);
  if (signIn.problem) return signIn;
  const written = useIn(analyzer.project, route.file, best.middleware);
  if (!written) return { problem: `${best.middleware.name} cannot be imported into ${route.file.path}.` };
  return {
    edits: onRoute(route, [signIn, written]),
    file: route.file,
    reuses: `${written.text} already guards ${best.routes} other route${best.routes === 1 ? '' : 's'}${others.length ? `, the closest of ${others.length + 1} such checks` : ''}`,
    summary: `${endpoint.id} now goes through ${[signIn.text, written.text].filter(Boolean).join(' and ')}, the same check${signIn.text ? 's' : ''} the project uses on similar routes. Everyone else is refused before the handler runs.`,
  };
}

/** The field of the signed-in account that says what it may do, and the value administrators have. */
function roleField(analyzer) {
  const { principal, models, principalTable, routes } = analyzer;
  if (principal?.shape.type !== 'row') return null;
  const column = models.find((m) => m.table === principalTable)?.columns.find((c) => /^(user_?)?role$|^type$/i.test(c.name));
  const field = column && principal.shape.query.columns.find((c) => c.column === column.name)?.name;
  const value = routes.flatMap((r) => r.middleware.map((m) => m.role)).find(Boolean) ?? column?.values?.find((v) => /admin/i.test(v));
  return field && value ? { field, value } : null;
}

export function roleCheckInHandler(context) {
  const { analyzer, route, endpoint } = context;
  const { node, file } = route.handler;
  const [request, response] = node.params.map((p) => p.name);
  const known = roleField(analyzer);
  if (!known) return { problem: 'The role of the signed-in account could not be traced.' };
  if (!request || !response || file !== route.file || node.body.type !== 'BlockStatement') return { problem: 'The handler is not written where the route is, so a check cannot be put at its start.' };
  const signIn = signInFirst(analyzer, route);
  if (signIn.problem) return signIn;
  const at = node.body.start + 1;
  const indent = node.body.body.length ? indentAt(file.code, node.body.body[0].start) : `${indentAt(file.code, node.start)}  `;
  const account = `${request}.${analyzer.principal.property}.${known.field}`;
  const check = { start: at, end: at, text: `\n${indent}if (${account} !== '${known.value}') return ${response}.status(403).json({ ${errorField(analyzer, route.handler)}: 'You do not have access to this area' });` };
  return {
    edits: [check, ...onRoute(route, [signIn])],
    file,
    summary: `${endpoint.id} now checks ${account} at the start of the handler${signIn.text ? `, after ${signIn.text}` : ''}. Everyone else is refused with HTTP 403 before any data is read.`,
  };
}
