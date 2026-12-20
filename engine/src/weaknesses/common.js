import { posix } from 'node:path';
import { walk, isFunction } from '../source-analyzer/project.js';

export const line = (node) => node?.loc?.start.line ?? 0;
export const indentAt = (code, at) => code.slice(code.lastIndexOf('\n', at - 1) + 1).match(/^[ \t]*/)[0];
export const textIn = (file, node) => file.code.slice(node.start, node.end);

/** Applies edits to one file's text. They never overlap. */
export const applyEdits = (code, edits) =>
  [...edits].sort((a, b) => b.start - a.start).reduce((text, e) => text.slice(0, e.start) + e.text + text.slice(e.end), code);

/** The smallest function around a place, or null at the top of a file. */
export function functionAround(file, node) {
  let found = null;
  walk(file.ast, (n) => {
    if (n.start > node.start || n.end < node.end) return false;
    if (isFunction(n)) found = n;
  });
  return found;
}

export function nameOfFunction(file, node, fallback = 'anonymous function') {
  if (!node) return fallback;
  const own = node.id?.name ?? node.key?.name;
  if (own) return own;
  for (const [name, value] of file.declarations) if (value === node) return name;
  return fallback;
}

export const isCommonJs = (file) => /\brequire\(|\bmodule\.exports\b/.test(file.code) && !/^\s*import\s/m.test(file.code);

/**
 * The edit that makes `name` from `source` usable in a file, or null if it already is.
 * `source` is a package such as node:path, or a project file.
 */
export function importEdit(project, file, name, source) {
  const target = source.startsWith('node:') || !source.includes('/') ? null : source;
  for (const [local, entry] of file.imports) {
    const same = target ? entry.file === target : entry.source.replace(/^node:/, '') === source.replace(/^node:/, '');
    if (same && entry.imported === name) return { local, edit: null };
  }
  if (file.declarations.has(name)) return target === file.path ? { local: name, edit: null } : null;
  const relative = target ? posix.relative(posix.dirname(file.path), target) : source;
  const from = target && !relative.startsWith('.') ? `./${relative}` : relative;
  const imports = file.ast.body.filter((s) => s.type === 'ImportDeclaration');
  if (isCommonJs(file)) {
    const last = file.ast.body.filter((s) => s.type === 'VariableDeclaration' && /\brequire\(/.test(textIn(file, s))).at(-1);
    const at = last ? last.end : 0;
    const text = `const { ${name} } = require('${target ? from.replace(/\.js$/, '') : from}');`;
    return { local: name, edit: { start: at, end: at, text: last ? `\n${text}` : `${text}\n` } };
  }
  // Join an import from the same place if there is one, so the change stays small.
  const existing = imports.find((s) => {
    const named = s.specifiers.some((x) => x.type === 'ImportSpecifier');
    const resolved = project.resolvePath(file.path, s.source.value);
    return named && (target ? resolved === target : s.source.value.replace(/^node:/, '') === source.replace(/^node:/, ''));
  });
  if (existing) {
    const first = existing.specifiers.find((x) => x.type === 'ImportSpecifier');
    return { local: name, edit: { start: first.start, end: first.start, text: `${name}, ` } };
  }
  const last = imports.at(-1);
  const at = last ? last.end : 0;
  const text = `import { ${name} } from '${from}';`;
  return { local: name, edit: { start: at, end: at, text: last ? `\n${text}` : `${text}\n` } };
}

/** The word the handler's other errors use: { error: ... } or { message: ... }. */
export function errorField(analyzer, handler) {
  const errors = analyzer.responses(handler).filter((r) => r.status >= 400 && r.body?.type === 'ObjectExpression');
  return errors.map((r) => r.body.properties[0]?.key?.name).find(Boolean) ?? 'error';
}

/** Plausible values for the fields a request needs. `n` tells two requests apart. */
export function bodyFor(fields, model, n = 1) {
  const plain = (name) => name.replaceAll('_', '').toLowerCase();
  const value = (field) => {
    const column = model?.columns.find((c) => plain(c.name) === plain(field) || plain(c.name).endsWith(plain(field)));
    if (column?.values?.length) return column.values[n % column.values.length];
    if (/mail/i.test(field)) return `security-test-${n}@example.com`;
    if (column?.type === 'INTEGER' || column?.type === 'REAL') return n + 1;
    if (/^(is|has|allow|enable)|opt_?in$|active|enabled/i.test(field)) return n % 2 === 1;
    return `Security test ${n}`;
  };
  return Object.fromEntries(fields.map((f) => [f, value(f)]));
}

export const adminOf = (manifest) => manifest.testAccounts.find((a) => /admin/i.test(`${a.role ?? ''} ${a.label}`)) ?? null;

/** Where a regression test goes, and the way from there to honeytrap.json. */
export function testFile(manifest, name) {
  if (!manifest.tests || manifest.testAccounts.length < 2) return null;
  const directory = posix.dirname(manifest.tests);
  return { path: directory === '.' ? name : `${directory}/${name}`, up: directory === '.' ? './' : '../'.repeat(directory.split('/').length) };
}

/** The shared head of every generated regression test. It reads accounts from honeytrap.json, so it holds no credentials. */
export const testHead = (about, { path, up }) => `// Security regression test: ${about}
// Start the application, set BASE_URL to its address, then run:  node --test ${path}
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const base = process.env.BASE_URL;
const { login, testAccounts } = JSON.parse(readFileSync(new URL('${up}honeytrap.json', import.meta.url), 'utf8'));

async function signIn({ email, password }) {
  const response = await fetch(base + login.path, {
    method: login.method,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  return response.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
}
`;

/** Source code for an address, with the visitor's value in the right place. */
export function requestCode({ endpoint, input, params = {}, body = {} }) {
  const path = endpoint.path.replace(/:(\w+)/g, (_, name) => (input?.from === 'path' && input.name === name ? '${encodeURIComponent(value)}' : encodeURIComponent(params[name] ?? 'test')));
  const query = input?.from === 'query' ? `?${input.name}=\${encodeURIComponent(value)}` : '';
  const sent = input?.from === 'body' ? `{ ...${JSON.stringify(body)}, ${input.name}: value }` : JSON.stringify(body);
  const hasBody = endpoint.method !== 'GET' && endpoint.method !== 'DELETE';
  return `fetch(\`\${base}${path}${query}\`, { method: '${endpoint.method}', headers: { cookie${hasBody ? ", 'content-type': 'application/json'" : ''} }${hasBody ? `, body: JSON.stringify(${sent})` : ''} })`;
}
