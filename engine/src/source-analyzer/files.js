import { posix } from 'node:path';
import { clientInput } from './dynamic-sql.js';
import { exits } from './ownership.js';
import { isFunction, walk } from './project.js';

const READERS = new Set(['sendFile', 'download', 'readFile', 'readFileSync', 'createReadStream']);
const line = (node) => node?.loc?.start.line ?? 0;
const nameOf = (callee) => callee?.property?.name ?? callee?.name;

/** A folder written in code, as a path inside the project, or null if it cannot be told without running it. */
function folder(analyzer, file, node, env, depth = 0) {
  if (!node || depth > 10) return null;
  const { project } = analyzer;
  const go = (n, f = file, e = env) => folder(analyzer, f, n, e, depth + 1);
  const here = posix.dirname(file.path);
  const text = project.staticString(file, node);
  if (text !== null) return text.startsWith('/') ? null : posix.normalize(text);
  if (node.type === 'Identifier') {
    if (node.name === '__dirname') return here;
    const slot = env?.vars.get(node.name);
    if (slot?.node && slot.node !== node) return go(slot.node, slot.env.file, slot.env);
    const found = project.resolve(file, node.name);
    return found?.node && !isFunction(found.node) ? go(found.node, found.file, null) : null;
  }
  const source = project.text(file, node);
  if (/^import\.meta\.dirname$/.test(source)) return here;
  if (node.type !== 'CallExpression' && node.type !== 'NewExpression') return null;
  const name = nameOf(node.callee);
  if (name === 'cwd') return '.';
  if (name === 'URL' && /import\.meta\.url/.test(source)) {
    const target = project.staticString(file, node.arguments[0]);
    return target === null ? null : posix.normalize(posix.join(here, target));
  }
  if (name === 'fileURLToPath') return /^\w+\(import\.meta\.url\)$/.test(source) ? file.path : go(node.arguments[0]);
  if (name === 'dirname') {
    const inner = go(node.arguments[0]);
    return inner === null ? null : posix.dirname(inner);
  }
  if (name === 'join' || name === 'resolve') {
    const parts = node.arguments.map((a) => go(a));
    return parts.includes(null) ? null : posix.normalize(posix.join(...parts));
  }
  return null;
}

/** Breaks a path into its parts in order, whether it is joined, added or written as a template. */
function partsOf(node) {
  if (node.type === 'CallExpression' && ['join', 'resolve', 'normalize'].includes(nameOf(node.callee))) return node.arguments;
  if (node.type === 'BinaryExpression' && node.operator === '+') return [...partsOf(node.left), ...partsOf(node.right)];
  if (node.type === 'TemplateLiteral') return node.quasis.flatMap((q, i) => [...(q.value.cooked ? [q] : []), ...(node.expressions[i] ? [node.expressions[i]] : [])]);
  return [node];
}

/**
 * A check before `call` that looks at the visitor's text and leaves when it is not acceptable.
 * Whether it is strict enough is for the attack to show.
 */
export function checkedBefore(analyzer, env, call, input, accepts) {
  if (!env.fn) return null;
  let found = null;
  walk(env.fn.body, (node) => {
    if (found || (isFunction(node) && node !== env.fn)) return false;
    if (node.type !== 'IfStatement' || node.start > call.start || !exits(node.consequent)) return;
    let looks = false;
    walk(node.test, (n) => {
      if (n.type !== 'CallExpression' || !accepts.includes(nameOf(n.callee))) return;
      const subjects = [n.callee.object, ...n.arguments].filter(Boolean);
      if (subjects.some((s) => clientInput(analyzer, s, env)?.name === input.name)) looks = true;
    });
    if (looks) found = { file: env.file.path, line: line(node), code: analyzer.project.text(env.file, node.test) };
  });
  return found;
}

/** Finds files a route reads by a name the visitor sends, and what keeps the name inside its folder. */
export function inspectFiles(analyzer, route) {
  const places = [];
  const checks = [];
  let reads = 0;
  analyzer.reachableCalls(route.handler, analyzer.environment(route.handler), (call, env) => {
    if (!READERS.has(nameOf(call.callee))) return;
    let [argument] = call.arguments;
    let holder = env;
    while (argument?.type === 'Identifier' && holder.vars.get(argument.name)?.node && holder.vars.get(argument.name).node !== argument) {
      const slot = holder.vars.get(argument.name);
      [argument, holder] = [slot.node, slot.env];
    }
    if (!argument) return;
    const parts = partsOf(argument);
    const index = parts.findIndex((p) => p.type !== 'TemplateElement' && clientInput(analyzer, p, holder));
    if (index < 0) return;
    reads++;
    const part = parts[index];
    const input = clientInput(analyzer, part, holder);
    const before = parts.slice(0, index).map((p) => (p.type === 'TemplateElement' ? p.value.cooked.replace(/^\//, './') : folder(analyzer, holder.file, p, holder)));
    const options = call.arguments.slice(1).find((a) => a.type === 'ObjectExpression');
    const root = options?.properties.find((p) => p.key?.name === 'root');
    const base = root ? folder(analyzer, env.file, root.value, env) : before.length && !before.includes(null) ? posix.normalize(posix.join(...before)) : null;
    const suffix = parts.slice(index + 1).map((p) => (p.type === 'TemplateElement' ? p.value.cooked : (analyzer.project.staticString(holder.file, p) ?? ''))).join('');
    const place = { file: holder.file, fn: holder.fn, line: line(call), part, input, folder: base, suffix, code: analyzer.project.text(env.file, call), argument, before: parts.slice(0, index), holder, env, call };
    const named = part.type === 'CallExpression' && nameOf(part.callee) === 'basename';
    const check = named
      ? { file: holder.file.path, line: line(part), code: analyzer.project.text(holder.file, part) }
      : root && ['sendFile', 'download'].includes(nameOf(call.callee))
        ? { file: env.file.path, line: line(root), code: analyzer.project.text(env.file, root) }
        : checkedBefore(analyzer, env, call, input, ['startsWith', 'includes', 'test', 'has', 'isAbsolute', 'relative', 'match']);
    if (check) checks.push(check);
    places.push({ ...place, safe: Boolean(check) });
  });
  const open = places.filter((p) => !p.safe);
  return { state: open.length ? 'absent' : reads ? 'enforced' : 'none', places, open, checks };
}
