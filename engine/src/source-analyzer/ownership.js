import { isFunction, walk } from './project.js';

const PRIVILEGED = /admin|staff|manager|support|super|moderator|root/i;
const IDENTITY = /^(_?id|sub|uid|user_?id|account_?id|customer_?id|email|username)$/i;
const OWNER = /user|owner|account|customer|author|creator|created_?by|member|client/i;
const CLIENT = new Set(['path', 'query', 'body']);
const line = (node) => node?.loc?.start.line ?? 0;
const NOTHING = { T: false, F: false, own: false };

/** Queries behind a value, following lookups that start from another record. */
export function sourcesOf(shape, depth = 0) {
  if (!shape || depth > 6) return [];
  const behind = (query) => [query, ...query.filters.flatMap((f) => (f.param?.from === 'row' ? sourcesOf(f.param.row, depth + 1) : []))];
  if (shape.type === 'row' || shape.type === 'rows') return behind(shape.query);
  if (shape.type === 'object') return Object.values(shape.props).flatMap((s) => sourcesOf(s, depth + 1));
  if (shape.type === 'value' && shape.binding.from === 'row') return sourcesOf(shape.binding.row, depth + 1);
  return [];
}

const byClient = (query) => query.filters.some((f) => CLIENT.has(f.param?.from));
const scoped = (query) => query.filters.some((f) => f.param?.from === 'principal') && !/\bOR\b/i.test(query.sql);

/** Whether a statement always leaves the function. */
export function exits(node) {
  if (!node) return false;
  if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') return true;
  if (node.type === 'BlockStatement') return node.body.some(exits);
  return node.type === 'IfStatement' && exits(node.consequent) && exits(node.alternate);
}

/**
 * Follows the branches of a route and asks one question at every place where a
 * record leaves or changes: can someone who does not own it get here?
 *
 * `enforced` means no such path was found, `absent` means there is one, and
 * `unclear` means the code could not be followed far enough to say either.
 *
 * With `privilegeOnly` the question is asked about roles alone: being the owner
 * does not help, and every successful answer counts, not only records.
 */
export function inspectOwnership(analyzer, route, { privilegeOnly = false } = {}) {
  const { project, models, principal, principalTable } = analyzer;
  const account = models.find((m) => m.table === principalTable);
  const compared = new Map();
  let resourceQuery = null;

  // ---- What a value stands for

  const isIdentity = (v) => {
    if (privilegeOnly) return false;
    if (v.type === 'principal') return !['row', 'object'].includes(principal?.shape.type);
    if (v.type !== 'value' || v.binding.from !== 'principal') return false;
    if (principal?.shape.type !== 'row') return IDENTITY.test(v.binding.field);
    const column = principal.shape.query.columns.find((c) => c.name === v.binding.field)?.column;
    return column === account?.primaryKey || models.some((m) => m.owner && m.columns.find((c) => c.name === m.owner.column)?.references?.column === column);
  };
  const isOwner = (v) => {
    if (v.type !== 'value') return false;
    if (v.binding.from === 'row') {
      const column = v.binding.row.query?.columns.find((c) => c.name === v.binding.field);
      const model = models.find((m) => m.table === column?.table);
      if (model?.owner) return column.column === model.owner.column;
      return model && model === account ? column.column === model.primaryKey : OWNER.test(v.binding.field);
    }
    // The identifier in the address counts only when it is the account itself, not a record next to it.
    if (v.binding.from !== 'path') return false;
    const query = resourceQuery ?? analyzer.lookupOf(route);
    if (!query) return OWNER.test(v.binding.name);
    return query.filters.some((f) => {
      const model = models.find((m) => m.table === f.table);
      return f.param?.from === 'path' && f.param.name === v.binding.name && f.column === (model === account ? model?.primaryKey : model?.owner?.column);
    });
  };
  const literal = (v) => (v.type === 'value' && v.binding.from === 'literal' ? v.binding.value : undefined);
  const isPrivilege = (a, b) => a.type === 'value' && a.binding.from === 'principal' && !isIdentity(a) && PRIVILEGED.test(String(literal(b) ?? ''));
  const isNothing = (node, v) => node.type === 'NullLiteral' || (node.type === 'Identifier' && node.name === 'undefined') || literal(v) === null;

  // ---- What a condition proves
  // T: the visitor is allowed if it is true. F: allowed if it is false. own: accounts or roles were compared.

  /** The fixed texts of a list, written in place, in a constant or handed over as arguments. */
  const listed = (node, env) => {
    if (node.type === 'ArrayExpression') return node.elements.map((e) => project.staticString(env.file, e));
    if (node.type !== 'Identifier') return null;
    const slot = env.vars.get(node.name);
    if (slot?.value?.type === 'list') return slot.value.items.map((i) => (i.node ? project.staticString(i.env.file, i.node) : null));
    const found = slot?.node ? { file: slot.env.file, node: slot.node } : project.resolve(env.file, node.name);
    return found?.node?.type === 'ArrayExpression' ? found.node.elements.map((e) => project.staticString(found.file, e)) : null;
  };

  const truth = (node, env, depth = 0) => {
    if (!node || depth > 12) return NOTHING;
    const go = (n, e = env) => truth(n, e, depth + 1);
    const value = (n) => analyzer.evaluate(n, env);
    const same = (left, right, negative) => {
      const [a, b] = [value(left), value(right)];
      const own = (isIdentity(a) && isOwner(b)) || (isIdentity(b) && isOwner(a)) || isPrivilege(a, b) || isPrivilege(b, a);
      // A record that does not exist belongs to nobody, so nothing can leak.
      const missing = (a.type === 'row' && isNothing(right, b)) || (b.type === 'row' && isNothing(left, a));
      return own || missing ? { T: !negative, F: negative, own } : NOTHING;
    };
    switch (node.type) {
      case 'AwaitExpression':
        return go(node.argument);
      case 'TSAsExpression':
      case 'TSNonNullExpression':
      case 'ParenthesizedExpression':
        return go(node.expression);
      case 'BooleanLiteral':
        return { T: !node.value, F: node.value, own: false };
      case 'UnaryExpression': {
        if (node.operator !== '!') return NOTHING;
        const inner = go(node.argument);
        return { T: inner.F, F: inner.T, own: inner.own };
      }
      case 'LogicalExpression': {
        const [a, b] = [go(node.left), go(node.right)];
        const own = a.own || b.own;
        if (node.operator === '&&') return { T: a.T || b.T, F: a.F && b.F, own };
        if (node.operator === '||') return { T: a.T && b.T, F: a.F || b.F, own };
        return NOTHING;
      }
      case 'BinaryExpression':
        return ['===', '==', '!==', '!='].includes(node.operator) ? same(node.left, node.right, node.operator[0] === '!') : NOTHING;
      case 'Identifier': {
        const slot = env.vars.get(node.name);
        if (!slot) return NOTHING;
        if (value(node).type === 'row') return { T: false, F: true, own: false };
        return slot.node && slot.node !== node ? go(slot.node, slot.env) : NOTHING;
      }
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        const v = value(node);
        const privileged = v.type === 'value' && v.binding.from === 'principal' && /^(is|can)?_?(admin|staff|superuser)/i.test(v.binding.field ?? '');
        return privileged ? { T: true, F: false, own: true } : NOTHING;
      }
      case 'OptionalCallExpression':
      case 'CallExpression': {
        const { callee } = node;
        if (callee.type === 'Identifier' && callee.name === 'Boolean') return go(node.arguments[0]);
        const method = callee.property?.name;
        if (method === 'equals' && node.arguments.length === 1) return same(callee.object, node.arguments[0], false);
        const list = method === 'includes' && node.arguments.length === 1 ? listed(callee.object, env) : null;
        if (list) {
          const roles = list;
          const who = value(node.arguments[0]);
          const trusted = roles.length > 0 && roles.every((r) => r !== null && PRIVILEGED.test(r));
          return trusted && who.type === 'value' && who.binding.from === 'principal' ? { T: true, F: false, own: true } : NOTHING;
        }
        const called = analyzer.called(node, env);
        if (!called) return NOTHING;
        const { body } = called.node;
        if (body.type !== 'BlockStatement') return go(body, called.env);
        const answers = [];
        const returned = (argument, safe) => answers.push(safe ? { T: true, F: true, own: true } : truth(argument, called.env, depth + 1));
        scan(body, false, called.env, { returned }, depth + 1);
        if (!answers.length) return NOTHING;
        return { T: answers.every((a) => a.T), F: exits(body) && answers.every((a) => a.F), own: answers.some((a) => a.own) };
      }
      default:
        return NOTHING;
    }
  };

  const test = (node, env) => {
    const known = truth(node, env);
    if (known.own && (known.T || known.F)) compared.set(`${env.file.path}:${node.start}`, { file: env.file.path, line: line(node), code: project.text(env.file, node) });
    return known;
  };

  /** Visits code in order. Returns whether everything after it can be reached only by someone who is allowed. */
  const scan = (node, safe, env, on, depth = 0) => {
    if (!node || typeof node.type !== 'string' || depth > 80) return safe;
    const go = (n, s) => scan(n, s, env, on, depth + 1);
    switch (node.type) {
      case 'BlockStatement':
        return node.body.reduce((now, statement) => go(statement, now), safe);
      case 'IfStatement': {
        go(node.test, safe);
        const known = test(node.test, env);
        const yes = go(node.consequent, safe || known.T) || exits(node.consequent);
        const no = node.alternate ? go(node.alternate, safe || known.F) || exits(node.alternate) : safe || known.F;
        return yes && no;
      }
      case 'ConditionalExpression': {
        const known = test(node.test, env);
        go(node.consequent, safe || known.T);
        go(node.alternate, safe || known.F);
        return safe;
      }
      case 'LogicalExpression': {
        const known = test(node.left, env);
        go(node.left, safe);
        go(node.right, safe || (node.operator === '&&' ? known.T : node.operator === '||' ? known.F : false));
        return safe;
      }
      case 'TryStatement': {
        const inside = go(node.block, safe);
        const caught = node.handler ? go(node.handler.body, safe) || exits(node.handler.body) : true;
        return (node.finalizer ? go(node.finalizer, safe) : safe) || (inside && caught);
      }
      case 'ReturnStatement':
        go(node.argument, safe);
        on.returned?.(node.argument, safe);
        return safe;
      default: {
        if (isFunction(node) || node.type.startsWith('Class')) return safe;
        let now = safe;
        for (const key of Object.keys(node)) {
          if (key === 'loc' || key.endsWith('Comments')) continue;
          for (const child of [node[key]].flat()) if (child && typeof child.type === 'string') now = go(child, now) || now;
        }
        if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
          on.call?.(node, now, env);
          const called = (env.depth ?? 0) < 4 ? analyzer.called(node, env) : null;
          if (called?.node.body.type === 'BlockStatement') {
            // A helper that throws for strangers protects everything after it, and one that answers is an answer.
            const ends = [];
            called.env.depth = (env.depth ?? 0) + 1;
            const end = scan(called.node.body, now, called.env, { ...on, returned: (_, s) => ends.push(s) }, depth + 1);
            now ||= ends.every(Boolean) && (end || (ends.length > 0 && exits(called.node.body)));
          } else if (called) {
            called.env.depth = (env.depth ?? 0) + 1;
            scan(called.node.body, now, called.env, { call: on.call }, depth + 1);
          }
        }
        // A loop body may never run, so what it proves does not hold afterwards.
        return /^(For|While|DoWhile|Switch)/.test(node.type) ? safe : now;
      }
    }
  };

  // ---- Where a record leaves or changes

  const exposed = [];
  const changes = [];
  const call = (node, safe, env) => {
    const name = node.callee.property?.name;
    if (privilegeOnly) {
      const status = name === 'sendStatus' ? (node.arguments[0]?.value ?? 200) : analyzer.statusOf(node);
      if (['json', 'send', 'render', 'end', 'sendFile', 'download', 'sendStatus'].includes(name) && status < 300) exposed.push({ safe, line: line(node) });
    } else if (['json', 'send', 'render', 'end'].includes(name)) {
      if (analyzer.statusOf(node) >= 300) return;
      const queries = node.arguments.flatMap((a) => sourcesOf(analyzer.evaluate(a, env)));
      const reachable = queries.filter((q) => byClient(q) && !scoped(q));
      if (reachable.length) {
        resourceQuery ??= reachable.find((q) => q.filters.some((f) => f.param?.from === 'path')) ?? reachable[0];
        exposed.push({ safe, line: line(node) });
      } else if (queries.some(scoped)) exposed.push({ safe: true, line: line(node) });
    } else if (name === 'run') {
      const { statement } = analyzer.databaseCall(node, env) ?? {};
      if (!['update', 'delete'].includes(statement?.kind) || !statement.params.some((p) => p.from === 'path')) return;
      if (!models.some((m) => m.table === statement.table && (m.owner || m === account))) return;
      changes.push({ safe: safe || statement.params.some((p) => p.from === 'principal'), line: line(node) });
    }
  };

  let guarded = false;
  for (const middleware of route.middleware) {
    const { env, node } = analyzer.enter(middleware);
    const next = node.params[2]?.name;
    const passes = [];
    scan(node.body, false, env, { call: (c, safe) => c.callee.type === 'Identifier' && c.callee.name === next && !c.arguments.length && passes.push(safe) });
    guarded ||= passes.length > 0 && passes.every(Boolean);
  }
  const { env, node } = analyzer.enter(route.handler);
  scan(node.body, guarded, env, { call });

  resourceQuery ??= analyzer.lookupOf(route);
  const places = [...exposed, ...changes];
  const enforced = places.length > 0 && places.every((p) => p.safe);
  const state = enforced ? 'enforced' : places.length && !route.unresolved?.length ? 'absent' : 'unclear';
  const found = [...compared.values()];
  return { state, enforced, checks: enforced ? found : [], ineffective: enforced ? [] : found, changesRecord: changes.length > 0, resourceQuery, sinks: places.length };
}

/** Statement lists inside one function, without those of functions nested in it. */
export function blocksOf(root) {
  const blocks = [];
  walk(root, (node) => {
    if (node !== root && isFunction(node)) return false;
    if (node.type === 'BlockStatement') blocks.push(node.body);
  });
  return blocks;
}
