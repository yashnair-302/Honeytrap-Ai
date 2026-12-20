import { readDynamicSql } from './dynamic-sql.js';
import { inspectFiles } from './files.js';
import { inspectOwnership } from './ownership.js';
import { isFunction, walk } from './project.js';
import { parseMutation, parseSchema, parseSelect } from './sql.js';

const METHODS = new Set(['get', 'post', 'put', 'patch', 'delete']);
const DIRECT_SQL = new Set(['query', 'execute', 'raw', 'exec', 'all', 'get', 'run', 'each', 'unsafe', '$queryRawUnsafe', '$executeRawUnsafe']);
const QUERYING = new Set(['query', 'execute', 'raw', 'unsafe', '$queryRawUnsafe', '$executeRawUnsafe']);
const SQL_TEXT = /\b(SELECT\b[\s\S]*\bFROM|INSERT\s+INTO|UPDATE\b[\s\S]*\bSET|DELETE\s+FROM)\b/i;
const DATABASE_OBJECT = /sequelize|knex|prisma|\bdb\b|database|pool|conn|client|sql|mysql|pg\b|sqlite/i;
const unknown = (code) => ({ type: 'unknown', code: code.slice(0, 120) });
const line = (node) => node?.loc?.start.line ?? 0;
/** The function a factory returns, as in `function make() { return (req, res) => ... }`. */
const returnedFunction = (fn) => {
  const { body } = fn;
  const returned = body.type === 'BlockStatement' ? body.body.find((s) => s.type === 'ReturnStatement')?.argument : body;
  return isFunction(returned) ? returned : null;
};
const own = (root, visit) =>
  walk(root, (node) => {
    if (node !== root && isFunction(node)) return false;
    visit(node);
  });

/** Discovers Express routes and traces each handler to the SQL behind it. */
export class BackendAnalyzer {
  project;
  models;
  routes = [];
  unsupported = [];
  principal = null;
  cookie = null;
  /** Calls whose SQL text is put together from values, by call. The entry belongs to the last reading. */
  dynamicSql = new Map();

  constructor(project) {
    this.project = project;
    this.models = [...project.assets].filter(([path]) => path.endsWith('.sql')).flatMap(([path, sql]) => parseSchema(sql, path));
    for (const file of project.files.values()) {
      walk(file.ast, (node) => {
        const sql = node.type === 'StringLiteral' ? node.value : node.type === 'TemplateLiteral' ? node.quasis[0].value.cooked : '';
        if (/^\s*CREATE\s+TABLE/i.test(sql)) this.models.push(...parseSchema(this.project.staticString(file, node) ?? '', file.path));
      });
    }
    this.discoverRoutes();
    this.discoverPrincipal();
    this.markOwners();
    this.detectIdFormats();
  }

  // ---- Route discovery ----------------------------------------------------

  routerKind(file, name) {
    const init = file.declarations.get(name);
    if (init?.type !== 'CallExpression') return null;
    const callee = init.callee;
    if (callee.type === 'MemberExpression' && this.project.text(file, callee.object).match(/^require\(['"]express['"]\)$/)) return 'router';
    const local =
      callee.type === 'Identifier' ? callee.name : callee.type === 'MemberExpression' && callee.object.type === 'Identifier' ? callee.object.name : '';
    if (file.imports.get(local)?.source !== 'express') return null;
    return callee.type === 'MemberExpression' ? 'router' : file.imports.get(local).imported === 'default' ? 'app' : 'router';
  }

  discoverRoutes() {
    for (const file of this.project.files.values()) {
      for (const name of file.declarations.keys()) if (this.routerKind(file, name) === 'app') this.walkRouter(file, name, '', []);
    }
  }

  walkRouter(file, name, prefix, inherited, depth = 0) {
    if (depth > 6) return;
    // Middleware applies to what comes after it, and only below its own path.
    const active = [...inherited];
    const applying = (path) => active.filter(({ below }) => path === below || path.startsWith(below.endsWith('/') ? below : `${below}/`)).map((a) => a.middleware);
    const addRoute = (method, pathNode, node, handlers) => {
      const path = this.project.staticString(file, pathNode);
      if (path === null) return this.skip('Dynamic route path', file, node, 'The path is not a constant string');
      const list = handlers.flatMap((h) => (h.type === 'ArrayExpression' ? h.elements : [h]));
      const handler = this.toHandler(file, list.at(-1));
      if (!handler) return this.skip('Route handler', file, node, 'The handler could not be resolved');
      const before = list.slice(0, -1);
      const middleware = before.map((a) => this.toMiddleware(file, a));
      const full = prefix + (path === '/' ? '' : path) || '/';
      // Patterns such as * or (\\d+), and characters such as dots, cannot be copied into a decoy. The rest still can.
      if (!/^\/[\w\-/:]*$/.test(full)) return this.skip('Route path', file, node, `${full} uses characters a decoy cannot copy`);
      this.routes.push({
        method: method.toUpperCase(),
        path: full,
        file,
        line: line(node),
        handler,
        call: node,
        handlerNode: list.at(-1),
        middleware: [...applying(full), ...middleware.filter(Boolean)],
        unresolved: before.filter((_, i) => !middleware[i]).map((a) => this.project.text(file, a)),
      });
    };
    for (const statement of file.ast.body)
      own(statement, (node) => {
        if (node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression') return;
        const method = node.callee.property.name;
        // app.get(...).get(...) and router.route('/path').get(...).post(...) are written as chains.
        let target = node.callee.object;
        let chained = null;
        const forAll = [];
        while (target.type === 'CallExpression' && target.callee.type === 'MemberExpression') {
          if (target.callee.property.name === 'route') chained = target;
          if (target.callee.property.name === 'all') forAll.unshift(...target.arguments);
          target = target.callee.object;
        }
        if (target.name !== name) return;
        if (METHODS.has(method) && chained) {
          if (node.arguments.length) addRoute(method, chained.arguments[0], node, [...forAll, ...node.arguments]);
        } else if (METHODS.has(method) && node.arguments.length >= 2) {
          addRoute(method, node.arguments[0], node, node.arguments.slice(1));
        } else if (method === 'all' && !chained) {
          // app.all('/path', check) runs before the routes with that path.
          const path = this.project.staticString(file, node.arguments[0]);
          const usable = node.arguments.slice(1).map((a) => this.toMiddleware(file, a));
          if (path !== null) active.push(...usable.filter(Boolean).map((m) => ({ below: prefix + (path === '/' ? '' : path), middleware: m })));
        } else if (method === 'use') {
          const path = this.project.staticString(file, node.arguments[0]);
          const below = prefix + (path === '/' ? '' : (path ?? ''));
          const middleware = [];
          for (const argument of (path === null ? node.arguments : node.arguments.slice(1)).flatMap((a) => (a.type === 'ArrayExpression' ? a.elements : [a]))) {
            const found = this.project.locate(file, argument);
            const routerName = found && [...found.file.declarations].find(([, init]) => init === found.node)?.[0];
            if (routerName && this.routerKind(found.file, routerName) === 'router') {
              this.walkRouter(found.file, routerName, below, [...active, ...middleware], depth + 1);
              continue;
            }
            const usable = this.toMiddleware(file, argument);
            if (usable) middleware.push({ below, middleware: usable });
          }
          active.push(...middleware);
        }
      });
  }

  /** The function behind a route argument, also when it is an object's member or wrapped in another call. */
  toHandler(file, node, factories = true) {
    if (!node) return null;
    const named = (found) => ({ file: found.file, node: found.node, name: found.name ?? found.node.id?.name ?? `anonymous handler (line ${line(found.node)})` });
    if (isFunction(node)) return named({ file, node });
    const found = this.project.locate(file, node);
    if (isFunction(found?.node)) return named(found);
    const call = node.type === 'CallExpression' ? { file, node } : found?.node.type === 'CallExpression' ? found : null;
    // asyncHandler(handler) and catchAsync(handler) wrap the function that answers.
    for (const argument of call?.node.arguments ?? []) {
      const inner = this.toHandler(call.file, argument, factories);
      if (inner && (inner.node.params.length >= 2 || inner.factory)) return inner;
    }
    // makeHandler() builds it: the function the factory returns is the one that answers.
    const factory = factories && call && (isFunction(call.node.callee) ? { file: call.file, node: call.node.callee } : this.project.locate(call.file, call.node.callee));
    const answering = isFunction(factory?.node) ? returnedFunction(factory.node) : null;
    if (answering && answering.params.length >= 2)
      return { ...named(factory), node: answering, factory: factory.node, made: { file: call.file, nodes: call.node.arguments } };
    return null;
  }

  toMiddleware(file, node) {
    const call = node.type === 'CallExpression' ? node : null;
    // requireRole('admin') is read as the factory with its arguments, so the role stays known.
    const handler = this.toHandler(file, node, false) ?? (call && this.toHandler(file, call.callee, false));
    if (!handler) return null;
    const made = call && handler.node.params.length < 3 ? call.arguments : [];
    const args = made.map((a) => this.project.staticString(file, a)).filter((a) => a !== null);
    const statuses = this.responses(handler, true).map((r) => r.status);
    const kind = statuses.includes(401) ? 'authentication' : statuses.includes(403) ? 'authorization' : 'other';
    return {
      ...handler,
      args,
      made: { file, nodes: made },
      kind,
      // requireRole('admin') names the role in the call, requireAdmin in its own text.
      role:
        kind === 'authorization' && /role|admin/i.test(handler.name + this.project.text(handler.file, handler.node))
          ? (args[0] ?? this.project.text(handler.file, handler.node).match(/['"](\w*admin\w*)['"]/i)?.[1] ?? null)
          : null,
    };
  }

  /** The function that really handles requests, with its variables. For requireRole('admin') that is the one it returns. */
  enter(handler) {
    const { body } = handler.node;
    const returned = body.type === 'BlockStatement' ? body.body.find((s) => s.type === 'ReturnStatement')?.argument : body;
    if (!isFunction(returned)) return { node: handler.node, env: this.environment(handler) };
    const outside = { file: handler.made?.file ?? handler.file, vars: new Map(), req: null, res: null };
    const outer = this.environment(
      handler,
      (handler.made?.nodes ?? []).map((node) => ({ node, env: outside })),
    );
    const env = this.environment({ file: handler.file, node: returned });
    for (const [name, slot] of outer.vars) if (!env.vars.has(name)) env.vars.set(name, slot);
    return { node: returned, env };
  }

  skip(feature, file, node, detail) {
    if (!this.unsupported.some((u) => u.feature === feature && u.file === file.path && u.line === line(node)))
      this.unsupported.push({ feature, file: file.path, line: line(node), detail });
  }

  // ---- Data-flow evaluation -------------------------------------------------

  environment(handler, args) {
    const env = { file: handler.file, fn: handler.node, vars: new Map(), req: null, res: null };
    handler.node.params.forEach((param, index) => {
      // (...roles) collects the rest of the arguments.
      if (args && param.type === 'RestElement') env.vars.set(param.argument.name, { value: { type: 'list', items: args.slice(index) } });
      else if (args) this.bind(param, args[index] ?? { value: unknown('missing argument') }, env);
      else if (index === 0) env.req = param.name;
      else if (index === 1) env.res = param.name;
    });
    own(handler.node.body, (node) => {
      if (node.type === 'VariableDeclarator' && node.init) this.bind(node.id, { node: node.init, env }, env);
      // let order; order = await find(...)
      if (node.type === 'AssignmentExpression' && node.operator === '=' && node.left.type === 'Identifier') {
        const earlier = env.vars.get(node.left.name);
        if (!earlier || earlier.node?.type === 'NullLiteral') env.vars.set(node.left.name, { node: node.right, env });
      }
    });
    return env;
  }

  bind(pattern, slot, env) {
    if (pattern.type === 'Identifier') env.vars.set(pattern.name, slot);
    else if (pattern.type === 'ObjectPattern') {
      const value = 'value' in slot ? slot.value : this.evaluate(slot.node, slot.env);
      for (const property of pattern.properties) {
        if (property.type !== 'ObjectProperty') continue;
        const target = property.value.type === 'AssignmentPattern' ? property.value.left : property.value;
        if (target.type === 'Identifier') env.vars.set(target.name, { value: this.member(value, property.key.name ?? property.key.value) });
      }
    }
  }

  member(value, field) {
    if (value.type === 'request') return { type: 'value', binding: { from: value.part, name: field } };
    if (value.type === 'object') return value.props[field] ?? unknown(field);
    if (value.type === 'row') return { type: 'value', binding: { from: 'row', row: value, field } };
    if (value.type === 'principal') return { type: 'value', binding: { from: 'principal', field } };
    return unknown(field);
  }

  evaluate(node, env, depth = 0) {
    if (!node || depth > 14) return unknown('too deep');
    const next = (n, e = env) => this.evaluate(n, e, depth + 1);
    switch (node.type) {
      case 'AwaitExpression':
        return next(node.argument);
      case 'TSAsExpression':
      case 'TSNonNullExpression':
        return next(node.expression);
      case 'StringLiteral':
      case 'NumericLiteral':
      case 'BooleanLiteral':
        return { type: 'value', binding: { from: 'literal', value: node.value } };
      case 'NullLiteral':
        return { type: 'value', binding: { from: 'literal', value: null } };
      case 'TemplateLiteral':
      case 'BinaryExpression': {
        // `%${text}%` and '%' + text + '%' are still that text, with something around it.
        const fixed = this.project.staticString(env.file, node);
        if (fixed !== null) return { type: 'value', binding: { from: 'literal', value: fixed } };
        const around = (value, before, after) => {
          if (value.type !== 'value' || ['literal', 'unknown'].includes(value.binding.from)) return unknown(this.project.text(env.file, node));
          const [first, last] = value.binding.wrap ?? ['', ''];
          const wrap = [before + first, last + after];
          return { type: 'value', binding: wrap.join('') ? { ...value.binding, wrap } : value.binding };
        };
        if (node.type === 'TemplateLiteral' && node.expressions.length === 1) return around(next(node.expressions[0]), node.quasis[0].value.cooked, node.quasis[1].value.cooked);
        if (node.operator === '+') {
          const [left, right] = [this.project.staticString(env.file, node.left), this.project.staticString(env.file, node.right)];
          if (left !== null) return around(next(node.right), left, '');
          if (right !== null) return around(next(node.left), '', right);
        }
        return unknown(this.project.text(env.file, node));
      }
      case 'LogicalExpression':
        return next(node.operator === '&&' ? node.right : node.left);
      case 'Identifier': {
        const slot = env.vars.get(node.name);
        if (slot) return 'value' in slot ? slot.value : next(slot.node, slot.env);
        const text = this.project.staticString(env.file, node);
        return text === null ? unknown(node.name) : { type: 'value', binding: { from: 'literal', value: text } };
      }
      case 'ConditionalExpression': {
        const test = next(node.test);
        if (test.type === 'value' && test.binding.from === 'body' && node.consequent.value === 1 && node.alternate.value === 0) {
          return { type: 'value', binding: { ...test.binding, as: 'flag' } };
        }
        return next(node.consequent);
      }
      case 'ObjectExpression': {
        const props = {};
        for (const property of node.properties) {
          if (property.type === 'SpreadElement') {
            const spread = next(property.argument);
            if (spread.type === 'object') Object.assign(props, spread.props);
            else if (spread.type === 'row')
              for (const c of spread.query.columns) props[c.name] = { type: 'value', binding: { from: 'row', row: spread, field: c.name } };
            else this.skip('Spread in response', env.file, property, this.project.text(env.file, property));
          } else if (property.type === 'ObjectProperty') {
            const value = next(property.value);
            props[property.key.name ?? property.key.value] = value.type === 'request' ? unknown('request') : value;
          }
        }
        return { type: 'object', props };
      }
      case 'OptionalMemberExpression':
      case 'MemberExpression': {
        // rows[0] is one of the rows.
        if (node.computed && node.property.type === 'NumericLiteral') {
          const list = next(node.object);
          if (list.type === 'rows') return { type: 'row', query: list.query };
        }
        const field = node.computed ? this.project.staticString(env.file, node.property) : node.property.name;
        if (!field) return unknown(this.project.text(env.file, node));
        if (node.object.type === 'Identifier' && node.object.name === env.req) {
          if (field === 'params') return { type: 'request', part: 'path' };
          if (field === 'body' || field === 'query') return { type: 'request', part: field };
          if (!this.principal || field === this.principal.property) return { type: 'principal' };
        }
        return this.member(next(node.object), field);
      }
      case 'OptionalCallExpression':
      case 'CallExpression':
        return this.evaluateCall(node, env, depth);
      default:
        return unknown(this.project.text(env.file, node));
    }
  }

  evaluateCall(node, env, depth) {
    const callee = node.callee;
    const query = this.databaseCall(node, env, depth);
    if (query && 'columns' in query.statement) return { type: query.method === 'all' ? 'rows' : 'row', query: query.statement };
    if (callee.type === 'MemberExpression' && ['trim', 'toLowerCase', 'toUpperCase', 'toString'].includes(callee.property.name))
      return this.evaluate(callee.object, env, depth + 1);
    if (callee.type === 'MemberExpression' && ['find', 'filter', 'at'].includes(callee.property.name)) {
      const list = this.evaluate(callee.object, env, depth + 1);
      if (list.type === 'rows') return callee.property.name === 'filter' ? list : { type: 'row', query: list.query };
    }
    const called = this.called(node, env);
    if (callee.type === 'Identifier' || called) {
      if (['String', 'Number', 'parseInt'].includes(callee.name)) return this.evaluate(node.arguments[0], env, depth + 1);
      if (called) {
        const { env: inner, ...found } = called;
        if (found.node.body.type !== 'BlockStatement') return this.evaluate(found.node.body, inner, depth + 1);
        let result = null;
        own(found.node.body, (n) => {
          if (n.type === 'ReturnStatement' && n.argument) result = n.argument;
        });
        if (result) return this.evaluate(result, inner, depth + 1);
      }
    }
    return unknown(this.project.text(env.file, node));
  }

  /** The project's own function behind a call, with its variables bound to these arguments. */
  called(node, env) {
    const { callee } = node;
    if (callee.type !== 'Identifier' && callee.type !== 'MemberExpression') return null;
    const local = env.vars.get(callee.type === 'Identifier' ? callee.name : callee.object.name);
    const found = local ? (isFunction(local.node) && callee.type === 'Identifier' ? { file: local.env.file, node: local.node } : null) : this.project.locate(env.file, callee);
    if (!isFunction(found?.node)) return null;
    const inner = this.environment(
      found,
      node.arguments.map((a) => ({ node: a, env })),
    );
    // A function written inside the handler also sees the handler's variables.
    if (local) for (const [name, slot] of local.env.vars) if (!inner.vars.has(name)) inner.vars.set(name, slot);
    if (local) inner.req ??= local.env.req;
    return { file: found.file, node: found.node, name: callee.name ?? callee.property.name, env: inner };
  }

  /** Recognises db.prepare(SQL).get(...) style calls, also when the prepared statement has a name. */
  databaseCall(node, env, depth = 0) {
    const callee = node.callee;
    if (callee.type !== 'MemberExpression' || !['get', 'all', 'run'].includes(callee.property.name)) return null;
    let prepare = callee.object;
    let { file } = env;
    let around = env;
    if (prepare.type === 'Identifier') {
      const slot = env.vars.get(prepare.name);
      const found = slot ? slot.node && { file: slot.env.file, node: slot.node } : this.project.resolve(env.file, prepare.name);
      if (!found?.node) return null;
      ({ node: prepare, file } = found);
      around = slot?.env ?? env;
    }
    if (prepare?.type !== 'CallExpression' || prepare.callee.property?.name !== 'prepare') return null;
    const traced = (argument, scope) => {
      const value = this.evaluate(argument, scope, depth + 1);
      return value.type === 'value' ? value.binding : { from: 'unknown', code: this.project.text(scope.file, argument).slice(0, 80) };
    };
    const params = node.arguments.map((argument) => traced(argument, env));
    let sql = this.project.staticString(file, prepare.arguments[0]);
    if (sql === null) {
      const dynamic = readDynamicSql(this, file, prepare.arguments[0], around);
      const pasted = !dynamic || dynamic.holes.length > 0 || dynamic.names.length > 0;
      if (pasted) this.dynamicSql.set(node, dynamic && { ...dynamic, env: around, call: node, callFile: env.file });
      if (!dynamic?.complete) {
        this.skip('Dynamic SQL', env.file, node, 'The statement is not a constant string');
        return null;
      }
      ({ sql } = dynamic);
      // The decoy runs the parameterised form, so it behaves alike without being open to injection itself.
      for (const { pieces, position } of dynamic.holes) {
        const inner = pieces.filter((p) => typeof p !== 'string');
        const at = pieces.indexOf(inner[0]);
        const binding = inner.length === 1 ? traced(inner[0], around) : { from: 'unknown', code: 'several values' };
        params.splice(position, 0, pieces.length > 1 ? { ...binding, wrap: [pieces.slice(0, at).join(''), pieces.slice(at + 1).join('')] } : binding);
      }
    }
    const select = parseSelect(sql, this.models);
    if (select)
      return {
        method: callee.property.name,
        statement: {
          sql,
          table: select.table,
          tables: select.tables,
          columns: select.columns,
          params,
          filters: select.filters.map(({ position, ...f }) => ({ ...f, param: params[position] })),
        },
      };
    const mutation = parseMutation(sql);
    if (mutation) return { method: 'run', statement: { ...mutation, sql, params } };
    this.skip('SQL statement', env.file, node, sql.slice(0, 100));
    return null;
  }

  /**
   * Recognises SQL handed straight to a driver or ORM: sequelize.query(sql), pool.query(sql),
   * knex.raw(sql), connection.execute(sql), db.all(sql, cb). Text with values pasted into it is
   * recorded like a prepared statement's; a fixed text counts as understood.
   */
  directSql(node, env) {
    const argument = node.arguments[0];
    if (!argument || node.callee.type !== 'MemberExpression' || !DIRECT_SQL.has(node.callee.property?.name)) return null;
    // db.prepare(sql).get(values) is read by databaseCall; its arguments are values, not SQL.
    if (node.callee.object.type === 'CallExpression' && node.callee.object.callee.property?.name === 'prepare') return null;
    const fixed = this.project.staticString(env.file, argument);
    if (fixed !== null) return SQL_TEXT.test(fixed) ? { method: node.callee.property.name, statement: { sql: fixed, params: [] } } : null;
    const dynamic = readDynamicSql(this, env.file, argument, env);
    if (dynamic && SQL_TEXT.test(dynamic.sql)) {
      if (dynamic.holes.length || dynamic.names.length) this.dynamicSql.set(node, { ...dynamic, env, call: node, callFile: env.file });
      else return { method: node.callee.property.name, statement: { sql: dynamic.sql, params: [] } };
    } else if (!dynamic && QUERYING.has(node.callee.property.name) && DATABASE_OBJECT.test(this.project.text(env.file, node.callee.object))) {
      // Text that cannot be followed, sent to something that is clearly a database, is unread, not safe.
      this.dynamicSql.set(node, null);
    }
    return null;
  }

  /** Visits every call reachable from a handler, following project functions. */
  reachableCalls(handler, env, visit, depth = 0) {
    if (depth > 4) return;
    own(handler.node.body, (node) => {
      if (node.type !== 'CallExpression') return;
      visit(node, env);
      const called = this.called(node, env);
      if (called) this.reachableCalls(called, called.env, visit, depth + 1);
    });
  }

  /** The HTTP status of a res.status(403).json(...) style answer. */
  statusOf({ callee: { object } }) {
    return object?.type === 'CallExpression' && object.callee.property?.name === 'status' ? (object.arguments[0]?.value ?? 500) : 200;
  }

  responses(handler, nested = false) {
    const found = [];
    walk(handler.node, (node) => {
      if (!nested && node !== handler.node && isFunction(node)) return false;
      if (node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression') return;
      const target = node.callee.object;
      const name = node.callee.property.name;
      if (name === 'sendStatus') found.push({ status: node.arguments[0]?.value ?? 200, body: null, line: line(node) });
      if (name !== 'json' && name !== 'send') return;
      const status = this.statusOf(node);
      if (target.type === 'Identifier' || status !== 200 || target.callee?.property?.name === 'status')
        found.push({ status, body: node.arguments[0], line: line(node) });
    });
    return found;
  }

  // ---- Authentication, ownership and identifiers ----------------------------

  discoverPrincipal() {
    for (const middleware of this.routes.flatMap((r) => r.middleware)) {
      if (middleware.kind !== 'authentication' || this.principal) continue;
      const env = this.environment(middleware);
      own(middleware.node.body, (node) => {
        if (node.type !== 'AssignmentExpression' || node.left.type !== 'MemberExpression' || node.left.object.name !== env.req) return;
        const shape = this.evaluate(node.right, env);
        if (shape.type !== 'request') this.principal = { property: node.left.property.name, shape, file: middleware.file.path };
      });
    }
  }

  get principalTable() {
    return this.principal?.shape.type === 'row' ? this.principal.shape.query.table : null;
  }

  markOwners() {
    for (const model of this.models) {
      const column = model.columns.find((c) => c.references && c.references.table === this.principalTable);
      if (column) model.owner = { column: column.name, references: column.references.table };
    }
  }

  detectIdFormats() {
    for (const file of this.project.files.values()) {
      if (!/INSERT INTO/i.test(file.code)) continue;
      walk(file.ast, (node) => {
        const match = node.type === 'StringLiteral' && node.value.match(/^([a-z]{2,}[_-])(\d+)$/);
        if (!match) return;
        const stem = match[1].slice(0, -1);
        const model = this.models.find((m) => m.entity.toLowerCase() === stem) ?? this.models.find((m) => m.table.startsWith(stem));
        if (model && !model.idFormat && model.columns.find((c) => c.name === model.primaryKey)?.type === 'TEXT')
          model.idFormat = { prefix: match[1], digits: match[2].length };
      });
    }
  }

  // ---- Endpoints ------------------------------------------------------------

  describe(route) {
    const env = this.environment(route.handler);
    const responses = this.responses(route.handler);
    // A handler may also refuse with a polite 200, so the answer that carries data is the one that counts.
    const answers = responses.filter((r) => r.status < 300 && r.body).map((r) => this.evaluate(r.body, env));
    const readsFile = inspectFiles(this, route).places.length > 0;
    const evaluated = readsFile ? { type: 'file' } : (answers.find((a) => this.queriesIn(a).length) ?? answers[0] ?? unknown('no response body'));
    const response = evaluated.type === 'request' ? unknown('request echo') : evaluated;
    const params = [...route.path.matchAll(/:(\w+)/g)].map((m) => m[1]);

    const bodyFields = new Set();
    const queryFields = new Set();
    own(route.handler.node.body, (node) => {
      const fieldsOf = (n) => {
        const value = n && this.evaluate(n, env);
        return value?.type === 'request' ? { body: bodyFields, query: queryFields }[value.part] : null;
      };
      if (node.type === 'VariableDeclarator' && node.id.type === 'ObjectPattern')
        for (const p of node.id.properties) if (p.key) fieldsOf(node.init)?.add(p.key.name);
      if (node.type === 'MemberExpression' && !node.computed) fieldsOf(node.object)?.add(node.property.name);
    });

    const mutations = [];
    let startsSession = false;
    let endsSession = false;
    let pastesSql = false;
    this.reachableCalls(route.handler, env, (call, inner) => {
      const name = call.callee.property?.name;
      if (name === 'cookie') {
        startsSession = true;
        this.cookie ??= this.project.staticString(inner.file, call.arguments[0]);
      }
      if (name === 'clearCookie') endsSession = true;
      const database = ['run', 'get', 'all'].includes(name) ? this.databaseCall(call, inner) : null;
      if (this.dynamicSql.get(call)) pastesSql = true;
      if (database && 'kind' in database.statement) mutations.push(database.statement);
    });

    const queries = this.queriesIn(response);
    const primary = queries.find((q) => q.filters.some((f) => f.param?.from === 'path')) ?? queries[0] ?? null;
    const table = primary?.table ?? mutations[0]?.table ?? (this.usesPrincipal(response) ? this.principalTable : null);
    const model = this.models.find((m) => m.table === table) ?? null;
    const authentication = route.middleware.some((m) => m.kind === 'authentication');
    const requiredRole = route.middleware.find((m) => m.role)?.role ?? null;
    const credentials = [...bodyFields].some((f) => /pass/i.test(f));
    const createsAccount = mutations.some((m) => m.kind === 'insert' && m.table === this.principalTable);
    const kind =
      createsAccount && credentials
        ? 'register'
        : startsSession && credentials
        ? 'login'
        : endsSession
          ? 'logout'
          : route.method === 'GET' && !params.length && response.type === 'object' && Object.values(response.props).some((s) => s.type === 'principal')
            ? 'session'
            : route.method === 'GET'
              ? 'read'
              : 'write';

    const ownedBy = model?.owner
      ? `${model.table}.${model.owner.column}`
      : model && model.table === this.principalTable
        ? `${model.table}.${model.primaryKey}`
        : null;
    const changesById = mutations.some((m) => ['update', 'delete'].includes(m.kind) && m.table === table && m.params.some((p) => p.from === 'path'));
    const byId = changesById || (primary?.filters.some((f) => f.param?.from === 'path') ?? false);
    // Everybody's personal records in one answer are nothing a customer should see, whatever the address is called.
    const everybody = queries.some(
      (q) =>
        this.models.some((m) => m.table === q.table && (m.owner || m.table === this.principalTable)) &&
        !q.filters.some((f) => ['path', 'principal', 'row'].includes(f.param?.from)) &&
        !q.columns.every((c) => c.aggregate),
    );
    const administrative =
      requiredRole !== null || /(^|\/)(admin|administrator|internal|staff|backoffice|management)(\/|$)/i.test(route.path) || (kind === 'read' && everybody);
    const reasons = [];
    if (kind === 'login' || kind === 'register') reasons.push('Accepts credentials');
    if (ownedBy && byId) reasons.push(`Returns one ${model.entity} chosen by a client-supplied identifier, and each ${model.entity} belongs to an account`);
    else if (ownedBy && !['login', 'register'].includes(kind)) reasons.push(`Returns or changes account-owned ${model.entity} data`);
    if (requiredRole) reasons.push(`Restricted to the ${requiredRole} role`);
    else if (administrative) reasons.push('Administrative, but no role is required');
    if (readsFile) reasons.push('Reads a file by a name the visitor sends');

    return {
      id: `${route.method} ${route.path}`,
      method: route.method,
      path: route.path,
      params,
      bodyFields: [...bodyFields],
      queryFields: [...queryFields],
      file: route.handler.file.path,
      line: line(route.handler.node),
      handler: route.handler.name,
      middleware: route.middleware.map((m) => (m.args.length ? `${m.name}(${m.args.join(', ')})` : m.name)),
      authenticationRequired: authentication,
      requiredRole,
      administrative,
      pastesSql,
      kind,
      resource: model?.entity ?? null,
      response,
      responseFields: this.fields(response),
      errors: responses
        .filter((r) => r.status >= 400)
        .map((r) => {
          const body = r.body?.type === 'ObjectExpression' ? r.body.properties.find((p) => /error|message/.test(p.key?.name))?.value : null;
          return { status: r.status, message: body ? this.project.staticString(route.handler.file, body) : null };
        }),
      mutations,
      authorizationRequirement:
        ownedBy && byId ? `Only the account in ${ownedBy} may access the ${model.entity}` : requiredRole ? `Only accounts with the ${requiredRole} role` : null,
      sensitive: reasons.length > 0,
      sensitiveReasons: reasons,
    };
  }

  queriesIn(shape) {
    if (shape.type === 'row' || shape.type === 'rows') return [shape.query];
    if (shape.type === 'object') return Object.values(shape.props).flatMap((s) => this.queriesIn(s));
    return [];
  }

  usesPrincipal(shape) {
    return shape.type === 'principal' || (shape.type === 'object' && Object.values(shape.props).some((s) => this.usesPrincipal(s)));
  }

  fields(shape, prefix = '') {
    if (shape.type === 'object') return Object.entries(shape.props).flatMap(([key, value]) => this.fields(value, prefix ? `${prefix}.${key}` : key));
    if (shape.type === 'row') return shape.query.columns.map((c) => `${prefix}.${c.name}`);
    if (shape.type === 'rows') return shape.query.columns.map((c) => `${prefix}[].${c.name}`);
    if (shape.type === 'principal') return this.principal?.shape.type === 'row' ? this.fields(this.principal.shape, prefix) : [prefix];
    return prefix ? [prefix] : [];
  }

  /** The query that loads the record named in the address, if the answer has one. */
  lookupOf(route) {
    return this.queriesIn(this.describe(route).response).find((q) => q.filters.some((f) => f.param?.from === 'path')) ?? null;
  }

  /** Whether a stranger can reach this route's records. Used by the Auditor only. */
  inspectOwnership(route, options) {
    return inspectOwnership(this, route, options);
  }
}
