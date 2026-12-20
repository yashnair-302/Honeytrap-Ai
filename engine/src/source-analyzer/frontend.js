import { isFunction, walk } from './project.js';

const ROUTER_PACKAGES = /^react-router/;
const METHODS = new Set([
  'toFixed',
  'toLocaleString',
  'toLocaleDateString',
  'toLocaleTimeString',
  'toUpperCase',
  'toLowerCase',
  'charAt',
  'slice',
  'trim',
  'split',
  'join',
  'includes',
  'startsWith',
  'endsWith',
  'replace',
  'map',
  'filter',
  'find',
  'some',
  'every',
  'reduce',
  'concat',
  'reverse',
  'padStart',
]);
const ATTRIBUTES = {
  className: 'class',
  htmlFor: 'for',
  defaultValue: 'value',
  defaultChecked: 'checked',
  autoComplete: 'autocomplete',
  tabIndex: 'tabindex',
  maxLength: 'maxlength',
  strokeWidth: 'stroke-width',
  strokeLinecap: 'stroke-linecap',
  strokeLinejoin: 'stroke-linejoin',
  fillRule: 'fill-rule',
  clipRule: 'clip-rule',
  stopColor: 'stop-color',
};
const lit = (v) => ({ k: 'lit', v });
const line = (node) => node?.loc?.start.line ?? 0;
const headOf = (path) => (path?.type === 'StringLiteral' ? path.value : path?.type === 'TemplateLiteral' ? path.quasis[0].value.cooked : '');
const newContext = (file, locals = []) => ({ file, locals: new Set(locals), actions: new Map(), setters: new Map(), navigate: new Set() });

/** Compiles a practical subset of React into data the twin can render without running original code. */
export class FrontendAnalyzer {
  project;
  components = {};
  helpers = {};
  pages = [];
  unsupported = [];
  framework = null;
  router = null;
  compiling = new Set();

  constructor(project) {
    this.project = project;
    for (const file of project.files.values()) {
      for (const entry of file.imports.values()) {
        if (entry.source === 'react' || entry.source.startsWith('react/')) this.framework = 'React';
        if (ROUTER_PACKAGES.test(entry.source)) this.router = 'React Router';
      }
    }
    for (const file of project.files.values()) {
      if (![...file.imports].some(([name, e]) => name === 'Route' && ROUTER_PACKAGES.test(e.source))) continue;
      walk(file.ast, (node) => {
        if (node.type !== 'JSXElement' || node.openingElement.name.name !== 'Route') return;
        this.route(file, node, '', null, false);
        return false;
      });
    }
  }

  skip(feature, file, node) {
    const detail = this.project.text(file, node).replace(/\s+/g, ' ').slice(0, 120);
    if (!this.unsupported.some((u) => u.file === file.path && u.line === line(node) && u.feature === feature))
      this.unsupported.push({ feature, file: file.path, line: line(node), detail });
  }

  // ---- Routes ---------------------------------------------------------------

  attribute(element, name) {
    const found = element.openingElement.attributes.find((a) => a.type === 'JSXAttribute' && a.name.name === name);
    if (!found) return null;
    if (found.value === null) return { type: 'BooleanLiteral', value: true };
    return found.value.type === 'JSXExpressionContainer' ? found.value.expression : found.value;
  }

  route(file, node, parent, layout, guarded) {
    const own = this.project.staticString(file, this.attribute(node, 'path'));
    const path = own === null ? parent : own.startsWith('/') || own === '*' ? own : `${parent.replace(/\/$/, '')}/${own}`;
    let element = this.attribute(node, 'element');
    let protectedRoute = guarded;
    while (element?.type === 'JSXElement') {
      const target = this.project.resolve(file, element.openingElement.name.name);
      if (!target || !this.isGuard(target)) break;
      protectedRoute = true;
      element = element.children.find((c) => c.type === 'JSXElement') ?? null;
    }
    const component = element?.type === 'JSXElement' ? this.component(file, element.openingElement.name.name) : null;
    if (element && !component) this.skip('Route element', file, element);
    const children = node.children.filter((c) => c.type === 'JSXElement' && c.openingElement.name.name === 'Route');
    for (const child of children) this.route(file, child, path, component ?? layout, protectedRoute);
    if (!children.length && component) this.pages.push(this.page(path, component, layout, protectedRoute));
  }

  /** A wrapper that redirects to another route when nobody is signed in. */
  isGuard(target) {
    let redirects = false;
    let rendersChildren = false;
    walk(target.node, (node) => {
      if (node.type === 'JSXElement' && node.openingElement.name.name === 'Navigate') redirects = true;
      if (node.type === 'Identifier' && node.name === 'children') rendersChildren = true;
    });
    return redirects && rendersChildren;
  }

  page(path, id, layout, guarded) {
    const page = {
      path,
      component: id,
      file: this.components[id].file,
      title: null,
      layout,
      authenticationRequired: guarded,
      params: [...path.matchAll(/:(\w+)/g)].map((m) => m[1]),
      apiCalls: [],
      links: [],
      forms: [],
    };
    const seen = new Set([id]);
    const text = (e) => {
      if (e.k === 'lit') return String(e.v ?? '');
      if (e.k === 'tpl') return e.parts.map((p) => (typeof p === 'string' ? p : text(p))).join('');
      if (e.k === 'var') return `:${e.n}`;
      return e.k === 'get' && typeof e.p === 'string' ? `:${e.p}` : '';
    };
    const api = (method, target) => {
      const call = { method, path: text(target) };
      if (!page.apiCalls.some((c) => c.method === method && c.path === call.path)) page.apiCalls.push(call);
      return `${method} ${call.path}`;
    };
    const form = (e) => {
      const fields = [];
      const collect = (c) => {
        if (c.k !== 'el') return;
        if (c.attrs.name)
          fields.push({ name: text(c.attrs.name), type: c.tag === 'input' ? text(c.attrs.type ?? lit('text')) : c.tag, required: !!c.attrs.required });
        c.c.forEach(collect);
      };
      e.c.forEach(collect);
      const submit = e.on?.submit?.find((a) => a.a === 'api');
      page.forms.push({ fields, submitsTo: submit?.a === 'api' ? api(submit.method, submit.path) : null });
    };
    // Expressions and steps are plain data, so one generic traversal covers both.
    const visit = (value) => {
      if (Array.isArray(value)) return value.forEach(visit);
      if (!value || typeof value !== 'object') return;
      if (value.k === 'comp' && !seen.has(value.id)) {
        seen.add(value.id);
        visit(this.components[value.id]?.steps);
      }
      if (value.k === 'el') {
        if (value.tag === 'h1' && !page.title)
          page.title =
            value.c
              .filter((c) => c.k === 'lit')
              .map(text)
              .join('')
              .trim()
              .replace(/,$/, '') || null;
        if (value.tag === 'a' && value.attrs.href) page.links.push(text(value.attrs.href));
        if (value.tag === 'form') form(value);
        for (const a of Object.values(value.on ?? {}).flat()) if (a.a === 'api') api(a.method, a.path);
      }
      if (value.s === 'query') api('GET', value.path);
      if (value.s === 'session') api('GET', lit(value.path));
      Object.values(value).forEach(visit);
    };
    const steps = this.components[id].steps;
    visit(steps.filter((s) => s.s !== 'when'));
    visit(steps.filter((s) => s.s === 'when'));
    page.links = [...new Set(page.links)];
    return page;
  }

  // ---- API calls --------------------------------------------------------------

  apiCall(node) {
    if (node?.type === 'AwaitExpression') return this.apiCall(node.argument);
    if (node?.type !== 'CallExpression') return null;
    const [path, second] = node.arguments;
    if (!headOf(path).startsWith('/')) return null;
    if (node.callee.type === 'MemberExpression' && /^(get|post|put|patch|delete)$/.test(node.callee.property.name))
      return { method: node.callee.property.name.toUpperCase(), path, body: second ?? null };
    if (node.callee.name === 'fetch') {
      const method = second?.properties?.find((p) => p.key?.name === 'method')?.value.value ?? 'GET';
      return { method: method.toUpperCase(), path, body: null };
    }
    return null;
  }

  /** Finds state filled by `api.get(path).then((data) => setX(data.field))` inside effects. */
  loadedState(fn) {
    const setters = new Map();
    const found = new Map();
    walk(fn, (node) => {
      if (node.type === 'VariableDeclarator' && node.id.type === 'ArrayPattern' && node.init?.callee?.name === 'useState')
        setters.set(node.id.elements[1]?.name, node.id.elements[0]?.name);
    });
    walk(fn, (node) => {
      if (node.type !== 'CallExpression' || node.callee.name !== 'useEffect') return;
      let call = null;
      walk(node.arguments[0], (n) => {
        call ??= this.apiCall(n);
      });
      const request = call;
      if (request?.method === 'GET')
        walk(node.arguments[0], (n) => {
          const state = n.type === 'CallExpression' ? setters.get(n.callee.name) : undefined;
          if (!state || found.has(state)) return;
          const pick = [];
          let value = n.arguments[0];
          while (value?.type === 'MemberExpression') {
            pick.unshift(value.property.name);
            value = value.object;
          }
          if (value?.type === 'Identifier') found.set(state, { path: request.path, pick });
        });
      return false;
    });
    return found;
  }

  // ---- Components -------------------------------------------------------------

  component(file, name) {
    const target = this.project.resolve(file, name);
    if (!target || !isFunction(target.node)) return null;
    const id = target.node.id?.name ?? target.name;
    if (this.components[id] || this.compiling.has(id)) return id;
    this.compiling.add(id);
    const context = newContext(target.file);
    const props = [];
    const parameter = target.node.params[0];
    if (parameter?.type === 'ObjectPattern') {
      for (const p of parameter.properties) {
        if (p.type !== 'ObjectProperty') {
          this.skip('Rest props', target.file, p);
          continue;
        }
        const hasDefault = p.value.type === 'AssignmentPattern';
        context.locals.add(p.key.name);
        props.push({ name: p.key.name, ...(hasDefault && { fallback: this.expression(p.value.right, context) }) });
      }
    } else if (parameter) this.skip('Component props object', target.file, parameter);
    const steps = [];
    if (target.node.body.type === 'BlockStatement') {
      for (const s of target.node.body.body) this.collectActions(s, context);
      const loaded = this.loadedState(target.node);
      for (const s of target.node.body.body) this.statement(s, context, steps, loaded);
    } else steps.push({ s: 'return', value: this.expression(target.node.body, context) });
    this.components[id] = { id, file: target.file.path, props, steps };
    this.compiling.delete(id);
    return id;
  }

  statement(node, ctx, steps, loaded) {
    if (node.type === 'FunctionDeclaration') return;
    if (node.type === 'ReturnStatement') {
      steps.push({ s: 'return', value: node.argument ? this.expression(node.argument, ctx) : lit(null) });
    } else if (node.type === 'IfStatement') {
      const body = node.consequent.type === 'BlockStatement' ? node.consequent.body : [node.consequent];
      if (body.length === 1 && body[0].type === 'ReturnStatement' && !node.alternate) {
        steps.push({ s: 'when', test: this.expression(node.test, ctx), value: body[0].argument ? this.expression(body[0].argument, ctx) : lit(null) });
      } else this.skip('Conditional statement', ctx.file, node);
    } else if (node.type === 'VariableDeclaration') {
      for (const d of node.declarations) this.declaration(d, ctx, steps, loaded);
    } else if (node.type === 'ExpressionStatement' && node.expression.callee?.name === 'useEffect') {
      let calls = false;
      walk(node, (n) => {
        if (this.apiCall(n)) calls = true;
      });
      if (!calls) this.skip('Effect', ctx.file, node);
    } else this.skip('Statement', ctx.file, node);
  }

  declaration(d, ctx, steps, loaded) {
    const callee = d.init?.type === 'CallExpression' ? (d.init.callee.name ?? '') : '';
    const hook = /^use[A-Z]/.test(callee) ? callee : null;
    const names =
      d.id.type === 'ObjectPattern'
        ? d.id.properties.filter((p) => p.type === 'ObjectProperty').map((p) => ({ key: p.key.name, local: p.value.name ?? p.value.left?.name }))
        : [];
    if (hook === 'useParams') {
      for (const n of names) {
        ctx.locals.add(n.local);
        steps.push({ s: 'param', name: n.local, key: n.key });
      }
    } else if (hook === 'useState') {
      const { name } = d.id.elements[0];
      const initial = d.init.arguments[0] ? this.expression(d.init.arguments[0], ctx) : lit(null);
      ctx.locals.add(name);
      const source = loaded.get(name);
      if (source) {
        const raw = `${name}$`;
        steps.push({ s: 'query', path: this.expression(source.path, ctx), data: raw });
        const value = source.pick.reduce((o, p) => ({ k: 'get', o, p }), { k: 'var', n: raw });
        steps.push({ s: 'let', name, value: { k: 'bin', op: '??', a: value, b: initial } });
      } else steps.push({ s: 'state', name, init: initial });
    } else if (hook && hook !== 'useNavigate') {
      const path = d.init.arguments[0];
      if (!headOf(path).startsWith('/')) return this.sharedHook(hook, names, d, ctx, steps);
      const step = { s: 'query', path: this.expression(path, ctx) };
      for (const n of names) {
        ctx.locals.add(n.local);
        if (/^data$/i.test(n.key)) step.data = n.local;
        else if (/error/i.test(n.key)) step.error = n.local;
        else if (/loading|pending/i.test(n.key)) step.loading = n.local;
        else this.skip('Hook result', ctx.file, d);
      }
      steps.push(step);
    } else if (hook === 'useNavigate' || isFunction(d.init)) {
      return;
    } else if (d.id.type === 'Identifier') {
      steps.push({ s: 'let', name: d.id.name, value: this.expression(d.init, ctx) });
      ctx.locals.add(d.id.name);
    } else if (d.id.type === 'ObjectPattern') {
      const source = this.expression(d.init, ctx);
      for (const n of names) {
        steps.push({ s: 'let', name: n.local, value: { k: 'get', o: source, p: n.key } });
        ctx.locals.add(n.local);
      }
    } else this.skip('Destructuring', ctx.file, d);
  }

  /** Context hooks such as useAuth(): match names to state and functions in the hook's module. */
  sharedHook(hook, names, node, ctx, steps) {
    const target = this.project.resolve(ctx.file, hook);
    if (!target) return this.skip('Hook', ctx.file, node);
    const state = this.loadedState(target.file.ast);
    for (const n of names) {
      const source = state.get(n.key);
      const path = source && this.project.staticString(target.file, source.path);
      if (source && path) {
        steps.push({ s: 'session', name: n.local, path, pick: source.pick });
        ctx.locals.add(n.local);
      } else if (!ctx.actions.has(n.local) && !/^set[A-Z]/.test(n.key)) this.skip('Hook result', ctx.file, node);
    }
  }

  // ---- Event handlers -----------------------------------------------------------

  collectActions(node, ctx) {
    if (node.type === 'FunctionDeclaration') ctx.actions.set(node.id.name, this.actions(node.body, ctx));
    if (node.type !== 'VariableDeclaration') return;
    for (const d of node.declarations) {
      const name = d.init?.callee?.name ?? '';
      if (name === 'useNavigate') ctx.navigate.add(d.id.name);
      else if (name === 'useState') ctx.setters.set(d.id.elements[1]?.name, d.id.elements[0].name);
      else if (d.id.type === 'ObjectPattern' && /^use[A-Z]/.test(name)) {
        const target = this.project.resolve(ctx.file, name);
        if (target)
          walk(target.file.ast, (n) => {
            const match = isFunction(n) && n.id && d.id.properties.find((p) => p.key?.name === n.id.name);
            if (!match) return;
            const actions = this.actions(n.body, newContext(target.file)).filter((a) => a.a === 'api');
            if (actions.length) ctx.actions.set(match.value.name, actions);
          });
      } else if (isFunction(d.init) && d.id.type === 'Identifier') ctx.actions.set(d.id.name, this.actions(d.init.body, ctx));
    }
  }

  actions(node, ctx) {
    switch (node?.type) {
      case 'BlockStatement':
        return node.body.flatMap((s) => this.actions(s, ctx));
      case 'ExpressionStatement':
        return this.actions(node.expression, ctx);
      case 'AwaitExpression':
        return this.actions(node.argument, ctx);
      case 'VariableDeclaration':
        return node.declarations.flatMap((d) => this.actions(d.init, ctx));
      case 'TryStatement': {
        const onError = node.handler ? this.actions(node.handler.body, { ...ctx, failure: node.handler.param?.name }) : [];
        return this.actions(node.block, ctx).map((a) => (a.a === 'api' ? { ...a, onError } : a));
      }
      case 'CallExpression': {
        const call = this.apiCall(node);
        if (call) {
          const fields = call.body?.type === 'ObjectExpression' ? call.body.properties.map((p) => p.key?.name).filter(Boolean) : [];
          return [{ a: 'api', method: call.method, path: this.expression(call.path, ctx), fields, onError: [] }];
        }
        const name = node.callee.name;
        if (ctx.setters.has(name)) return [{ a: 'set', name: ctx.setters.get(name), value: this.expression(node.arguments[0], ctx) }];
        if (ctx.navigate.has(name)) return [{ a: 'go', to: this.expression(node.arguments[0], ctx) }];
        return ctx.actions.get(name) ?? [];
      }
      default:
        return [];
    }
  }

  handler(node, ctx) {
    if (node.type === 'Identifier') return ctx.actions.get(node.name) ?? [];
    return isFunction(node) ? this.actions(node.body, ctx) : [];
  }

  // ---- Expressions ----------------------------------------------------------------

  expression(node, ctx) {
    const go = (n) => this.expression(n, ctx);
    switch (node?.type) {
      case 'StringLiteral':
      case 'NumericLiteral':
      case 'BooleanLiteral':
        return lit(node.value);
      case 'NullLiteral':
        return lit(null);
      case 'TSAsExpression':
      case 'TSNonNullExpression':
        return go(node.expression);
      case 'TemplateLiteral': {
        const parts = [];
        node.quasis.forEach((q, i) => {
          if (q.value.cooked) parts.push(q.value.cooked);
          if (node.expressions[i]) parts.push(go(node.expressions[i]));
        });
        return { k: 'tpl', parts };
      }
      case 'Identifier': {
        if (node.name === 'undefined') return lit(null);
        if (ctx.locals.has(node.name)) return { k: 'var', n: node.name };
        const target = this.project.resolve(ctx.file, node.name);
        if (target?.node && !isFunction(target.node)) return this.expression(target.node, newContext(target.file));
        break;
      }
      case 'OptionalMemberExpression':
      case 'MemberExpression':
        if (ctx.failure && node.object.name === ctx.failure && node.property.name === 'message') return { k: 'var', n: '$error' };
        return { k: 'get', o: go(node.object), p: node.computed ? go(node.property) : node.property.name };
      case 'BinaryExpression':
      case 'LogicalExpression':
        return { k: 'bin', op: node.operator, a: go(node.left), b: go(node.right) };
      case 'UnaryExpression':
        if (node.operator === '!') return { k: 'not', a: go(node.argument) };
        if (node.operator === '-') return { k: 'neg', a: go(node.argument) };
        break;
      case 'ConditionalExpression':
        return { k: 'if', t: go(node.test), a: go(node.consequent), b: go(node.alternate) };
      case 'ArrayExpression':
        return { k: 'arr', items: node.elements.map(go) };
      case 'ObjectExpression': {
        const props = {};
        for (const p of node.properties) {
          if (p.type === 'ObjectProperty') props[p.key.name ?? p.key.value] = go(p.value);
          else this.skip('Object spread', ctx.file, p);
        }
        return { k: 'obj', props };
      }
      case 'ArrowFunctionExpression': {
        const body = node.body.type !== 'BlockStatement' ? node.body : node.body.body.length === 1 ? node.body.body[0].argument : null;
        if (!body || node.params.some((p) => p.type !== 'Identifier')) break;
        const params = node.params.map((p) => p.name);
        return { k: 'fn', params, body: this.expression(body, { ...ctx, locals: new Set([...ctx.locals, ...params]) }) };
      }
      case 'NewExpression':
        if (node.callee.name === 'Date') return { k: 'call', fn: 'Date', args: node.arguments.map(go) };
        break;
      case 'OptionalCallExpression':
      case 'CallExpression': {
        const { callee } = node;
        if (callee.property) {
          if (callee.object.name === 'Math') return { k: 'call', fn: `Math.${callee.property.name}`, args: node.arguments.map(go) };
          if (METHODS.has(callee.property.name)) return { k: 'method', o: go(callee.object), m: callee.property.name, args: node.arguments.map(go) };
          break;
        }
        if (['Number', 'String', 'Boolean'].includes(callee.name)) return { k: 'call', fn: callee.name, args: node.arguments.map(go) };
        const target = this.project.resolve(ctx.file, callee.name);
        if (target && isFunction(target.node) && this.helper(target)) return { k: 'call', fn: target.name, args: node.arguments.map(go) };
        break;
      }
      case 'JSXExpressionContainer':
        return go(node.expression);
      case 'JSXEmptyExpression':
        return lit(null);
      case 'JSXFragment':
        return { k: 'frag', c: this.children(node, ctx) };
      case 'JSXElement':
        return this.element(node, ctx);
    }
    if (node) this.skip('Expression', ctx.file, node);
    return lit(null);
  }

  helper(target) {
    if (this.helpers[target.name]) return true;
    const { node } = target;
    const only = node.body.type === 'BlockStatement' && node.body.body.length === 1 ? node.body.body[0] : null;
    const body = node.body.type !== 'BlockStatement' ? node.body : only?.type === 'ReturnStatement' ? only.argument : null;
    if (!body || node.params.some((p) => p.type !== 'Identifier')) return false;
    const params = node.params.map((p) => p.name);
    this.helpers[target.name] = { params, body: this.expression(body, newContext(target.file, params)) };
    return true;
  }

  children(node, ctx) {
    return node.children.flatMap((child) => {
      if (child.type !== 'JSXText') {
        const e = this.expression(child, ctx);
        return e.k === 'lit' && e.v === null ? [] : [e];
      }
      // Same whitespace rule React uses: trim around line breaks, keep inline spaces.
      const lines = child.value.split('\n');
      const text = lines
        .map((l, i) => {
          const left = i > 0 ? l.trimStart() : l;
          return i < lines.length - 1 ? left.trimEnd() : left;
        })
        .filter((l) => l !== '')
        .join(' ');
      return text ? [lit(text)] : [];
    });
  }

  element(node, ctx) {
    const name = node.openingElement.name.name ?? '';
    const props = {};
    const on = {};
    for (const a of node.openingElement.attributes) {
      if (a.type !== 'JSXAttribute') {
        this.skip('Spread attribute', ctx.file, a);
        continue;
      }
      const key = a.name.name?.name ?? a.name.name;
      const value = a.value === null ? { type: 'BooleanLiteral', value: true } : a.value.type === 'JSXExpressionContainer' ? a.value.expression : a.value;
      if (key === 'key') continue;
      if (/^on[A-Z]/.test(key)) {
        const actions = this.handler(value, ctx);
        if (actions.length) on[key.slice(2).toLowerCase()] = actions;
        else this.skip('Event handler', ctx.file, a);
      } else props[key] = this.expression(value, ctx);
    }
    const c = this.children(node, ctx);
    const fromRouter = ROUTER_PACKAGES.test(ctx.file.imports.get(name)?.source ?? '');
    if (fromRouter && name === 'Outlet') return { k: 'outlet' };
    if (fromRouter && name === 'Navigate') return { k: 'redirect', to: props.to ?? lit('/') };
    const isLink = fromRouter && (name === 'Link' || name === 'NavLink');
    if (/^[A-Z]/.test(name) && !isLink) {
      const id = this.component(ctx.file, name);
      if (id) return { k: 'comp', id, props, c };
      this.skip('Component', ctx.file, node.openingElement);
      return { k: 'frag', c };
    }
    const attrs = {};
    for (const [key, value] of Object.entries(props)) attrs[isLink && key === 'to' ? 'href' : (ATTRIBUTES[key] ?? key)] = value;
    return { k: 'el', tag: isLink ? 'a' : name, attrs, ...(Object.keys(on).length && { on }), ...(name === 'NavLink' && { nav: true }), c };
  }
}
