// Renders blueprint components to plain virtual nodes. It interprets data only:
// no source code from the original application is present or evaluated.
const METHODS = new Set(['toFixed', 'toLocaleString', 'toLocaleDateString', 'toLocaleTimeString', 'toUpperCase', 'toLowerCase', 'charAt', 'slice', 'trim', 'split', 'join', 'includes', 'startsWith', 'endsWith', 'replace', 'map', 'filter', 'find', 'some', 'every', 'reduce', 'concat', 'reverse', 'padStart']);
const FUNCTIONS = { Number, String, Boolean, Date: (...args) => new Date(...args) };
for (const name of ['round', 'floor', 'ceil', 'min', 'max', 'abs']) FUNCTIONS[`Math.${name}`] = Math[name];
const BLOCKED = new Set(['__proto__', 'constructor', 'prototype']);
const TAGS = /^(a|abbr|article|aside|b|br|button|circle|code|dd|defs|div|dl|dt|ellipse|em|fieldset|figcaption|figure|footer|form|g|h[1-6]|header|hr|i|img|input|label|legend|li|line|linearGradient|main|nav|ol|optgroup|option|p|path|polygon|polyline|pre|rect|section|select|small|span|stop|strong|sub|sup|svg|table|tbody|td|text|textarea|tfoot|th|thead|time|title|tr|ul)$/;

const own = (object, key) => {
  if (object === null || object === undefined || BLOCKED.has(String(key))) return undefined;
  if (typeof object === 'string' || Array.isArray(object)) return key === 'length' || /^\d+$/.test(String(key)) ? object[key] : undefined;
  return Object.hasOwn(Object(object), key) ? object[key] : undefined;
};

const OPERATORS = {
  '+': (a, b) => a + b, '-': (a, b) => a - b, '*': (a, b) => a * b, '/': (a, b) => a / b, '%': (a, b) => a % b,
  '===': (a, b) => a === b, '!==': (a, b) => a !== b, '==': (a, b) => a === b, '!=': (a, b) => a !== b,
  '<': (a, b) => a < b, '>': (a, b) => a > b, '<=': (a, b) => a <= b, '>=': (a, b) => a >= b,
};

/** site: { components, helpers }, page: { params, path, state, query(url) } */
export function evaluate(e, scope, site, page) {
  const go = (x) => evaluate(x, scope, site, page);
  switch (e.k) {
    case 'lit': return e.v;
    case 'var': return own(scope, e.n);
    case 'get': return own(go(e.o), typeof e.p === 'string' ? e.p : go(e.p));
    case 'tpl': return e.parts.map((p) => typeof p === 'string' ? p : String(go(p) ?? '')).join('');
    case 'bin': {
      if (e.op === '&&') return go(e.a) && go(e.b);
      if (e.op === '||') return go(e.a) || go(e.b);
      if (e.op === '??') return go(e.a) ?? go(e.b);
      return OPERATORS[e.op]?.(go(e.a), go(e.b));
    }
    case 'not': return !go(e.a);
    case 'neg': return -go(e.a);
    case 'if': return go(e.t) ? go(e.a) : go(e.b);
    case 'arr': return e.items.map(go);
    case 'obj': return Object.fromEntries(Object.entries(e.props).map(([key, value]) => [key, go(value)]));
    case 'fn': return (...args) => evaluate(e.body, { ...scope, ...Object.fromEntries(e.params.map((p, i) => [p, args[i]])) }, site, page);
    case 'method': {
      const target = go(e.o);
      if (target === null || target === undefined || !METHODS.has(e.m) || typeof target[e.m] !== 'function') return undefined;
      return target[e.m](...e.args.map(go));
    }
    case 'call': {
      const args = e.args.map(go);
      if (Object.hasOwn(FUNCTIONS, e.fn)) return FUNCTIONS[e.fn](...args);
      const helper = own(site.helpers, e.fn);
      return helper && evaluate(helper.body, Object.fromEntries(helper.params.map((p, i) => [p, args[i]])), site, page);
    }
    case 'frag': return e.c.map(go);
    case 'outlet': return page.outlet();
    case 'redirect': page.redirect?.(go(e.to)); return null;
    case 'comp': return renderComponent(e.id, { ...Object.fromEntries(Object.entries(e.props).map(([key, value]) => [key, go(value)])), children: e.c.map(go) }, site, page);
    case 'el': {
      if (!TAGS.test(e.tag)) return null;
      const attrs = {};
      for (const [key, value] of Object.entries(e.attrs)) {
        if (/^on/i.test(key)) continue;
        let result = go(value);
        if (typeof result === 'function') result = result({ isActive: attrs.href === page.path });
        if (result !== null && result !== undefined && result !== false) attrs[key] = result;
      }
      if (e.nav && (page.path === attrs.href || page.path.startsWith(`${attrs.href}/`))) {
        attrs.class = `${attrs.class ? `${attrs.class} ` : ''}active`;
        attrs['aria-current'] = 'page';
      }
      return { tag: e.tag, attrs, on: e.on, scope: e.on && scope, c: e.c.map(go) };
    }
    default: return null;
  }
}

export function renderComponent(id, props, site, page) {
  const component = own(site.components, id);
  if (!component) return null;
  const scope = { ...props };
  for (const p of component.props) if (scope[p.name] === undefined && p.fallback) scope[p.name] = evaluate(p.fallback, scope, site, page);
  const go = (e) => evaluate(e, scope, site, page);
  for (const step of component.steps) {
    if (step.s === 'param') scope[step.name] = page.params[step.key];
    else if (step.s === 'state') {
      page.state[step.name] ??= { value: go(step.init) };
      scope[step.name] = page.state[step.name].value;
    } else if (step.s === 'session') scope[step.name] = step.pick.reduce(own, page.query(step.path).data) ?? null;
    else if (step.s === 'query') {
      const result = page.query(go(step.path));
      if (step.data) scope[step.data] = result.data;
      if (step.error) scope[step.error] = result.error;
      if (step.loading) scope[step.loading] = result.loading;
    } else if (step.s === 'let') scope[step.name] = go(step.value);
    else if (step.s === 'when') { if (go(step.test)) return go(step.value); }
    else if (step.s === 'return') return go(step.value);
  }
  return null;
}

export function matchRoute(pages, path) {
  const parts = path.replace(/\/+$/, '').split('/');
  for (const route of pages) {
    const pattern = route.path.replace(/\/+$/, '').split('/');
    if (route.path === '*' || pattern.length !== parts.length) continue;
    const params = {};
    if (pattern.every((p, i) => p.startsWith(':') ? (params[p.slice(1)] = decodeURIComponent(parts[i])) !== '' : p === parts[i])) return { route, params };
  }
  const fallback = pages.find((p) => p.path === '*');
  return fallback ? { route: fallback, params: {} } : null;
}

/** Renders one page inside its layout. */
export function renderPage(site, page, route) {
  page.outlet = () => renderComponent(route.component, {}, site, page);
  return route.layout ? renderComponent(route.layout, {}, site, page) : page.outlet();
}
