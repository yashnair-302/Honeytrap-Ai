import { evaluate, matchRoute, renderPage } from './renderer.js';

const root = document.getElementById('root');
const site = await fetch('/site.json').then((r) => r.json());
site.components = Object.fromEntries(await Promise.all(site.componentFiles.map(async (name) => [name, await fetch(`/pages/${name}.json`).then((r) => r.json())])));

const cache = new Map();
let state = {};
let currentPath = null;

async function request(method, path, body) {
  const response = await fetch(path, { method, headers: body ? { 'content-type': 'application/json' } : undefined, body: body ? JSON.stringify(body) : undefined });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || 'Something went wrong');
  return data;
}

function load(url) {
  const entry = { data: null, error: null, loading: true };
  cache.set(url, entry);
  return request('GET', url).then((data) => { entry.data = data; }, (error) => { entry.error = error.message; }).then(() => { entry.loading = false; });
}

const query = (url) => {
  if (!cache.has(url)) load(url).then(draw);
  return cache.get(url);
};

async function loadSession() {
  if (site.session) await load(site.session.path);
}

function go(path, replace = false) {
  history[replace ? 'replaceState' : 'pushState'](null, '', path);
  for (const key of cache.keys()) if (key !== site.session?.path) cache.delete(key);
  scrollTo(0, 0);
  draw();
}

async function run(actions, scope, form) {
  for (const action of actions) {
    const page = { state, params: {}, path: location.pathname, query, outlet: () => null };
    if (action.a === 'set') { state[action.name] = { value: evaluate(action.value, scope, site, page) }; draw(); }
    else if (action.a === 'go') go(evaluate(action.to, scope, site, page));
    else if (action.a === 'api') {
      const body = {};
      for (const field of form?.elements ?? []) if (field.name && action.fields.includes(field.name)) body[field.name] = field.type === 'checkbox' ? field.checked : field.value;
      try {
        await request(action.method, evaluate(action.path, scope, site, page), action.method === 'GET' ? undefined : body);
        cache.clear();
        await loadSession();
      } catch (error) {
        await run(action.onError, { ...scope, $error: error.message }, form);
        return;
      }
    }
  }
}

const SVG = new Set(['svg', 'path', 'rect', 'circle', 'ellipse', 'line', 'polygon', 'polyline', 'g', 'defs', 'linearGradient', 'stop', 'text']);

function mount(node, parent) {
  if (Array.isArray(node)) return node.forEach((child) => mount(child, parent));
  if (node === null || node === undefined || typeof node === 'boolean') return;
  if (typeof node !== 'object') return parent.append(String(node));
  if (!node.tag) return;
  const element = SVG.has(node.tag) ? document.createElementNS('http://www.w3.org/2000/svg', node.tag) : document.createElement(node.tag);
  for (const [key, value] of Object.entries(node.attrs)) {
    if (key === 'style' && typeof value === 'object') Object.assign(element.style, value);
    else if ((key === 'href' || key === 'src') && /^\s*(javascript|https?|\/\/)/i.test(String(value))) continue;
    else if (key === 'value' && node.tag === 'textarea') element.value = value;
    else element.setAttribute(key, value === true ? '' : value);
  }
  for (const [event, actions] of Object.entries(node.on ?? {})) {
    element.addEventListener(event, (e) => { e.preventDefault(); run(actions, node.scope, event === 'submit' ? element : null); });
  }
  mount(node.c, element);
  parent.append(element);
}

function draw() {
  const path = location.pathname;
  if (path !== currentPath) { state = {}; currentPath = path; }
  const match = matchRoute(site.pages, path);
  if (!match) return;
  if (match.route.authenticationRequired && site.session) {
    const account = site.session.pick.reduce((o, k) => o?.[k], cache.get(site.session.path)?.data);
    if (!account && site.loginPath) return go(site.loginPath, true);
  }
  const page = { params: match.params, path, state, query, redirect: (to) => queueMicrotask(() => go(to, true)) };
  const typed = new Map([...root.querySelectorAll('input[name],textarea[name],select[name]')].map((f) => [f.name, f.type === 'checkbox' ? f.checked : f.value]));
  const samePage = root.dataset.path === path;
  const holder = document.createDocumentFragment();
  mount(renderPage(site, page, match.route), holder);
  root.replaceChildren(holder);
  root.dataset.path = path;
  if (samePage) for (const field of root.querySelectorAll('input[name],textarea[name],select[name]')) if (typed.has(field.name)) { if (field.type === 'checkbox') field.checked = typed.get(field.name); else field.value = typed.get(field.name); }
}

document.addEventListener('click', (event) => {
  const link = event.target.closest('a[href]');
  if (!link || event.defaultPrevented || event.ctrlKey || event.metaKey || event.shiftKey || link.origin !== location.origin) return;
  event.preventDefault();
  go(link.pathname);
});
addEventListener('popstate', draw);

await loadSession();
draw();
