import { cpSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateRules } from './monitoring-rules.js';
import { synthesize } from './synthetic-data.js';

const guards = join(dirname(fileURLToPath(import.meta.url)), '../security');
const templates = join(dirname(fileURLToPath(import.meta.url)), 'templates');
const js = (value) => JSON.stringify(value);

/** Writes the JavaScript for one endpoint from its traced data flow. */
class HandlerWriter {
  lines = [];
  variables = new Map();
  endpoint;
  principalTable;
  unsupported = [];

  constructor(endpoint, principalTable) {
    this.endpoint = endpoint;
    this.principalTable = principalTable;
  }

  binding(b) {
    if (b?.wrap) return `${js(b.wrap[0])} + (${this.binding({ ...b, wrap: undefined })} ?? '') + ${js(b.wrap[1])}`;
    switch (b?.from) {
      case 'query':
        return `query.${b.name}`;
      case 'path':
        return `params.${b.name}`;
      case 'body':
        return b.as === 'flag' ? `(body.${b.name} ? 1 : 0)` : `body.${b.name}`;
      case 'principal':
        return `account.${b.field}`;
      case 'literal':
        return js(b.value);
      case 'row':
        return `${this.shape(b.row)}?.${b.field}`;
      default:
        this.unsupported.push(`A value in ${this.endpoint.id} could not be traced and is returned as null`);
        return 'null';
    }
  }

  query(query, many, name) {
    // At sign-in the account row is the one just authenticated.
    if (['login', 'register'].includes(this.endpoint.kind) && query.table === this.principalTable) return 'account';
    const key = js([many, query]);
    const known = this.variables.get(key);
    if (known) return known;
    const values = query.params.map((p) => this.binding(p)).join(', ');
    const taken = new Set(['params', 'query', 'body', 'account', 'db', ...this.variables.values()]);
    let variable = /^[a-z]\w*$/i.test(name) ? name : 'row';
    while (taken.has(variable)) variable += '_';
    this.variables.set(key, variable);
    this.lines.push(`const ${variable} = db.${many ? 'all' : 'one'}(${js(query.sql)}, [${values}]);`);
    if (!many && query.filters.some((f) => f.param?.from === 'path')) this.lines.push(`if (!${variable}) return null;`);
    return variable;
  }

  shape(shape, name = 'row') {
    switch (shape.type) {
      case 'object':
        return `{ ${Object.entries(shape.props)
          .map(([k, v]) => `${/^\w+$/.test(k) ? k : js(k)}: ${this.shape(v, k)}`)
          .join(', ')} }`;
      case 'row':
        return this.query(shape.query, false, name);
      case 'rows':
        return this.query(shape.query, true, name);
      case 'principal':
        return 'account';
      case 'value':
        return this.binding(shape.binding);
      case 'file':
        return '{ $document: true }';
      case 'unknown':
        return this.binding(undefined);
    }
  }

  write() {
    const { endpoint: e } = this;
    // The runtime itself creates accounts, so a new visitor gets a synthetic one.
    if (e.kind !== 'register') for (const m of e.mutations) this.lines.push(`db.run(${js(m.sql)}, [${m.params.map((p) => this.binding(p)).join(', ')}]);`);
    const result = this.shape(e.response);
    const missing = e.errors.find((x) => x.status === 404)?.message ?? 'Not found';
    return [
      `  // Mirrors ${e.handler} in ${e.file}:${e.line}${e.mutations.length ? '. Changes stay in the decoy database.' : ''}`,
      '  {',
      `    method: ${js(e.method)}, path: ${js(e.path)}, kind: ${js(e.kind)}, auth: ${e.authenticationRequired}, role: ${js(e.requiredRole)}, missing: ${js(missing)},`,
      '    handle({ db, params, query, body, account }) {',
      ...this.lines.map((l) => `      ${l}`),
      `      return ${result};`,
      '    },',
      '  },',
    ].join('\n');
  }
}

function createTable(model) {
  const columns = model.columns.map(
    (c) =>
      `  ${c.name} ${c.type}${c.primaryKey ? ' PRIMARY KEY' : ''}${c.autoIncrement ? ' AUTOINCREMENT' : ''}${c.references ? ` REFERENCES ${c.references.table}(${c.references.column})` : ''}`,
  );
  return `CREATE TABLE ${model.table} (\n${columns.join(',\n')}\n);`;
}

/** Removes anything in a stylesheet that could load a remote resource. */
function safeCss(css) {
  return css.replace(/@import[^;]+;/gi, '').replace(/url\(\s*['"]?(?!data:)[^)]*\)/gi, 'none');
}

/** The account query with the same output names the application's own sign-in response uses. */
function accountQuery(account, login) {
  const outputs = login.responseFields.map((f) => f.split('.').pop());
  const columns = account.columns
    .filter((c) => !c.sensitive)
    .map((c) => {
      const alias = outputs.find((f) => f.toLowerCase() === c.name.replaceAll('_', '').toLowerCase());
      return alias && alias !== c.name ? `${c.name} AS ${alias}` : c.name;
    });
  return `SELECT ${columns.join(', ')} FROM ${account.table} WHERE ${account.primaryKey} = ?`;
}

/** How the decoy stores a new account: visitor fields by name, safe defaults for the rest. */
function registration(blueprint, account, secret) {
  const endpoint = blueprint.endpoints.find((e) => e.kind === 'register');
  if (!endpoint) return null;
  const passwordField = endpoint.bodyFields.find((f) => /pass/i.test(f));
  const plain = (name) => name.replaceAll('_', '').toLowerCase();
  const columns = account.columns.map((c) => {
    const field = endpoint.bodyFields.find((f) => plain(f) === plain(c.name));
    if (c.primaryKey) return { name: c.name, from: 'id' };
    if (c.name === secret.name) return { name: c.name, from: 'secret' };
    if (field && field !== passwordField) return { name: c.name, from: 'body', field };
    if (/_at$|date/i.test(c.name)) return { name: c.name, from: 'now' };
    return { name: c.name, from: 'value', value: c.values ? (c.values.find((v) => !/admin/i.test(v)) ?? c.values[0]) : c.type === 'INTEGER' ? 0 : '' };
  });
  return {
    passwordField,
    prefix: account.idFormat?.prefix ?? `${account.entity.toLowerCase()}_`,
    columns,
    sql: `INSERT INTO ${account.table} (${columns.map((c) => c.name).join(', ')}) VALUES (${columns.map(() => '?').join(', ')})`,
    undo: `DELETE FROM ${account.table} WHERE ${account.primaryKey} = ?`,
    invalid: endpoint.errors.find((e) => e.status === 400)?.message ?? 'Check the details and try again',
    taken: endpoint.errors.find((e) => e.status === 409)?.message ?? 'That account already exists',
    status: 201,
  };
}

/** `options` holds the approved evolution strategy: record counts and alert thresholds, never code. */
export function generateTwin(blueprint, directory, options = {}) {
  const { authentication: auth } = blueprint;
  const login = blueprint.endpoints.find((e) => e.kind === 'login');
  const account = blueprint.models.find((m) => m.table === auth?.principalTable);
  const secret = account?.columns.find((c) => c.sensitive && /pass/i.test(c.name));
  if (blueprint.missing?.length) throw new Error(`This application cannot be reproduced yet: ${blueprint.missing.join('; ')}`);
  if (!auth?.principalTable || !auth.identityField || !login || !account?.primaryKey || !secret) {
    throw new Error('The blueprint has no sign-in flow the generator can reproduce');
  }

  const files = [];
  const write = (path, content) => {
    mkdirSync(dirname(join(directory, path)), { recursive: true });
    writeFileSync(join(directory, path), content);
    files.push(path);
  };
  const copy = (name, path) => {
    cpSync(join(templates, name), join(directory, path));
    files.push(path);
  };
  rmSync(directory, { recursive: true, force: true });
  mkdirSync(join(directory, 'public'), { recursive: true });

  // Database
  const data = synthesize(blueprint, options.data);
  write('schema.sql', `${blueprint.models.map(createTable).join('\n\n')}\n`);
  write(
    'seed.json',
    JSON.stringify({ note: 'Synthetic records generated from the data model. No source records are included.', tables: data.tables }, null, 2),
  );

  // API
  const rules = generateRules(blueprint, options.rules);
  const unsupported = blueprint.unsupported.map((u) => ({ feature: u.feature, detail: `${u.file}:${u.line} ${u.detail}` }));
  const routes = blueprint.endpoints.map((endpoint) => {
    const writer = new HandlerWriter(endpoint, auth.principalTable);
    const code = writer.write();
    unsupported.push(...writer.unsupported.map((detail) => ({ feature: 'Response value', detail })));
    return code;
  });
  write('monitoring-rules.json', JSON.stringify(rules, null, 2));
  write(
    'routes.js',
    `// Generated by the Honeytrap Digital Twin Generator from the ${blueprint.application} blueprint.\nexport const routes = [\n${routes.join('\n')}\n];\n`,
  );
  write(
    'server.js',
    `// Generated decoy of ${blueprint.application}. Synthetic data only.
import { readFileSync } from 'node:fs';
import { routes } from './routes.js';
import { startDecoy } from './runtime.js';

startDecoy({
  cookie: ${js(`${auth.cookie ?? 'session'}_id`)},
  principal: { sql: ${js(accountQuery(account, login))} },
  login: {
    identityField: ${js(login.bodyFields.find((f) => !/pass/i.test(f)) ?? auth.identityField)},
    passwordField: ${js(login.bodyFields.find((f) => /pass/i.test(f)) ?? 'password')},
    message: ${js(login.errors.find((e) => e.status === 401)?.message ?? 'Sign-in failed')},
    sql: ${js(`SELECT ${account.primaryKey} AS id, ${secret.name} AS secret FROM ${account.table} WHERE ${auth.identityField} = ?`)},
  },
  register: ${js(registration(blueprint, account, secret))},
  routes,
  rules: JSON.parse(readFileSync(new URL('./monitoring-rules.json', import.meta.url), 'utf8')),
});
`,
  );
  write('package.json', JSON.stringify({ name: `${blueprint.application.toLowerCase().replace(/\W+/g, '-')}-decoy`, private: true, type: 'module' }, null, 2));
  copy('runtime.js', 'runtime.js');
  copy('shield.js', 'shield.js');
  write(
    'Dockerfile',
    `FROM node:24-alpine
WORKDIR /decoy
COPY . .
USER node
ENV HOST=0.0.0.0 PORT=8080
EXPOSE 8080
CMD ["node", ${['--permission', '--allow-fs-read=/decoy', '--max-old-space-size=96', '--disallow-code-generation-from-strings', '--disable-warning=ExperimentalWarning', '--disable-warning=SecurityWarning', '--import', '/decoy/guard/guard.js', 'server.js'].map(js).join(', ')}]
`,
  );
  write('.dockerignore', 'Dockerfile\n.dockerignore\n');
  for (const name of ['guard.js', 'guard-sqlite.js']) {
    cpSync(join(guards, name), join(directory, 'guard', name));
    files.push(`guard/${name}`);
  }

  // Website
  const session = Object.values(blueprint.components)
    .flatMap((c) => c.steps)
    .find((s) => s.s === 'session');
  copy('client.js', 'public/client.js');
  copy('renderer.js', 'public/renderer.js');
  for (const [id, component] of Object.entries(blueprint.components)) write(`public/pages/${id}.json`, JSON.stringify(component));
  write(
    'public/site.json',
    JSON.stringify({
      application: blueprint.application,
      pages: blueprint.pages.map(({ path, component, layout, authenticationRequired }) => ({ path, component, layout, authenticationRequired })),
      componentFiles: Object.keys(blueprint.components),
      helpers: blueprint.helpers,
      session: session ? { path: session.path, pick: session.pick } : null,
      loginPath: blueprint.pages.find((p) => p.forms.some((f) => f.submitsTo === login.id))?.path ?? null,
    }),
  );
  write('public/app.css', safeCss(blueprint.stylesheet));
  write(
    'public/index.html',
    `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${blueprint.application.replace(/[<>&"]/g, '')}</title>
<link rel="icon" href="data:,">
<link rel="stylesheet" href="/app.css">
</head>
<body>
<div id="root"></div>
<script type="module" src="/client.js"></script>
</body>
</html>
`,
  );

  return {
    directory,
    files: files.sort(),
    rules,
    accounts: data.accounts,
    entities: data.tables.map((t) => ({ table: t.table, entity: t.entity, rows: t.rows.length })),
    pages: blueprint.pages.map((p) => ({ path: p.path, component: p.component })),
    endpoints: blueprint.endpoints.map((e) => e.id),
    unsupported,
  };
}
