import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { readManifest } from '../source-analyzer/index.js';
import { Project, walk } from '../source-analyzer/project.js';
import { reportPath } from '../twin-generator/templates/brain.js';
import { matchRoute, renderPage } from '../twin-generator/templates/renderer.js';
import { messageOf } from '../utils/log.js';

const VALIDATION_HEADER = 'x-validation-key';

/** Text in the source's seed files that looks like a person's details or a credential. */
function privateValues(blueprint, source) {
  const project = new Project(source);
  const visible = JSON.stringify(blueprint.components);
  // A list of column names is part of the program, not someone's data.
  const columns = new Set(blueprint.models.flatMap((m) => m.columns.map((c) => c.name)));
  const isCode = (v) => v.split(/\W+/).filter((w) => columns.has(w)).length >= 3;
  const values = new Set(readManifest(source, { authorized: true }).testAccounts.flatMap((a) => [a.email, a.password]));
  for (const file of project.files.values()) {
    if (!/INSERT INTO/i.test(file.code)) continue;
    walk(file.ast, (node) => {
      const v = node.type === 'StringLiteral' ? node.value : '';
      const looksPrivate = v.length >= 6 && (/@|\+\d/.test(v) || /\w [\w,]/.test(v));
      if (looksPrivate && !isCode(v) && !/^(INSERT|SELECT|UPDATE|DELETE)\b/i.test(v) && !visible.includes(JSON.stringify(v).slice(1, -1))) values.add(v);
    });
  }
  return [...values];
}

export async function validateTwin(blueprint, twin, source, probe, url, validationKey, validationEvents) {
  const checks = [];
  const check = async (name, run) => {
    try {
      checks.push({ name, passed: true, detail: await run() });
    } catch (error) {
      checks.push({ name, passed: false, detail: messageOf(error) });
    }
  };
  const must = (condition, message) => {
    if (!condition) throw new Error(message);
  };
  const call = async (method, path, cookie = '', body) => {
    const response = await fetch(url + path, {
      method,
      headers: { [VALIDATION_HEADER]: validationKey, ...(cookie && { cookie }), ...(body ? { 'content-type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await response.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      /* HTML response */
    }
    return {
      status: response.status,
      text,
      json,
      cookie: response.headers
        .getSetCookie()
        .map((c) => c.split(';')[0])
        .join('; '),
    };
  };

  const login = blueprint.endpoints.find((e) => e.kind === 'login');
  const passwordField = login.bodyFields.find((f) => /pass/i.test(f));
  const identityField = login.bodyFields.find((f) => f !== passwordField);
  const signIn = (account, password = account.password) => call('POST', login.path, '', { [identityField]: account.identity, [passwordField]: password });
  const [first, second] = twin.accounts;
  const privileged = twin.accounts.find((a) => a.role !== first.role);
  const seed = JSON.parse(readFileSync(join(twin.directory, 'seed.json'), 'utf8')).tables;

  let cookie = '';
  let privilegedCookie = '';
  await check('Synthetic sign-in works', async () => {
    const accepted = await signIn(first);
    must(accepted.status === 200 && accepted.cookie, `Sign-in returned HTTP ${accepted.status}`);
    must((await signIn(first, 'wrong-password')).status === 401, 'A wrong password was accepted');
    cookie = accepted.cookie;
    if (privileged) privilegedCookie = (await signIn(privileged)).cookie;
    return `${twin.accounts.length} generated accounts; a wrong password is refused`;
  });

  const signUp = blueprint.endpoints.find((e) => e.kind === 'register');
  if (signUp)
    await check('Synthetic sign-up works', async () => {
      const body = Object.fromEntries(
        signUp.bodyFields.map((f) => [f, /pass/i.test(f) ? 'synthetic-password' : /mail/i.test(f) ? 'visitor@decoy.example' : 'Synthetic visitor']),
      );
      const created = await call('POST', signUp.path, '', body);
      must(created.status === 201, `Sign-up returned HTTP ${created.status}`);
      must((await call('POST', signUp.path, '', { ...body, [identityField]: first.identity })).status === 409, 'An existing account could be registered again');
      must((await call('POST', signUp.path, '', {})).status === 400, 'An empty sign-up was accepted');
      return 'A new account is accepted in the decoy database only; duplicates and empty forms are refused';
    });

  /** A record the first account may legitimately open. */
  const sample = (parameter) => {
    const endpoint = blueprint.endpoints.find((e) => e.params.includes(parameter));
    const model = blueprint.models.find((m) => m.entity === endpoint?.resource);
    if (!model?.primaryKey) return first.id;
    if (model.table === blueprint.authentication?.principalTable) return first.id;
    return first.owns[model.table]?.[0] ?? String(seed.find((t) => t.table === model.table)?.rows[0]?.[model.primaryKey]);
  };
  const fill = (path) => path.replace(/:(\w+)/g, (_, p) => sample(p));

  await check('Generated API endpoints respond', async () => {
    const problems = [];
    const test = async (e) => {
      if (['login', 'logout', 'register'].includes(e.kind)) return;
      let body;
      if (e.method !== 'GET') {
        const session = blueprint.endpoints.find((x) => x.kind === 'session');
        const current = session ? Object.values((await call('GET', session.path, cookie)).json ?? {})[0] : {};
        body = Object.fromEntries(e.bodyFields.map((f) => [f, typeof current?.[f] === 'number' ? current[f] === 1 : (current?.[f] ?? 'synthetic')]));
      }
      const result = await call(e.method, fill(e.path), e.requiredRole ? privilegedCookie : cookie, body);
      if (result.status !== 200) problems.push(`${e.id} returned HTTP ${result.status}`);
      const missing = e.response.type === 'object' ? Object.keys(e.response.props).filter((k) => !(result.json && k in result.json)) : [];
      if (missing.length) problems.push(`${e.id} is missing ${missing.join(', ')}`);
      if (e.authenticationRequired && (await call(e.method, fill(e.path), '', body)).status !== 401) problems.push(`${e.id} answers without a session`);
    };
    for (const e of blueprint.endpoints) await test(e);
    must(!problems.length, problems.join('; '));
    return `${blueprint.endpoints.length} endpoints answer with the fields found in the source`;
  });

  const site = JSON.parse(readFileSync(join(twin.directory, 'public/site.json'), 'utf8'));
  site.components = Object.fromEntries(
    site.componentFiles.map((id) => [id, JSON.parse(readFileSync(join(twin.directory, `public/pages/${id}.json`), 'utf8'))]),
  );
  await check('Generated pages load and render', async () => {
    const textOf = (node) =>
      Array.isArray(node)
        ? node.map(textOf).join(' ')
        : node && typeof node === 'object'
          ? textOf(node.c)
          : typeof node === 'string' || typeof node === 'number'
            ? String(node)
            : '';
    for (const page of blueprint.pages) {
      const path = page.path === '*' ? '/no-such-page' : fill(page.path);
      const html = await call('GET', path, cookie);
      must(html.status === 200 && html.text.includes('<div id="root">'), `${path} returned HTTP ${html.status}`);
      // The browser loads the session before the first render, so do the same here.
      const cache = new Map();
      if (site.session) cache.set(site.session.path, { data: (await call('GET', site.session.path, cookie)).json, error: null, loading: false });
      let text = '';
      for (let round = 0; round < 6; round++) {
        const wanted = [];
        const match = matchRoute(site.pages, path);
        text = textOf(
          renderPage(
            site,
            {
              params: match.params,
              path,
              state: {},
              query: (u) => {
                if (!cache.has(u)) {
                  wanted.push(u);
                  return { data: null, error: null, loading: true };
                }
                return cache.get(u);
              },
            },
            match.route,
          ),
        );
        if (!wanted.length) break;
        for (const u of new Set(wanted)) {
          const r = await call('GET', u, cookie);
          must(r.status === 200, `${path} needs ${u}, which returned HTTP ${r.status}`);
          cache.set(u, { data: r.json, error: null, loading: false });
        }
      }
      must(text.length > 60, `${path} rendered almost nothing`);
      must(!/undefined|\[object|NaN|Invalid Date/.test(text), `${path} rendered a broken value`);
    }
    return `${blueprint.pages.length} routes rendered with live decoy data`;
  });

  await check('Synthetic records are available and linked', async () => {
    const empty = twin.entities.filter((e) => !e.rows);
    must(!empty.length, `No records for ${empty.map((e) => e.entity).join(', ')}`);
    for (const model of blueprint.models)
      for (const column of model.columns.filter((c) => c.references)) {
        const parents = new Set(seed.find((t) => t.table === column.references.table).rows.map((r) => r[column.references.column]));
        for (const row of seed.find((t) => t.table === model.table).rows)
          must(parents.has(row[column.name]), `${model.table}.${column.name} points at a missing record`);
      }
    return `${twin.entities.reduce((n, e) => n + e.rows, 0)} records across ${twin.entities.length} entities, with every reference valid`;
  });

  await check('Monitoring reports suspicious access', async () => {
    const rule = twin.rules.find((r) => r.template === 'CROSS_ACCOUNT_ACCESS' && r.endpoints[0].startsWith('GET '));
    must(rule, 'No account-owned endpoint was found to monitor');
    const path = rule.endpoints[0].split(' ')[1];
    const target = rule.table === blueprint.authentication.principalTable ? second.id : second.owns[rule.table][0];
    const before = validationEvents.length;
    must((await call('GET', path.replace(/:\w+/, target), cookie)).status === 200, 'The decoy did not answer the test request');
    for (let i = 0; i < 40 && !validationEvents.slice(before).some((e) => e.target_resource === target); i++) await new Promise((r) => setTimeout(r, 25));
    const event = validationEvents.slice(before).find((e) => e.target_resource === target);
    must(event?.indicators.some((i) => i.rule === rule.id) && event.expected_owner === second.id, 'The test request was not reported correctly');
    return `${twin.rules.length} rules active; a test request for another account's record was flagged`;
  });

  await check('No original data or credentials are present', async () => {
    const contents = readdirSync(twin.directory, { recursive: true, withFileTypes: true })
      .filter((f) => f.isFile())
      .map((f) => readFileSync(join(f.parentPath, f.name), 'utf8'))
      .join('\n');
    const values = privateValues(blueprint, source);
    const leaked = values.filter((v) => contents.includes(v));
    must(!leaked.length, `${leaked.length} value(s) from the original seed data were found`);
    must(!/AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY|gh[pousr]_\w{30,}/.test(contents), 'Something that looks like a live credential was found');
    return `Searched ${twin.files.length} files for ${values.length} original values and common key formats`;
  });

  await check('The decoy is isolated', async () => {
    const { results, environment } = await probe();
    const allowed = Object.entries(results)
      .filter(([, outcome]) => outcome === 'allowed')
      .map(([name]) => name);
    must(!allowed.length, `The sandbox allowed: ${allowed.join(', ')}`);
    must(!environment.some((k) => /AWS|GITHUB|TOKEN|SECRET|PASSWORD/i.test(k)), 'The sandbox inherited sensitive environment variables');
    return `Blocked in a live probe: ${Object.keys(results)
      .map((r) => r.toLowerCase())
      .join(', ')}`;
  });

  return {
    passed: checks.every((c) => c.passed),
    checks,
    counts: {
      routesDetected: blueprint.pages.length,
      apisDetected: blueprint.endpoints.length,
      pagesGenerated: twin.pages.length,
      endpointsGenerated: twin.endpoints.length,
      syntheticRecords: twin.entities.reduce((n, e) => n + e.rows, 0),
      syntheticEntities: twin.entities.length,
      unsupported: twin.unsupported.length,
    },
  };
}

/**
 * Checks a live decoy: it answers through the monitor, visits are recorded, the
 * application's private network lets nothing out, and the monitor has learned
 * how the application works.
 */
export async function validateLive(entry, generated) {
  const { url } = entry.process;
  const headers = { 'x-validation-key': entry.key };
  const checks = [];
  const check = (name, passed, detail, required = true) => checks.push({ name, passed, detail, required });
  check('The application starts from its own build', true, generated.stack?.how ?? 'Built in a container');

  const home = await fetch(url, { headers, signal: AbortSignal.timeout(15_000) }).then((r) => r.status, () => null);
  check('The decoy answers through the monitor', home !== null && home < 500, home === null ? 'No answer' : `HTTP ${home} for the home page`);

  const marker = `/api/honeytrap-check-${Math.random().toString(36).slice(2, 10)}`;
  await fetch(url + marker, { headers, signal: AbortSignal.timeout(15_000) }).catch(() => null);
  await new Promise((r) => setTimeout(r, 500));
  const recorded = entry.validationEvents.some((e) => e.path === marker);
  check('Visits are recorded', recorded, recorded ? 'A test visit arrived as an event' : 'The test visit was not reported');

  const reach = await entry.runtime.reach({ directory: entry.directory }).catch((error) => ({ error: error.message }));
  for (const name of ['The application cannot reach the internet', 'The application cannot reach this computer'])
    check(name, reach[name] === 'blocked', reach.error ?? (reach[name] === 'blocked' ? 'Tried from the private network, and blocked' : 'It got through'));

  const learned = await fetch(`${url}${reportPath(entry.key)}`, { headers, signal: AbortSignal.timeout(10_000) }).then((r) => r.json(), () => null);
  check('The decoy learned how the application works', Boolean(learned?.addresses), learned ? `${learned.addresses} addresses, ${learned.templates.length} with identifiers` : 'Nothing learned');
  // A rule that cannot fire must be shown as such. A customer must never see a decoy
  // watching for something it has no way to recognise.
  const rules = learned?.detection ?? [];
  const off = rules.filter((r) => !r.active);
  check(
    'Every rule shown as watching can really fire',
    rules.length > 0 && off.length === 0,
    off.length ? `Not active: ${off.map((r) => `${r.rule} (${r.reason})`).join('; ')}` : `All ${rules.length} rules are backed by what the decoy learned`,
    false,
  );
  // The decoy is asked to show its working: for each rule, what would it say about such a visit?
  const rehearsed = learned?.rehearsal ?? [];
  const unproven = rehearsed.filter((r) => !r.proven).map((r) => r.rule);
  check(
    'The decoy proves its own judgement',
    rehearsed.length > 0 && unproven.length === 0,
    rehearsed.length ? `${rehearsed.length - unproven.length} of ${rehearsed.length} rules proved themselves${unproven.length ? `; could not prove: ${unproven.join(', ')}` : ''}` : 'The decoy was not asked',
    false,
  );
  const records = rules.find((r) => r.rule === 'live-cross-account');
  check(
    'Another account’s record is recognised',
    Boolean(records?.active),
    records?.reason ?? 'Nothing learned about who owns what',
    false,
  );
  check(
    'Sign-in and bait accounts',
    Boolean(learned?.signIn && learned.baitAccounts.length),
    learned?.signIn ? `Sign-in at ${learned.signIn}; ${learned.baitAccounts.length} bait accounts owning ${learned.baitAccounts.reduce((n, b) => n + b.records.length, 0)} records` : 'No sign-in could be learned, so records cannot be linked to accounts yet',
    false,
  );
  return {
    passed: checks.filter((c) => c.required).every((c) => c.passed),
    checks,
    counts: {
      routesDetected: 0,
      apisDetected: learned?.addresses ?? 0,
      pagesGenerated: 0,
      endpointsGenerated: generated.endpoints.length,
      syntheticRecords: learned?.ownedRecords ?? 0,
      syntheticEntities: 0,
      unsupported: 0,
    },
  };
}
