export const SCENARIOS = ['idor', 'change', 'injection', 'report', 'traversal', 'profile', 'enumeration', 'denials', 'admin', 'customer'];

/** Plays an attacker, or in one scenario an ordinary customer. Paths and accounts come from the generated twin, and `base` is always the decoy. */
export async function simulateAttack(twin, base, scenario) {
  const { blueprint } = twin;
  const { accounts, rules } = twin.generated;
  const [attacker, victim] = accounts;
  const shopping = scenario === 'customer';
  const headers = { 'user-agent': `honeytrap-simulated-${shopping ? 'customer' : 'attacker'}` };
  const self = shopping ? victim : attacker;
  const login = blueprint.endpoints.find((e) => e.kind === 'login');
  const passwordField = login.bodyFields.find((f) => /pass/i.test(f));
  const identityField = login.bodyFields.find((f) => f !== passwordField);
  const signIn = (password) =>
    fetch(base + login.path, {
      method: 'POST',
      headers: { ...headers, 'content-type': 'application/json' },
      body: JSON.stringify({ [identityField]: self.identity, [passwordField]: password }),
    });

  const requests = [];
  const cookie = (await signIn(self.password)).headers
    .getSetCookie()
    .map((c) => c.split(';')[0])
    .join('; ');
  const visit = async (path, method = 'GET', body) => {
    const response = await fetch(base + path, { method, headers: { ...headers, cookie, ...(body && { 'content-type': 'application/json' }) }, body: body && JSON.stringify(body) });
    requests.push({ path: method === 'GET' ? path : `${method} ${path}`, status: response.status });
  };

  const accountTable = blueprint.authentication.principalTable;
  const crossing = rules.filter((r) => r.template === 'CROSS_ACCOUNT_ACCESS');
  const guarded = crossing.filter((r) => r.endpoints[0].startsWith('GET '));
  const changeable = crossing.find((r) => /^(PUT|PATCH|DELETE) /.test(r.endpoints[0]) && r.table !== accountTable);
  const owned = guarded.find((r) => r.table !== accountTable);
  const profile = guarded.find((r) => r.table === accountTable);
  const pathOf = (rule, id) => rule.endpoints[0].split(' ')[1].replace(/:\w+/, id);

  if (shopping) {
    // What the application's own pages ask for: lists, public pages and the customer's own records.
    const lists = blueprint.endpoints.filter((e) => e.method === 'GET' && !e.params.length && !e.administrative && ['read', 'session'].includes(e.kind)).slice(0, 4);
    for (const e of lists) await visit(e.path);
    if (owned) for (const id of victim.owns[owned.table].slice(0, 2)) await visit(pathOf(owned, id));
    for (const e of lists) await visit(e.path);
  } else if (scenario === 'idor' && owned) {
    await visit(pathOf(owned, attacker.owns[owned.table][0]));
    await visit(pathOf(owned, victim.owns[owned.table].at(-1)));
  } else if (scenario === 'change' && changeable) {
    const endpoint = blueprint.endpoints.find((e) => e.id === changeable.endpoints[0]);
    const body = endpoint.method === 'DELETE' ? undefined : Object.fromEntries(endpoint.bodyFields.map((f) => [f, 'Changed by a stranger']));
    await visit(pathOf(changeable, victim.owns[changeable.table].at(-1)), endpoint.method, body);
  } else if (scenario === 'report') {
    const open = blueprint.endpoints.find((e) => e.administrative && !e.requiredRole && e.method === 'GET' && !e.params.length);
    if (!open) throw new Error('Every administrative function of this application checks the role');
    await visit(open.path);
  } else if (scenario === 'traversal') {
    const files = blueprint.endpoints.find((e) => e.response.type === 'file' && e.method === 'GET');
    if (!files) throw new Error('This application opens no files by a name the visitor sends');
    const way = encodeURIComponent('../../etc/passwd');
    await visit(files.params.length ? files.path.replace(/:\w+/, way) : `${files.path}?${files.queryFields[0]}=${way}`);
  } else if (scenario === 'profile' && profile) {
    await visit(pathOf(profile, attacker.id));
    await visit(pathOf(profile, victim.id));
  } else if (scenario === 'enumeration' && owned) {
    const own = attacker.owns[owned.table][0];
    for (let i = 1; i <= 5; i++)
      await visit(
        pathOf(
          owned,
          own.replace(/\d+$/, (n) => String(Number(n) + 800 + i)),
        ),
      );
  } else if (scenario === 'denials') {
    for (let i = 0; i < 4; i++) requests.push({ path: login.path, status: (await signIn(`guess-${i}`)).status });
  } else if (scenario === 'admin') {
    await visit(blueprint.endpoints.find((e) => e.requiredRole)?.path ?? '/api/admin');
    await visit('/admin');
  } else if (scenario === 'injection') {
    const probe = encodeURIComponent("1' OR 1=1 --");
    const search = blueprint.endpoints.find((e) => e.method === 'GET' && e.pastesSql && e.queryFields.length) ?? blueprint.endpoints.find((e) => e.method === 'GET' && e.queryFields.length);
    const open = blueprint.endpoints.find((e) => e.method === 'GET' && !e.authenticationRequired && e.params.length)?.path ?? owned?.endpoints[0].split(' ')[1];
    await visit(search ? `${search.path.replace(/:\w+/, '1')}?${search.queryFields[0]}=${probe}` : open.replace(/:\w+/, probe));
  } else throw new Error('This application has no endpoint for that scenario');
  return { scenario, requests };
}
