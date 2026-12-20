import { ownershipFacts } from '../repair/owner.js';
import { bodyFor, requestCode, testFile, testHead } from './common.js';

/** An address where an owner can see the record, so a change by somebody else shows. */
function readerOf({ analyzer, route, endpoint }) {
  for (const other of analyzer.routes) {
    if (other === route || other.method !== 'GET') continue;
    const about = analyzer.describe(other);
    if (about.resource !== endpoint.resource) continue;
    if (about.params.length === 1 && analyzer.lookupOf(other)) return { path: other.path, parameter: about.params[0] };
  }
  const parent = endpoint.path.slice(0, endpoint.path.indexOf('/:'));
  const list = analyzer.routes.find((r) => r.method === 'GET' && r.path === parent);
  return list ? { path: parent, parameter: null } : null;
}

export const idor = {
  suites: (context) => (context.endpoint.method === 'GET' ? { exploit: 'exploit.test.js', access: 'access.test.js' } : { exploit: 'write.exploit.test.js', access: 'write.access.test.js' }),

  inspect(context) {
    const { analyzer, route, endpoint, target } = context;
    const ownership = analyzer.inspectOwnership(route);
    const model = analyzer.models.find((m) => m.entity === endpoint.resource);
    const ownerColumn = model?.owner?.column ?? (model && model.table === analyzer.principalTable ? model.primaryKey : null);
    const write = endpoint.method !== 'GET';
    const reader = write ? readerOf(context) : null;
    return {
      state: ownership.state,
      file: route.handler.file,
      node: route.handler.node,
      name: endpoint.handler,
      line: endpoint.line,
      checks: ownership.checks,
      evidence: null,
      cause: null,
      problem: write && !reader ? 'No address shows the record to its owner, so a change could not be observed' : null,
      config: { reader, parameter: endpoint.params[0], bodies: [1, 2, 3].map((n) => bodyFor(endpoint.bodyFields, model, n)) },
      destructive: write,
      sink: { kind: 'record' },
      facts: {
        owner_column: ownerColumn ? `${model.table}.${ownerColumn}` : null,
        ownership_enforced: ownership.enforced,
        ownership_state: ownership.state,
        ownership_checks: ownership.checks,
        ineffective_checks: ownership.ineffective,
        changes_record: ownership.changesRecord,
        query: ownership.resourceQuery?.sql ?? null,
        query_filters: ownership.resourceQuery?.filters.map((f) => `${f.table}.${f.column}`) ?? null,
        accounts: target.manifest.testAccounts.map((t) => ({ user_id: t.userId, resource: t.resources[target.resourceKey] ?? t.userId })),
      },
    };
  },

  guidance(context) {
    const { variable, owner, account } = ownershipFacts(context);
    return variable && owner ? `The record is in "${variable}", its owner is "${variable}.${owner}", and the signed-in account is "${account}".` : '';
  },

  regression({ endpoint, target }, { config }) {
    const { resourceKey, manifest } = target;
    const write = endpoint.method !== 'GET';
    const file = testFile(manifest, `${(resourceKey || 'record').replaceAll('_', '-')}-${write ? `${endpoint.method.toLowerCase()}-` : ''}ownership.test.js`);
    if (!file) return null;
    const input = { from: 'path', name: endpoint.params[0] };
    return {
      path: file.path,
      content: `${testHead(`one account must never ${write ? 'change' : 'receive'} another account's record.`, file)}
const [first, second] = testAccounts.map((a) => ({ ...a, record: a.resources['${resourceKey}'] ?? a.userId }));

async function ${write ? 'change' : 'open'}(account, value) {
  const cookie = await signIn(account);
  return ${requestCode({ endpoint, input, body: config.bodies[0] })};
}

${
  write
    ? `async function see(account) {
  const response = await fetch(\`\${base}${config.reader.path.replace(/:\w+/, '${encodeURIComponent(account.record)}')}\`, { headers: { cookie: await signIn(account) } });
  return response.text();
}

test("an account cannot change another account's record", { skip: !base }, async () => {
  const before = await see(second);
  assert.ok([403, 404].includes((await change(first, second.record)).status));
  assert.equal(await see(second), before);
});

test('an account can still change its own record', { skip: !base }, async () => {
  assert.ok((await change(first, first.record)).status < 300);
});
`
    : `test('each account can open its own record', { skip: !base }, async () => {
  assert.equal((await open(first, first.record)).status, 200);
  assert.equal((await open(second, second.record)).status, 200);
});

test("an account is refused another account's record", { skip: !base }, async () => {
  const response = await open(first, second.record);
  assert.ok([403, 404].includes(response.status));
  assert.notEqual(await response.text(), await (await open(second, second.record)).text());
});
`
}`,
    };
  },
};
