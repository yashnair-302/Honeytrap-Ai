import { inspectOwnership } from '../source-analyzer/ownership.js';
import { adminOf, bodyFor, line, requestCode, testFile, testHead } from './common.js';

export const role = {
  suites: { exploit: 'role.exploit.test.js', access: 'role.access.test.js' },

  inspect({ analyzer, route, endpoint, target }) {
    const { enforced, checks, ineffective, sinks } = inspectOwnership(analyzer, route, { privilegeOnly: true });
    const admin = adminOf(target.manifest);
    const state = enforced ? 'enforced' : sinks && !route.unresolved?.length ? 'absent' : 'unclear';
    const signedIn = route.middleware.filter((m) => m.kind === 'authentication').map((m) => m.name);
    const model = analyzer.models.find((m) => m.entity === endpoint.resource);
    const values = endpoint.params.length ? target.manifest.testAccounts.slice(0, 2).map((a) => a.resources[model?.table] ?? a.userId) : ['', ''];
    return {
      state,
      file: route.file,
      node: route.call,
      name: endpoint.handler,
      line: line(route.call),
      evidence: [
        signedIn.length ? `Sign-in is required by ${signedIn.join(', ')}` : 'No middleware requires sign-in',
        ...(enforced ? [] : [ineffective.length ? `"${ineffective[0].code}" in ${ineffective[0].file}:${ineffective[0].line} looks at the role, but does not stop the request in time` : 'Nothing in the middleware or the handler asks what role the account has']),
        ...(endpoint.administrative && !endpoint.requiredRole ? [`${endpoint.id} is administrative: ${/admin|internal|staff|office|management/i.test(endpoint.path) ? 'its address says so' : `it returns ${endpoint.resource ?? 'record'} data of every account`}`] : []),
      ],
      checks,
      cause: `${endpoint.id} is meant for administrators, but ${signedIn.length ? 'it only asks whether somebody is signed in, not who it is' : 'it does not even ask for a sign-in'}. Every customer can use it.`,
      problem: admin ? null : 'honeytrap.json has no administrator among its test accounts, so it cannot be shown that administrators keep their access. Add one with "role": "admin"',
      config: admin && { admin, values, body: bodyFor(endpoint.bodyFields, model), parameter: endpoint.params[0] ?? null },
      destructive: endpoint.method !== 'GET',
      sink: { kind: 'operation' },
    };
  },

  guidance: () => 'Refuse accounts that are not administrators with HTTP 403 before anything else happens in this function.',

  regression({ endpoint, target }, { config }) {
    const file = testFile(target.manifest, `${endpoint.path.split('/').filter((p) => p && !p.startsWith(':')).slice(-2).join('-')}-role.test.js`);
    const value = JSON.stringify(config.values[1]);
    const input = config.parameter ? { from: 'path', name: config.parameter } : null;
    return (
      file && {
        path: file.path,
        content: `${testHead('administrative functions are for administrators only.', file)}
async function use(account, value) {
  const cookie = await signIn(account);
  return ${requestCode({ endpoint, input, body: config.body })};
}
const isAdmin = (a) => /admin/i.test(\`\${a.role ?? ''} \${a.label}\`);

test('a customer is refused', { skip: !base }, async () => {
  assert.ok([401, 403, 404].includes((await use(testAccounts.find((a) => !isAdmin(a)), ${value})).status));
});

test('an administrator is let in', { skip: !base }, async () => {
  assert.ok((await use(testAccounts.find(isAdmin), ${value})).status < 300);
});
`,
      }
    );
  },
};
