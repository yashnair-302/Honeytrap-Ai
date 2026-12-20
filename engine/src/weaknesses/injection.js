import { clientInput } from '../source-analyzer/dynamic-sql.js';
import { checkedBefore } from '../source-analyzer/files.js';
import { bodyFor, functionAround, line, nameOfFunction, requestCode, testFile, testHead } from './common.js';

const DATABASE = new Set(['get', 'all', 'run', 'each', 'exec', 'query', 'execute', 'raw', 'unsafe', '$queryRawUnsafe', '$executeRawUnsafe']);

/** `[...].includes(name) ? name : 'fixed'` lets only listed text through, wherever it is written. */
function allowListed(analyzer, node, file) {
  if (node.type !== 'ConditionalExpression' || !['StringLiteral', 'NumericLiteral'].includes(node.alternate.type)) return null;
  const { test, consequent } = node;
  const listed = test.type === 'CallExpression' && ['includes', 'has'].includes(test.callee.property?.name) && test.callee.object?.type === 'ArrayExpression' && test.callee.object.elements.every((e) => e?.type === 'StringLiteral');
  const same = listed && test.arguments.length === 1 && analyzer.project.text(file, test.arguments[0]) === analyzer.project.text(file, consequent);
  return same ? { file: file.path, line: line(node), code: analyzer.project.text(file, node) } : null;
}

/** Statements a route reaches whose text contains something the visitor sent. */
export function readStatements({ analyzer, route }) {
  const places = [];
  const checks = [];
  let fixed = 0;
  let unread = 0;
  analyzer.reachableCalls(route.handler, analyzer.environment(route.handler), (call, env) => {
    if (!DATABASE.has(call.callee.property?.name)) return;
    const understood = analyzer.databaseCall(call, env) ?? (analyzer.dynamicSql.has(call) ? null : analyzer.directSql(call, env));
    const found = analyzer.dynamicSql.get(call);
    if (!found) {
      if (understood) fixed++;
      else if (found === null) unread++;
      return;
    }
    const pasted = [...found.holes.flatMap((h) => h.pieces.filter((p) => typeof p !== 'string').map((node) => ({ node, hole: h }))), ...found.names.map((node) => ({ node, hole: null }))];
    for (const { node, hole } of pasted) {
      const input = clientInput(analyzer, node, found.env);
      if (!input) continue;
      const check = allowListed(analyzer, node, found.origin.file) ?? checkedBefore(analyzer, found.env, call, input, ['test', 'has', 'includes', 'isInteger', 'isSafeInteger', 'match']);
      if (check) checks.push(check);
      places.push({ ...found, node, hole, input, safe: Boolean(check), file: found.origin.file, line: line(found.origin.node) });
    }
  });
  const open = places.filter((p) => !p.safe);
  return { places, open, checks, state: open.length ? 'absent' : unread ? 'unclear' : fixed || places.length ? 'enforced' : 'none' };
}

/** Two versions of the same text: a condition that is always true, and one that never is. */
export const PAIRS = {
  quoted: [
    ["zq7' OR 1=1 -- ", "zq7' OR 1=2 -- "],
    ["zq7') OR 1=1 -- ", "zq7') OR 1=2 -- "],
    ["zq7')) OR 1=1 -- ", "zq7')) OR 1=2 -- "],
    ["zq7' OR 'a' LIKE 'a", "zq7' OR 'b' LIKE 'a"],
    ["zq7') OR ('a' LIKE 'a", "zq7') OR ('b' LIKE 'a"],
    // Gets past code that escapes only the first quotation mark.
    ["'zq7' OR 1=1 -- ", "'zq7' OR 1=2 -- "],
  ],
  number: [
    ['0 AND 1=1', '0 AND 1=2'],
    ['0 OR 1=1', '0 OR 1=2'],
    ['0 OR 1=1 -- ', '0 OR 1=2 -- '],
    ['0) OR (1=1', '0) OR (1=2'],
    ['0) OR 1=1 -- ', '0) OR 1=2 -- '],
    ['99999999 AND 1=1 -- ', '99999999 AND 1=2 -- '],
  ],
  name: [['(CASE WHEN 1=1 THEN rowid ELSE -rowid END)', '(CASE WHEN 1=2 THEN rowid ELSE -rowid END)']],
};
const pairsFor = ({ quoted, name }) => PAIRS[name ? 'name' : quoted ? 'quoted' : 'number'];

export const injection = {
  suites: { exploit: 'injection.exploit.test.js', access: 'injection.access.test.js' },

  inspect(context) {
    const { analyzer, route, endpoint, target } = context;
    const { open, places, checks, state } = readStatements(context);
    const place = open[0] ?? places[0];
    const fn = place && functionAround(place.file, place.origin.node);
    const where = place && `${place.file.path}:${place.line}`;
    const inputs = [...endpoint.params.map((name) => ({ from: 'path', name })), ...endpoint.queryFields.map((name) => ({ from: 'query', name })), ...endpoint.bodyFields.map((name) => ({ from: 'body', name }))];
    const input = place?.input ?? inputs[0] ?? null;
    const evidence = open.length
      ? [...new Set(open.map((p) => `${p.file.path}:${p.line} puts "${p.input.name}" from the ${p.input.from === 'path' ? 'address' : p.input.from} straight into the text of an SQL statement${p.hole ? '' : ', as a column or table name'}`))].slice(0, 4)
      : state === 'enforced'
        ? [places.length ? 'The value is checked before it reaches the statement' : `Every SQL statement behind ${endpoint.id} has a fixed text and takes its values as parameters`]
        : state === 'unclear'
          ? ['Some SQL statements behind this endpoint are put together in a way that could not be followed']
          : ['No SQL statement uses what the visitor sends here'];
    const params = Object.fromEntries(endpoint.params.map((p) => [p, target.resource ?? 'test']));
    return {
      // Nothing that could be attacked is as good as a fixed statement.
      state: state === 'none' ? 'enforced' : state,
      file: place?.file ?? route.handler.file,
      node: fn ?? route.handler.node,
      name: place ? nameOfFunction(place.file, fn, endpoint.handler) : endpoint.handler,
      line: place?.line ?? endpoint.line,
      evidence,
      checks,
      cause: place && `${nameOfFunction(place.file, fn, 'The code')} builds its SQL by putting "${place.input.name}" into the text of the statement. The database cannot tell the visitor's text from the query, so the visitor can change what the query does.`,
      problem: input ? null : 'The endpoint takes nothing from the visitor',
      config: input && { input: { from: input.from, name: input.name }, quoted: place?.hole?.quoted ?? true, params, body: bodyFor(endpoint.bodyFields, null), pairs: pairsFor({ quoted: place?.hole?.quoted ?? true, name: place && !place.hole }), ordinary: place && (!place.hole || !place.hole.quoted) ? '1' : 'ordinary' },
      destructive: endpoint.method !== 'GET',
      place,
      sink: { kind: 'statement', place },
      where,
    };
  },

  guidance: ({ place }) =>
    place ? `Rewrite the SQL statement so that "${place.input.name}" is passed as a parameter (a question mark in the text and the value in the call). Keep wildcards such as % in the value, not in the text.` : '',

  regression({ endpoint, target }, { config }) {
    const { input } = config;
    const file = testFile(target.manifest, `${endpoint.path.split('/').filter((p) => p && !p.startsWith(':')).at(-1)}-injection.test.js`);
    return (
      file && {
        path: file.path,
        content: `${testHead('what a visitor sends must never become part of a database query.', file)}
async function send(value) {
  const cookie = await signIn(testAccounts[0]);
  const response = await ${requestCode({ endpoint, ...config })};
  return { status: response.status, text: (await response.text()).replaceAll(value, '') };
}

test('a condition in the text of "${input.name}" changes nothing', { skip: !base }, async () => {
  for (const [yes, no] of ${JSON.stringify(config.pairs)}) {
    assert.deepEqual(await send(yes), await send(no));
  }
});

test('a quotation mark in "${input.name}" is ordinary text', { skip: !base }, async () => {
  assert.ok((await send("O'Brien")).status < 500);
});
`,
      }
    );
  },
};
