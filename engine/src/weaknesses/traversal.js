import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, posix } from 'node:path';
import { inspectFiles } from '../source-analyzer/files.js';
import { functionAround, nameOfFunction, requestCode, testFile, testHead } from './common.js';

/** A file inside the application but outside the folder, with a line that proves it was read. */
function outsideFile(root, folder, suffix) {
  for (const name of ['package.json', 'honeytrap.json', 'README.md']) {
    if (!existsSync(join(root, name)) || posix.dirname(name) === folder || !name.endsWith(suffix)) continue;
    const marker = readFileSync(join(root, name), 'utf8')
      .split('\n')
      .map((l) => l.trim())
      .find((l) => l.length > 8);
    if (marker) return { name, marker, way: posix.relative(folder, name).slice(0, -suffix.length || undefined) };
  }
  return null;
}

/** Spellings of the same way out. The last two get past code that removes "../" only once. */
const waysTo = (way) => [way, way.replaceAll('/', '\\'), `../${way}`, way.replaceAll('../', '....//')];

export const traversal = {
  suites: { exploit: 'traversal.exploit.test.js', access: 'traversal.access.test.js' },

  inspect({ analyzer, route, endpoint, target }) {
    const { state, places, open, checks } = inspectFiles(analyzer, route);
    const place = open[0] ?? places[0];
    const fn = place && (functionAround(place.file, place.part) ?? place.fn);
    const { root } = analyzer.project;
    const files =
      place?.folder && existsSync(join(root, place.folder))
        ? readdirSync(join(root, place.folder), { withFileTypes: true })
            .filter((f) => f.isFile() && !f.name.startsWith('.') && f.name.endsWith(place.suffix))
            .map((f) => f.name.slice(0, f.name.length - place.suffix.length))
        : [];
    const outside = place?.folder ? outsideFile(root, place.folder, place.suffix) : null;
    const problem = !place
      ? null
      : !place.folder
        ? 'The folder the files come from could not be told from the code'
        : !files.length
          ? `The folder ${place.folder} has no file to test with`
          : !outside
            ? 'There is no harmless file outside the folder to try'
            : null;
    return {
      state: state === 'none' ? 'enforced' : state,
      file: place?.file ?? route.handler.file,
      node: fn ?? route.handler.node,
      name: place ? nameOfFunction(place.file, fn, endpoint.handler) : endpoint.handler,
      line: place?.line ?? endpoint.line,
      evidence: open.length
        ? [`${place.file.path}:${place.line} opens a file by the name "${place.input.name}" that the visitor sends`, 'Nothing keeps the name inside the folder it is meant for, so ".." leads out of it']
        : [places.length ? 'The name is kept inside its folder' : 'This endpoint opens no file by a name the visitor sends'],
      checks,
      cause: place && `${nameOfFunction(place.file, fn, 'The code')} joins a folder with "${place.input.name}" from the visitor and opens the result. A name with ".." in it leads out of ${place.folder ?? 'the folder'}, to files that were never meant to be public.`,
      problem,
      config:
        place && !problem
          ? { input: { from: place.input.from, name: place.input.name }, good: files[0], files: files.slice(0, 5), ways: waysTo(outside.way), marker: outside.marker, params: {}, body: {} }
          : null,
      destructive: false,
      place,
      sink: { kind: 'file', place },
    };
  },

  guidance: ({ place }) => (place ? `Make sure the name "${place.input.name}" cannot leave its folder. Do not change which files can be opened otherwise.` : ''),

  regression({ endpoint, target }, { config }) {
    const file = testFile(target.manifest, `${endpoint.path.split('/').filter((p) => p && !p.startsWith(':')).at(-1)}-traversal.test.js`);
    return (
      file && {
        path: file.path,
        content: `${testHead('a visitor must never read files outside the folder that is meant for them.', file)}
async function open(value) {
  const cookie = await signIn(testAccounts[0]);
  return ${requestCode({ endpoint, ...config })};
}

test('a file that is meant for visitors opens', { skip: !base }, async () => {
  assert.equal((await open(${JSON.stringify(config.good)})).status, 200);
});

test('a name with ".." does not lead out of the folder', { skip: !base }, async () => {
  for (const way of ${JSON.stringify(config.ways)}) {
    assert.ok(!(await (await open(way)).text()).includes(${JSON.stringify(config.marker)}), way);
  }
});
`,
      }
    );
  },
};
