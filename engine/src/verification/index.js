import { spawn } from 'node:child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { config } from '../config.js';
import { bareEnvironment, sandboxArguments, startSandbox } from '../security/sandbox.js';

const here = dirname(fileURLToPath(import.meta.url));
const { workspaces } = config;

/** A path inside a workspace. Anything that would leave it is refused. */
export function inside(directory, path) {
  const full = resolve(directory, path);
  if (!full.startsWith(resolve(directory) + sep)) throw new Error('That path is outside the workspace');
  return full;
}

/** Copies the target into its own folder. Databases, secrets, builds and the frontend stay behind. */
export function createWorkspace(name, source, files = []) {
  const directory = inside(workspaces, name);
  rmSync(directory, { recursive: true, force: true });
  cpSync(source, directory, {
    recursive: true,
    filter: (path) => {
      const within = relative(source, path).replaceAll('\\', '/');
      return (
        !/(^|\/)(node_modules|dist|\.git|\.env[^/]*)(\/|$)/.test(within) && !/^frontend(\/|$)/.test(within) && !/\.(db|db-\w+|sqlite)$/.test(basename(path))
      );
    },
  });
  // A deployed source is read-only, and that setting is copied along with the files.
  for (const entry of readdirSync(directory, { recursive: true, withFileTypes: true })) if (entry.isFile()) chmodSync(join(entry.parentPath, entry.name), 0o644);
  for (const { path, content } of files) {
    const target = inside(directory, path);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, content);
  }
  // Copies outside the project folder cannot find its packages by walking up, so link them.
  const position = relative(config.root, directory);
  if (position.startsWith('..') || isAbsolute(position)) symlinkSync(config.nodeModules, join(directory, 'node_modules'), 'junction');
  return directory;
}

export function removeWorkspaces({ workflowId } = {}) {
  rmSync(workflowId ? inside(workspaces, workflowId) : workspaces, { recursive: true, force: true });
  return {};
}

/** Starts an isolated copy with a fresh in-memory database of synthetic data. */
export function startCopy(directory, manifest) {
  return startSandbox({ directory, entry: manifest.entry, env: { PORT: '0', DATABASE_PATH: ':memory:' }, readable: [config.nodeModules].filter(existsSync) });
}

/**
 * Runs one test file under the sandbox rules, allowed to reach only the copy it
 * tests. Test files can come from the analysed repository, so they get no more
 * trust than the application itself.
 */
export function runSuite(file, label, env, baseUrl, readable = []) {
  return new Promise((done, fail) => {
    const child = spawn(
      process.execPath,
      [
        ...sandboxArguments([here, dirname(file), config.nodeModules, ...readable]),
        `--test-reporter=${pathToFileURL(join(here, 'reporter.js')).href}`,
        file,
      ],
      { env: bareEnvironment({ ...env, SANDBOX_ALLOW_PORT: new URL(baseUrl).port }), stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true },
    );
    let output = '';
    let errors = '';
    const timer = setTimeout(() => child.kill(), 60_000);
    child.stdout.on('data', (chunk) => {
      output = (output + chunk).slice(0, 2_000_000);
    });
    child.stderr.on('data', (chunk) => {
      errors = (errors + chunk).slice(-2000);
    });
    child.once('error', fail);
    child.once('close', () => {
      clearTimeout(timer);
      const tests = output.split('\n').flatMap((line) => {
        try {
          return line.trim() ? [JSON.parse(line)] : [];
        } catch {
          return [];
        }
      });
      if (!tests.length) return fail(new Error(`The ${label} suite produced no results. ${errors.slice(0, 400)}`));
      const passed = tests.filter((t) => t.passed).length;
      done({ suite: label, total: tests.length, passed, failed: tests.length - passed, tests });
    });
  });
}

function suiteEnvironment(baseUrl, { endpoint, listPath, resourceKey, manifest, config: plan }) {
  const accounts = manifest.testAccounts.slice(0, 2).map((a) => ({ ...a, resource: a.resources[resourceKey] ?? a.userId }));
  return {
    VERIFY_CONFIG: JSON.stringify({
      baseUrl,
      login: manifest.login,
      accounts,
      listPath,
      plan,
      signedIn: endpoint.authenticationRequired,
      endpoint: { method: endpoint.method, path: endpoint.path, parameter: endpoint.params[0] },
    }),
  };
}

export const runExploit = (url, target) => runSuite(join(here, 'suites', target.suites.exploit), 'Attack reproduction', suiteEnvironment(url, target), url);
export const runAccess = (url, target) => runSuite(join(here, 'suites', target.suites.access), 'Correct behaviour', suiteEnvironment(url, target), url);
export const exploitWorked = (suite) => suite.tests.some((t) => t.name.startsWith('EXPLOIT') && t.passed);

/** What ordinary requests to the endpoint return, asked in the same way before and after the patch. */
async function ordinaryAnswers(url, { endpoint, config: plan, manifest }, values) {
  const { input, params = {} } = plan;
  const [{ email, password }] = manifest.testAccounts;
  const signedIn = await fetch(url + manifest.login.path, { method: manifest.login.method, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password }) });
  const cookie = signedIn.headers
    .getSetCookie()
    .map((c) => c.split(';')[0])
    .join('; ');
  const ask = async (value, path = endpoint.path) => {
    const address = path.replace(/:(\w+)/g, (_, name) => encodeURIComponent(input.from === 'path' && input.name === name ? value : (params[name] ?? 'test')));
    const response = await fetch(`${url}${address}${input.from === 'query' ? `?${input.name}=${encodeURIComponent(value)}` : ''}`, { headers: { cookie }, redirect: 'manual' });
    // Error pages name folders, which differ between the two copies, so there only the status counts.
    const text = await response.text();
    return response.status < 400 ? `${response.status} ${text}` : String(response.status);
  };
  if (!values) {
    // Words the application itself uses, so that the requests find something.
    const overview = await ask('', input.from === 'path' ? endpoint.path.replace(/\/:\w+.*$/, '') : endpoint.path);
    const texts = [...overview.matchAll(/:\s*"([^"\\]{2,60})"/g)].map((m) => m[1]);
    const ids = input.from === 'path' ? [...overview.matchAll(/"(?:_?id|slug|name|code)"\s*:\s*"?([^",}]+)/gi)].map((m) => m[1]) : texts.flatMap((t) => t.split(/\W+/)).filter((w) => w.length > 2);
    values = (plan.files ?? [...new Set(ids)].slice(0, 5)).concat('no-such-value', plan.quoted === false ? '1' : 'a b');
  }
  return new Map(await Promise.all(values.map(async (v) => [v, await ask(v)])));
}

/**
 * Runs the same suites against an untouched copy and a patched copy, both made
 * fresh from the source. It reports what happened; the verdict is not made here.
 */
export async function testPatch({ source, workflowId, files, regressionTest, target }) {
  const { manifest, config: plan } = target;
  // Without honeytrap.json there is no way to start a copy, and the caller checks the patch by reading instead.
  if (!manifest?.entry) throw new Error('NO_COPY: The repository has no honeytrap.json that says how to start a copy, so the patch cannot be run');
  const original = createWorkspace(join(workflowId, 'verify-original'), source);
  const patched = createWorkspace(join(workflowId, 'verify-patched'), source, files);
  // The new regression test also runs on the original, where it has to fail.
  const added = files.find((f) => f.path === regressionTest);
  const regression = added ? createWorkspace(join(workflowId, 'verify-regression'), source, [added]) : null;
  // The query or the file name goes through code other requests use too, so their answers are compared.
  const compared = Boolean(plan?.input) && target.endpoint.method === 'GET';
  let ordinary = null;

  const measure = async (directory) => {
    let copy = null;
    const fresh = async () => {
      await copy?.stop();
      copy = await startCopy(directory, manifest);
    };
    // Suites that change records each start with untouched data.
    const run = async (work) => {
      if (!copy || target.destructive) await fresh();
      return work(copy.url, { BASE_URL: copy.url });
    };
    try {
      const side = {
        exploit: await run((url) => runExploit(url, target)),
        access: await run((url) => runAccess(url, target)),
        // The application's own tests come from the untouched source, so a patch cannot weaken them.
        functional: manifest.tests ? await run((url, env) => runSuite(join(original, manifest.tests), 'Existing behaviour', env, url, [original])) : null,
        regression: regression ? await run((url, env) => runSuite(join(regression, regressionTest), 'New regression test', env, url, [regression])) : null,
        unchanged: null,
      };
      if (compared) {
        const answers = await run((url) => ordinaryAnswers(url, target, ordinary && [...ordinary.keys()]));
        if (!ordinary) ordinary = answers;
        else {
          // What ended in a server error before was not a working request, so it has nothing to keep.
          const tests = [...answers].filter(([value]) => !ordinary.get(value).startsWith('5')).map(([value, text]) => ({ name: `"${value}" gets the same answer as before`, passed: text === ordinary.get(value), error: text === ordinary.get(value) ? null : `It was ${ordinary.get(value).slice(0, 80)} and is now ${text.slice(0, 80)}` }));
          const passed = tests.filter((t) => t.passed).length;
          side.unchanged = { suite: 'Ordinary requests', total: tests.length, passed, failed: tests.length - passed, tests };
        }
      }
      return side;
    } finally {
      await copy?.stop();
    }
  };
  return { before: await measure(original), after: await measure(patched), directory: patched };
}
