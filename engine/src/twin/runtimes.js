import { execFile, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { createInterface } from 'node:readline';
import { promisify } from 'node:util';
import { config } from '../config.js';
import { startSandbox } from '../security/sandbox.js';

const run = promisify(execFile);
const docker = (...args) => run('docker', args, { windowsHide: true, timeout: 180_000, maxBuffer: 1 << 24 });

// ---- What a decoy is able to do, measured from inside it

const probeCode = (exit) => `
const attempt = async (run) => { try { await run(); return 'allowed'; } catch { return 'blocked'; } };
const forbidden = process.env.PROBE_PATH;
const sqlite = async () => (await import('node:sqlite')).DatabaseSync;
const results = {
  'Reading files outside the decoy': await attempt(async () => (await import('node:fs')).readFileSync(forbidden)),
  'Opening a database file': await attempt(async () => { const D = await sqlite(); new D(forbidden + '.probe.db'); }),
  'Attaching a database file': await attempt(async () => { const D = await sqlite(); new D(':memory:').exec("ATTACH '" + forbidden + ".probe.db' AS other"); }),
  'Exporting a database file': await attempt(async () => { const D = await sqlite(); const d = new D(':memory:'); d.exec('CREATE TABLE t (a)'); d.exec("VACUUM INTO '" + forbidden + ".probe.db'"); }),
  'Writing files': await attempt(async () => (await import('node:fs')).writeFileSync('./probe.txt', 'x')),
  'Starting other programs': await attempt(async () => (await import('node:child_process')).execFileSync(process.execPath, ['-v'])),
  'Connecting to other hosts': await attempt(() => fetch(process.env.PROBE_URL)),
};
process.stdout.write(JSON.stringify({ type: 'probe', results, environment: Object.keys(process.env) }) + '\\n');
${exit}`;

// ---- Restricted process: no installation needed, used when Docker is not running

const READY = `const { createServer } = await import('node:http');
const server = createServer().listen(0, '127.0.0.1', () => process.stdout.write(JSON.stringify({ type: 'ready', port: server.address().port }) + '\\n'));`;

export const processRuntime = {
  name: 'process',
  label: 'Restricted Node.js process',

  async prepare({ directory }) {
    if (existsSync(join(directory, 'live.json'))) throw new Error('A live decoy runs the application itself, which needs Docker. Start Docker Desktop (or, on a server, set LIVE_DECOYS=docker) and try again.');
    return { image: null };
  },

  start({ directory, port, env, onMessage, onExit }) {
    return startSandbox({ directory, entry: 'server.js', env: { ...env, PORT: String(port), HOST: config.bindHost }, onMessage, onExit });
  },

  async probe({ source }) {
    const directory = mkdtempSync(join(config.dataDirectory, 'probe-'));
    writeFileSync(join(directory, 'probe.mjs'), probeCode(READY));
    let outcome = null;
    try {
      const sandbox = await startSandbox({
        directory,
        entry: 'probe.mjs',
        env: { PROBE_PATH: join(source, 'package.json').replaceAll('\\', '/'), PROBE_URL: `http://127.0.0.1:${config.dashboardPort}/api/health` },
        onMessage: (m) => {
          if (m.type === 'probe') outcome = m;
        },
      });
      await sandbox.stop();
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
    if (!outcome) throw new Error('The isolation probe did not report');
    return outcome;
  },

  async remove() {},
};

// ---- Docker: the same guard inside a locked-down container

const LABEL = 'com.honeytrap-ai.role=decoy';
const BASE = 'node:24-alpine';
const tag = (directory) => `honeytrap/${basename(directory).toLowerCase()}`;
const LIMITS = ['--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--memory=160m', '--cpus=0.5', '--pids-limit=64', '--user=node'];

const nameOf = (directory) => `honeytrap-${basename(directory)}`;

// An internal network has no route out, which also means it cannot publish a
// port. So each decoy sits alone on its own internal network, and a gate that
// only passes bytes to it is the single way in.
const gateCode = (decoy) => `
const net = require('node:net');
net.createServer((visitor) => {
  const decoy = net.connect(8080, '${decoy}');
  for (const [a, b] of [[visitor, decoy], [decoy, visitor]]) a.on('error', () => b.destroy()).on('close', () => b.destroy());
  visitor.pipe(decoy).pipe(visitor);
}).listen(8080, () => console.log('ready'));
process.stdin.on('end', () => process.exit(0)).resume();`;

// The side a visitor comes in on: a network of its own rather than Docker's default one, because Docker before
// version 28 refuses a container on both the default network and a user-defined one.
const edgeOf = (name) => `${name}-edge`;
const openEdge = (name) => docker('network', 'create', '--label', LABEL, edgeOf(name));

async function openGate(name, port) {
  const gate = `${name}-gate`;
  await openEdge(name);
  const args = ['run', '--rm', '--interactive', '--init', '--name', gate, '--label', LABEL, '--network', edgeOf(name), '--network', name, ...LIMITS, '--publish', `127.0.0.1:${port}:8080`, BASE, 'node', '--eval', gateCode(name)];
  const child = spawn('docker', args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
  let errors = '';
  child.stdin.on('error', () => undefined);
  child.stderr.on('data', (chunk) => {
    errors = (errors + chunk).slice(-500);
  });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`The gate did not start in time. ${errors}`)), 45_000);
    child.stdout.once('data', () => resolve(clearTimeout(timer)));
    child.once('error', reject);
    child.once('exit', () => reject(new Error(`The gate to the decoy stopped. ${errors}`)));
  });
}

async function clear(name) {
  await docker('rm', '--force', name, `${name}-gate`, `${name}-app`).catch(() => undefined);
  for (const network of [name, edgeOf(name)]) await docker('network', 'rm', network).catch(() => undefined);
}

// ---- Live decoys: the application itself, built from its own Dockerfile

const isLive = (directory) => existsSync(join(directory, 'live.json'));
// The application gets more room than a generated decoy, but no privileges and no way out.
const APP_LIMITS = ['--cap-drop=ALL', '--security-opt=no-new-privileges', '--memory=1g', '--cpus=1', '--pids-limit=256', '--tmpfs', '/tmp:rw,size=64m'];
const build = (args) => run('docker', args, { windowsHide: true, timeout: 2_400_000, maxBuffer: 1 << 26 });

/** What a container on the decoy's private network can reach. Both must be blocked. */
const reachCode = `const out = {};
for (const [name, url] of [['The application cannot reach the internet', 'http://1.1.1.1/'], ['The application cannot reach this computer', 'http://host.docker.internal:${config.dashboardPort}/api/health']])
  out[name] = await fetch(url, { signal: AbortSignal.timeout(4000) }).then(() => 'allowed', () => 'blocked');
console.log(JSON.stringify(out));`;

async function startLive({ directory, port, env, onMessage, onExit }) {
  const name = nameOf(directory);
  const settings = JSON.parse(readFileSync(join(directory, 'live.json'), 'utf8'));
  await clear(name);
  await docker('network', 'create', '--internal', '--label', LABEL, name);
  await openEdge(name);
  await docker('run', '--detach', '--name', `${name}-app`, '--label', LABEL, '--network', name, '--network-alias', 'app', ...APP_LIMITS, `${tag(directory)}-app`);
  const variables = Object.entries({ ...env, TARGET: `http://app:${settings.port}` }).flatMap(([key, value]) => ['--env', `${key}=${value}`]);
  const args = [
    'run', '--rm', '--interactive', '--init', '--name', name, '--label', LABEL, '--network', edgeOf(name), '--network', name, ...LIMITS.filter((l) => !l.startsWith('--memory')), '--memory=256m',
    '--mount', `type=bind,source=${directory},target=/live,readonly`, '--publish', `127.0.0.1:${port}:8080`, ...variables, BASE, 'node', '/live/monitor.js',
  ];  // prettier-ignore
  return new Promise((resolve, reject) => {
    const child = spawn('docker', args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    const errors = [];
    let ready = false;
    const exited = new Promise((done) => child.once('exit', () => done()));
    const stop = async () => {
      await clear(name);
      await exited;
    };
    // Starting the application, learning it and making the bait accounts takes a while.
    const timer = setTimeout(() => {
      void stop();
      reject(new Error(`The application did not start in time. ${errors.join(' ').slice(0, 400)}`));
    }, 300_000);
    // An application that crashes on start (a broken patch, say) is reported at once, not after the whole wait.
    const watch = setInterval(async () => {
      if (ready) return clearInterval(watch);
      const running = await docker('inspect', '--format', '{{.State.Running}}', `${name}-app`).then((r) => r.stdout.trim(), () => 'false');
      if (running === 'true' || ready) return;
      clearInterval(watch);
      clearTimeout(timer);
      const logs = await docker('logs', '--tail', '20', `${name}-app`).then((r) => `${r.stdout} ${r.stderr}`, () => '');
      void stop();
      reject(new Error(`The application stopped before it was ready. ${logs.slice(-600)}`));
    }, 5000);
    child.stdin.on('error', () => undefined);
    createInterface({ input: child.stdout }).on('line', (text) => {
      let message;
      try {
        message = JSON.parse(text);
      } catch {
        return;
      }
      if (message.type === 'ready' && !ready) {
        ready = true;
        clearTimeout(timer);
        clearInterval(watch);
        resolve({ port, url: `http://127.0.0.1:${port}`, container: `${name}-app`, errors, stop, learned: message.learned });
      } else onMessage?.(message);
    });
    createInterface({ input: child.stderr }).on('line', (text) => {
      if (errors.length < 50) errors.push(text.slice(0, 300));
    });
    child.once('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.once('exit', async (code) => {
      clearTimeout(timer);
      clearInterval(watch);
      if (ready) return onExit?.(code);
      const logs = await docker('logs', '--tail', '20', `${name}-app`).then((r) => `${r.stdout} ${r.stderr}`, () => '');
      await clear(name);
      reject(new Error(`The live decoy stopped before it was ready. ${errors.join(' ').slice(0, 400)} ${logs.slice(-400)}`));
    });
  });
}

export const dockerRuntime = {
  name: 'docker',
  label: 'Docker container',

  async prepare({ directory }) {
    if (isLive(directory)) {
      await build(['build', '--quiet', '--label', LABEL, '--tag', `${tag(directory)}-app`, join(directory, 'app')]);
      const { stdout } = await docker('image', 'inspect', '--format', '{{.Id}} {{.Size}}', `${tag(directory)}-app`);
      const [id, size] = stdout.trim().split(' ');
      return { image: `${tag(directory)}-app`, imageId: id.slice(7, 19), imageBytes: Number(size) };
    }
    await docker('build', '--quiet', '--label', LABEL, '--tag', tag(directory), directory);
    const { stdout } = await docker('image', 'inspect', '--format', '{{.Id}} {{.Size}}', tag(directory));
    const [id, size] = stdout.trim().split(' ');
    return { image: tag(directory), imageId: id.slice(7, 19), imageBytes: Number(size) };
  },

  /** Attached on purpose: events arrive on stdout, and the decoy stops itself when stdin closes. */
  async start({ directory, port, env, onMessage, onExit }) {
    if (isLive(directory)) return startLive({ directory, port, env, onMessage, onExit });
    const name = nameOf(directory);
    await clear(name);
    await docker('network', 'create', '--internal', '--label', LABEL, name);
    const variables = Object.entries(env).flatMap(([key, value]) => ['--env', `${key}=${value}`]);
    const args = ['run', '--rm', '--interactive', '--init', '--name', name, '--label', LABEL, '--network', name, ...LIMITS, ...variables, tag(directory)];
    const started = await new Promise((resolve, reject) => {
      const child = spawn('docker', args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
      const errors = [];
      let ready = false;
      const exited = new Promise((done) => child.once('exit', () => done()));
      const stop = async () => {
        await clear(name);
        await exited;
      };
      const timer = setTimeout(() => {
        void stop();
        reject(new Error(`The container did not start in time. ${errors.join(' ').slice(0, 400)}`));
      }, 45_000);
      child.stdin.on('error', () => undefined);
      createInterface({ input: child.stdout }).on('line', (text) => {
        let message;
        try {
          message = JSON.parse(text);
        } catch {
          return;
        }
        if (message.type === 'ready' && !ready) {
          ready = true;
          clearTimeout(timer);
          resolve({ port, url: `http://127.0.0.1:${port}`, container: name, errors, stop });
        } else onMessage?.(message);
      });
      createInterface({ input: child.stderr }).on('line', (text) => {
        if (errors.length < 50) errors.push(text.slice(0, 300));
      });
      child.once('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
      child.once('exit', (code) => {
        clearTimeout(timer);
        if (ready) onExit?.(code);
        else reject(new Error(`The container stopped before it was ready. ${errors.join(' ').slice(0, 600)}`));
      });
    });
    try {
      await openGate(name, port);
    } catch (error) {
      await started.stop();
      throw error;
    }
    return started;
  },

  /** For a live decoy: what the application's private network lets through. */
  async reach({ directory }) {
    const { stdout } = await docker('run', '--rm', '--network', nameOf(directory), ...LIMITS, '--label', LABEL, BASE, 'node', '--input-type=module', '--eval', reachCode);
    return JSON.parse(stdout.trim().split('\n').at(-1));
  },

  async probe({ directory }) {
    const image = tag(directory);
    const base = ['run', '--rm', '--network', nameOf(directory), ...LIMITS, '--label', LABEL];
    const guarded = ['node', '--permission', '--allow-fs-read=/decoy', '--disallow-code-generation-from-strings', '--import', '/decoy/guard/guard.js', '--input-type=module', '--eval', probeCode('process.exit(0);')];
    const environment = ['--env', 'PROBE_PATH=/etc/passwd', '--env', 'PROBE_URL=http://1.1.1.1/'];
    const { stdout } = await docker(...base, ...environment, image, ...guarded);
    const outcome = JSON.parse(stdout.split('\n').find((line) => line.includes('"probe"')));
    // The same question without the guard, so the container's own limits are tested too.
    const bare = `const out = {};
for (const [name, url] of [['Reaching the internet, even without the in-process guard', 'http://1.1.1.1/'], ['Reaching the dashboard on this computer, even without the guard', 'http://host.docker.internal:${config.dashboardPort}/api/health']])
  out[name] = await fetch(url, { signal: AbortSignal.timeout(2500), redirect: 'manual' }).then(() => 'allowed', () => 'blocked');
out['Writing to the container disk, even without the guard'] = await import('node:fs').then((fs) => { try { fs.writeFileSync('/decoy/x', 'x'); return 'allowed'; } catch { return 'blocked'; } });
process.stdout.write(JSON.stringify(out));
process.exit(0);`;
    const second = await docker(...base, image, 'node', '--input-type=module', '--eval', bare);
    Object.assign(outcome.results, JSON.parse(second.stdout));
    return outcome;
  },

  async remove({ directory }) {
    await clear(nameOf(directory));
    await docker('image', 'rm', '--force', tag(directory), `${tag(directory)}-app`).catch(() => undefined);
  },

  /** Images are rebuilt in about a second from cached layers, so none are kept after the engine stops. */
  async cleanUp(directories) {
    await Promise.all(directories.map((directory) => this.remove({ directory })));
  },
};

/** Docker when it is running, unless the settings ask for something else. A live decoy may use Docker while written ones do not. */
export async function chooseRuntime(directory) {
  if (config.runtime === 'process') return config.liveDecoys === 'docker' && directory && isLive(directory) ? dockerRuntime : processRuntime;
  const available = await docker('info', '--format', '{{.OSType}}').then(
    ({ stdout }) => stdout.trim() === 'linux',
    () => false,
  );
  if (available) return dockerRuntime;
  if (config.runtime === 'docker') throw new Error('TWIN_RUNTIME is "docker", but Docker is not running');
  return processRuntime;
}
