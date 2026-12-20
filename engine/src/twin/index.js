import { randomBytes } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { reproduceOnDecoy } from '../audit/decoy.js';
import { config } from '../config.js';
import { generateTwin } from '../twin-generator/index.js';
import { generateLive } from '../twin-generator/live.js';
import { reportPath } from '../twin-generator/templates/brain.js';
import { chooseRuntime } from './runtimes.js';
import { validateLive, validateTwin } from './validate.js';

const PORTS = 10;
const valid = (id) => {
  if (!/^twin_\w{1,40}$/.test(id)) throw new Error('Invalid twin identifier');
  return id;
};
const folder = (id) => join(config.decoyDirectory, valid(id));

/** Generates decoys and keeps them running, each one isolated and on its own port. */
export class Twins {
  running = new Map();
  built = new Set();

  constructor(notify) {
    this.notify = notify;
  }

  /** From the source when the code reader understands it, otherwise the application itself, run in isolation. */
  generate({ id, blueprint, options, source }) {
    return blueprint.decoyMode === 'live' ? generateLive(blueprint, folder(id), source, options) : generateTwin(blueprint, folder(id), options);
  }

  freePort() {
    const used = new Set([...this.running.values()].map((t) => t.port));
    for (let port = config.decoyPort; port < config.decoyPort + PORTS; port++) if (!used.has(port)) return port;
    throw new Error(`At most ${PORTS} decoys can run at once. Stop one first.`);
  }

  async runtime() {
    const runtime = await chooseRuntime();
    return { name: runtime.name, label: runtime.label };
  }

  async start({ id }) {
    await this.stop({ id });
    const directory = folder(id);
    const runtime = await chooseRuntime(directory);
    const key = randomBytes(18).toString('hex');
    const entry = { port: this.freePort(), process: null, runtime, key, validationEvents: [], directory };
    this.running.set(id, entry);
    try {
      const package_ = await runtime.prepare({ directory });
      if (runtime.cleanUp) this.built.add(directory);
      entry.process = await runtime.start({
        directory,
        port: entry.port,
        env: { VALIDATION_KEY: key, FRAME_ANCESTORS: config.frameAncestors },
        onMessage: (message) => {
          if (message.type !== 'event') return;
          const { validation, ...event } = message.event;
          if (validation) entry.validationEvents.push(event);
          else this.notify('honeypot.event', { twinId: id, event });
        },
        onExit: () => {
          if (this.running.get(id) !== entry) return;
          this.running.delete(id);
          this.notify('twin.stopped', { twinId: id });
        },
      });
      return { port: entry.port, runtime: runtime.name, runtimeLabel: runtime.label, container: entry.process.container ?? null, ...package_ };
    } catch (error) {
      this.running.delete(id);
      throw error;
    }
  }

  async validate({ id, blueprint, generated, source }) {
    const entry = this.running.get(id);
    if (!entry?.process) throw new Error('The decoy is not running');
    entry.validationEvents.length = 0;
    if (generated?.mode === 'live') return validateLive(entry, generated);
    const probe = () => entry.runtime.probe({ directory: folder(id), source });
    return validateTwin(blueprint, { ...generated, directory: folder(id) }, source, probe, entry.process.url, entry.key, entry.validationEvents);
  }

  async stop({ id }) {
    const entry = this.running.get(valid(id));
    this.running.delete(id);
    await entry?.process?.stop();
    return { stopped: Boolean(entry) };
  }

  /** Answers whether the decoy responds right now, not whether it should. */
  async health({ id }) {
    const entry = this.running.get(id);
    if (!entry?.process) return { running: false, responding: false };
    const started = performance.now();
    const responding = await fetch(entry.process.url, { signal: AbortSignal.timeout(3000), headers: { 'x-validation-key': entry.key } }).then(
      (r) => r.ok,
      () => false,
    );
    return { running: true, responding, milliseconds: Math.round(performance.now() - started), log: entry.process.errors.slice(-20) };
  }

  /** The rules the shield in front of a live decoy has proposed or switched on. Written decoys have no shield. */
  async shield({ id }) {
    const entry = this.running.get(valid(id));
    if (!entry?.process) return { available: false, reason: 'The decoy is not running', proposed: [], active: [] };
    if (!existsSync(join(entry.directory, 'shield.js'))) return { available: false, reason: 'This decoy was made before the shield existed; generate it again', proposed: [], active: [] };
    const report = await fetch(`${entry.process.url}${reportPath(entry.key)}`, { headers: { 'x-validation-key': entry.key }, signal: AbortSignal.timeout(10_000) }).then((r) => r.json());
    return { available: true, ...report.shield };
  }

  /** A person's decision about one rule. Approved rules are kept with the decoy, so a restart keeps them. */
  async decideShield({ id, rule, decision }) {
    const entry = this.running.get(valid(id));
    if (!entry?.process) throw new Error('The decoy is not running');
    if (!['approve', 'withdraw'].includes(decision)) throw new Error('A decision is approve or withdraw');
    const answer = await fetch(`${entry.process.url}${reportPath(entry.key)}/shield`, {
      method: 'POST',
      headers: { 'x-validation-key': entry.key, 'content-type': 'application/json' },
      body: JSON.stringify({ id: String(rule), decision }),
      signal: AbortSignal.timeout(10_000),
    }).then((r) => r.json());
    if (!answer.done) throw new Error(decision === 'approve' ? 'This rule did not pass its proof, so it cannot be switched on' : 'There is no such rule');
    // A written decoy may not write files, so the engine keeps its approved rules for the next start.
    writeFileSync(join(entry.directory, 'shield.json'), JSON.stringify(answer.shield.active, null, 2));
    const settings = join(entry.directory, 'live.json');
    if (existsSync(settings)) {
      const live = JSON.parse(readFileSync(settings, 'utf8'));
      writeFileSync(settings, JSON.stringify({ ...live, shield: answer.shield.active }, null, 2));
    }
    return { available: true, ...answer.shield };
  }

  /** For a simulated attack on a live decoy: what it learned and its bait accounts, read with the validation key. */
  async baits(id) {
    const entry = this.running.get(id);
    if (!entry?.process) throw new Error('The decoy is not running');
    return fetch(`${entry.process.url}${reportPath(entry.key)}/baits`, { headers: { 'x-validation-key': entry.key }, signal: AbortSignal.timeout(10_000) }).then((r) => {
      if (!r.ok) throw new Error('This decoy cannot say what it learned; build it again to update it');
      return r.json();
    });
  }

  /** A running live decoy, for repeating an attack on it with the validation key, so the repeat is not taken for a visitor. */
  async decoyTarget(id) {
    const entry = this.running.get(id);
    if (!entry?.process) throw new Error('The decoy is not running');
    return { url: entry.process.url, key: entry.key, learned: await this.baits(id) };
  }

  /**
   * Tests a patch on the live decoy itself: the attack was already shown to work on it, so the decoy is
   * rebuilt with the patched files, attacked the same way again, checked for ordinary use, and then put
   * back as it was, because a decoy has to stay attractive. Only one copy of the application runs at a time.
   */
  async testPatch({ id, files, category, endpoint, input }) {
    const entry = this.running.get(valid(id));
    if (!entry?.process) throw new Error('The decoy is not running');
    if (!existsSync(join(entry.directory, 'live.json'))) throw new Error('Only a live decoy runs the application’s own code, so only it can test a patch');
    const patchedId = valid(`${id}_patched`);
    const patchedDirectory = folder(patchedId);
    const runtime = entry.runtime;
    // What the original answers, while it still runs: the attack, and ordinary use.
    const before = await reproduceOnDecoy(await this.decoyTarget(id), { category, endpoint, input });
    rmSync(patchedDirectory, { recursive: true, force: true });
    cpSync(entry.directory, patchedDirectory, { recursive: true });
    for (const file of files) {
      const path = join(patchedDirectory, 'app', file.path);
      if (!path.startsWith(join(patchedDirectory, 'app'))) throw new Error(`A patched file lies outside the application: ${file.path}`);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, file.content);
    }
    let after = null;
    let problem = null;
    const started = Date.now();
    try {
      // Built while the decoy still runs; only the start waits for it to stop.
      await runtime.prepare({ directory: patchedDirectory });
      this.built.add(patchedDirectory);
      await this.stop({ id });
      const quiet = new Twins(() => undefined);
      quiet.running = this.running;
      await quiet.start({ id: patchedId });
      after = await reproduceOnDecoy(await this.decoyTarget(patchedId), { category, endpoint, input });
    } catch (error) {
      problem = `The patched application did not start: ${String(error.message ?? error).slice(0, 400)}`;
    } finally {
      await this.stop({ id: patchedId }).catch(() => undefined);
      await runtime.remove?.({ directory: patchedDirectory }).catch(() => undefined);
      rmSync(patchedDirectory, { recursive: true, force: true });
      this.built.delete(patchedDirectory);
      // The decoy goes back as it was, from the image that is already built.
      if (!this.running.has(id)) await this.start({ id });
    }
    return { before, after, problem, seconds: Math.round((Date.now() - started) / 1000) };
  }

  url(id) {
    const entry = this.running.get(id);
    if (!entry?.process) throw new Error('The decoy is not running');
    return entry.process.url;
  }

  async remove({ id }) {
    await this.stop({ id });
    const runtime = await chooseRuntime(folder(id));
    await runtime.remove({ directory: folder(id) });
    rmSync(folder(id), { recursive: true, force: true });
    return {};
  }

  async stopAll() {
    await Promise.all([...this.running.keys()].map((id) => this.stop({ id })));
    if (this.built.size) await (await chooseRuntime()).cleanUp?.([...this.built]);
  }
}
