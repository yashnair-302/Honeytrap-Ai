// One JSON request per line on stdin, one JSON answer per line on stdout. Lines
// without an id are notifications, such as a visit to a decoy. There is no port
// to open or protect, and everything stops when the Python backend does.
import { createInterface } from 'node:readline';
import { z } from 'zod';
import { inspect } from './audit/index.js';
import { createPatch, patchContext, targetOf } from './remediation/index.js';
import { SampleSite } from './sample.js';
import { analyzeSource } from './source-analyzer/index.js';
import { simulateAttack } from './twin/attacks.js';
import { reproduceOnDecoy } from './audit/decoy.js';
import { simulateLiveAttack } from './twin/live-attacks.js';
import { Twins } from './twin/index.js';
import { messageOf } from './utils/log.js';
import { removeWorkspaces, testPatch } from './verification/index.js';
import { zapScan } from './verification/zap.js';

const write = (message) => process.stdout.write(`${JSON.stringify(message)}\n`);
const notify = (event, data) => write({ event, data });
const twins = new Twins(notify);
const sample = new SampleSite(notify);

const operations = {
  ping: () => ({ node: process.version }),
  runtime: () => twins.runtime(),
  analyze: ({ source, consent }) => analyzeSource(source, consent),
  'twin.generate': (p) => twins.generate(p),
  'twin.start': (p) => twins.start(p),
  'twin.validate': (p) => twins.validate(p),
  'twin.health': (p) => twins.health(p),
  'twin.stop': (p) => twins.stop(p),
  'twin.remove': (p) => twins.remove(p),
  'twin.shield': (p) => twins.shield(p),
  'twin.shield.decide': (p) => twins.decideShield(p),
  // `url` is set for a decoy that runs on AWS instead of here.
  'twin.attack': async ({ id, blueprint, generated, scenario, url }) =>
    generated?.mode === 'live' ? simulateLiveAttack(url ?? twins.url(id), await twins.baits(id), scenario) : simulateAttack({ blueprint, generated }, url ?? twins.url(id), scenario),
  'sample.start': (p) => sample.start(p),
  'sample.stop': () => sample.stop(),
  'audit.inspect': (p) => inspect(p),
  // Runs where the decoy is, when the attack is caught; the audit may run elsewhere, on AWS.
  'decoy.reproduce': async ({ twin, category, endpoint, input }) => reproduceOnDecoy(await twins.decoyTarget(twin), { category, endpoint, input }),
  'decoy.testPatch': ({ twin, files, category, endpoint, input }) => twins.testPatch({ id: twin, files, category, endpoint, input }),
  'patch.context': (p) => patchContext(p),
  'patch.create': (p) => createPatch(p),
  'patch.test': (p) => testPatch({ ...p, target: targetOf(p) }),
  'zap.scan': (p) => zapScan(p),
  'workspaces.remove': (p) => removeWorkspaces(p),
};

const request = z.object({ id: z.number().int(), op: z.string(), params: z.record(z.string(), z.any()).default({}) });

const lines = createInterface({ input: process.stdin });
lines.on('line', async (line) => {
  let id = null;
  try {
    const parsed = request.parse(JSON.parse(line));
    id = parsed.id;
    if (!Object.hasOwn(operations, parsed.op)) throw new Error(`Unknown operation ${parsed.op}`);
    write({ id, result: (await operations[parsed.op](parsed.params)) ?? null });
  } catch (error) {
    write({ id, error: messageOf(error).slice(0, 2000) });
  }
});
lines.on('close', async () => {
  await Promise.all([twins.stopAll(), sample.stop()]);
  process.exit(0);
});
