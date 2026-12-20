// Fetches one decoy bundle, checks it, and runs it under the same restrictions
// as everywhere else. The decoy process never learns where the bundle came from.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve, sep } from 'node:path';
import { createInterface } from 'node:readline';
import { gunzipSync } from 'node:zlib';

const { BUNDLE_URL, BUNDLE_SHA256, TWIN_ID, PORT, HOST } = process.env;
const ROOT = process.env.DECOY_ROOT || '/decoy';
const say = (message) => process.stdout.write(`${JSON.stringify(message)}\n`);
const stop = (reason) => {
  say({ type: 'stopped', twinId: TWIN_ID, reason });
  process.exit(1);
};

if (!/^twin_\w{1,40}$/.test(TWIN_ID ?? '') || !BUNDLE_URL || !/^[0-9a-f]{64}$/.test(BUNDLE_SHA256 ?? '')) stop('TWIN_ID, BUNDLE_URL and BUNDLE_SHA256 are required');

const response = await fetch(BUNDLE_URL).catch((error) => stop(`The bundle could not be fetched: ${error.message}`));
if (!response.ok) stop(`The bundle could not be fetched: HTTP ${response.status}`);
const packed = Buffer.from(await response.arrayBuffer());
if (createHash('sha256').update(packed).digest('hex') !== BUNDLE_SHA256) stop('The bundle is not the one that was generated');

const files = JSON.parse(gunzipSync(packed, { maxOutputLength: 50_000_000 }));
for (const [name, content] of Object.entries(files)) {
  const path = resolve(ROOT, name);
  if (!path.startsWith(resolve(ROOT) + sep)) stop('The bundle contains a path outside the decoy');
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, Buffer.from(content, 'base64'));
}

const decoy = spawn(
  process.execPath,
  [
    '--permission', `--allow-fs-read=${ROOT}`, '--max-old-space-size=128', '--disallow-code-generation-from-strings',
    '--disable-warning=ExperimentalWarning', '--disable-warning=SecurityWarning', '--import', `${ROOT}/guard/guard.js`, `${ROOT}/server.js`,
  ],
  { cwd: ROOT, env: { PORT, HOST, FRAME_ANCESTORS: "'none'" }, stdio: ['pipe', 'pipe', 'inherit'] },
);
createInterface({ input: decoy.stdout }).on('line', (line) => {
  try {
    const message = JSON.parse(line);
    say(message.type === 'event' ? { type: 'event', twinId: TWIN_ID, event: message.event } : { ...message, twinId: TWIN_ID });
  } catch {
    /* Only structured lines leave the container. */
  }
});
decoy.on('exit', (code) => stop(`The decoy ended with code ${code}`));
for (const signal of ['SIGTERM', 'SIGINT'])
  process.on(signal, () => {
    decoy.removeAllListeners('exit');
    decoy.kill();
    process.exit(0);
  });
