import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
const python = join(root, '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');

/** Starts the real platform on its own ports and folders for the dashboard tests. */
export default async function setup() {
  const directory = mkdtempSync(join(tmpdir(), 'honeytrap-ui-'));
  const child = spawn(python, ['-m', 'backend'], {
    cwd: root,
    env: {
      ...process.env,
      PYTHONUTF8: '1',
      APP_ENV: 'local',
      BACKEND_PORT: '5950',
      HONEYSHOP_PORT: '5951',
      DECOY_PORT: '5960',
      DATA_DIRECTORY: join(directory, 'data'),
      DECOY_DIRECTORY: join(directory, 'twins'),
      DATABASE_URL: '',
      DEMO_STAGE_DELAY_MS: '0',
      AI_PROVIDER: 'deterministic',
      GITHUB_TOKEN: '',
      GITHUB_APP_CLIENT_ID: '',
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  await new Promise((ready, fail) => {
    const timer = setTimeout(() => fail(new Error('The backend did not start')), 60_000);
    const check = () =>
      fetch('http://127.0.0.1:5950/api/health').then(
        () => ready(clearTimeout(timer)),
        () => setTimeout(check, 300),
      );
    check();
    child.stdout.resume();
    child.once('exit', (code) => fail(new Error(`The backend stopped with code ${code}`)));
  });
  return async () => {
    const gone = new Promise((r) => child.once('exit', r));
    child.kill();
    await gone;
    // Windows may hold a file a little longer; the folder is in the system's temporary space anyway.
    try {
      rmSync(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 });
    } catch {}
  };
}
