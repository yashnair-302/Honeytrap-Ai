// Runs the project's own Python, so no environment has to be activated first.
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const python = process.env.PYTHON || join(root, '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
if (!existsSync(python)) {
  console.error('The Python part is not installed yet. Run "npm run setup" first.');
  process.exit(1);
}
const child = spawn(python, process.argv.slice(2), { cwd: root, stdio: 'inherit', env: { ...process.env, PYTHONUTF8: '1' } });
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => child.kill(signal));
child.on('exit', (code) => process.exit(code ?? 1));
