// Creates .venv and installs the Python packages. "tools" adds scanners and tests.
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const windows = process.platform === 'win32';
const python = join(root, '.venv', windows ? 'Scripts/python.exe' : 'bin/python');
const run = (command, args, options = {}) => spawnSync(command, args, { cwd: root, stdio: 'inherit', ...options }).status === 0;

if (!existsSync(python)) {
  const found = [process.env.PYTHON, ...(windows ? ['python', 'py'] : ['python3.13', 'python3', 'python'])].find(
    (name) => name && run(name, ['-c', 'import sys; sys.exit(sys.version_info < (3, 12))'], { stdio: 'ignore' }),
  );
  if (!found) {
    console.error('Python 3.12 or newer is needed. Install it from https://www.python.org/downloads/ and run this again.');
    process.exit(1);
  }
  if (!run(found, ['-m', 'venv', '.venv'])) process.exit(1);
}
const install = (file) => run(python, ['-m', 'pip', 'install', '--quiet', '--disable-pip-version-check', '-r', `backend/${file}`]);
if (!install('requirements.txt')) process.exit(1);
// The platform works without these and says which are missing, so a failure is only reported.
if (!install('requirements-tools.txt')) {
  console.warn('The scanners (Semgrep, Bandit, pip-audit) could not be installed. Everything else will work.');
  if (process.argv[2] === 'tools') process.exit(1);
}
