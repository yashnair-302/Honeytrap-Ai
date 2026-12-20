import { spawn } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const guard = join(here, 'guard.js');

/** Windows needs SystemRoot for crypto; nothing else from the parent is passed on. */
export const bareEnvironment = (env = {}) => ({
  ...env,
  ...(process.platform === 'win32' && { SystemRoot: process.env.SystemRoot ?? 'C:\\Windows' }),
});

/**
 * Runs a server in a restricted Node process: reads limited to the workspace,
 * no writes, no child processes, workers, addons or outbound connections,
 * a capped heap, and none of the parent's environment variables.
 */
export const sandboxArguments = (directories) => [
  '--permission',
  ...[guard, join(here, 'guard-sqlite.js'), ...directories].map((path) => `--allow-fs-read=${realpathSync(path)}`),
  '--max-old-space-size=128',
  '--disallow-code-generation-from-strings',
  '--disable-warning=ExperimentalWarning',
  '--disable-warning=SecurityWarning',
  '--import',
  pathToFileURL(guard).href,
];

export function startSandbox(options) {
  const directory = realpathSync(options.directory);
  const args = [...sandboxArguments([directory, ...(options.readable ?? [])]), join(directory, options.entry)];
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { cwd: directory, env: bareEnvironment(options.env), stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    const errors = [];
    let ready = false;
    const exited = new Promise((done) => child.once('exit', () => done()));
    const stop = async () => {
      if (child.exitCode === null && !child.killed) child.kill();
      await exited;
    };
    const timer = setTimeout(() => {
      void stop();
      reject(new Error(`The sandbox did not start in time. ${errors.join(' ').slice(0, 400)}`));
    }, options.startTimeoutMs ?? 15_000);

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
        resolve({ port: message.port, url: `http://127.0.0.1:${message.port}`, pid: child.pid, errors, stop });
      } else options.onMessage?.(message);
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
      if (ready) options.onExit?.(code);
      else {
        const taken = errors.join(' ').match(/EADDRINUSE: address already in use \S+:(\d+)/)?.[1];
        reject(new Error(taken ? `Port ${taken} is already in use. Close the program using it, or choose another port in .env.` : `The sandbox stopped before it was ready. ${errors.join(' ').slice(0, 600)}`));
      }
    });
  });
}
