import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';

/** Talks to the real engine worker the way the Python backend does. */
export function startEngine(env = {}) {
  const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'engine/src/worker.js'], {
    cwd: new URL('../../', import.meta.url),
    env: { ...process.env, ...env },
    stdio: ['pipe', 'pipe', 'inherit'],
  });
  const waiting = new Map();
  const events = [];
  let next = 1;
  createInterface({ input: child.stdout }).on('line', (line) => {
    const message = JSON.parse(line);
    if (message.event) return void events.push(message);
    const { resolve, reject } = waiting.get(message.id);
    waiting.delete(message.id);
    if (message.error) reject(new Error(message.error));
    else resolve(message.result);
  });
  return {
    events,
    call: (op, params = {}) =>
      new Promise((resolve, reject) => {
        const id = next++;
        waiting.set(id, { resolve, reject });
        child.stdin.write(`${JSON.stringify({ id, op, params })}\n`);
      }),
    stop: async () => {
      const exited = new Promise((r) => child.once('exit', r));
      child.stdin.end();
      await exited;
    },
  };
}
