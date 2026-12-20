import { createHash } from 'node:crypto';
import { mkdirSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const { env } = process;
const root = resolve(import.meta.dirname, '../..');
const number = (value, fallback) => Number(value) || fallback;

/** Everything here is passed in by the Python backend, which owns the settings. */
export const config = {
  root,
  dataDirectory: resolve(root, env.DATA_DIRECTORY || '.honeytrap'),
  decoyDirectory: resolve(root, env.DECOY_DIRECTORY || 'generated-twins'),
  decoyPort: number(env.DECOY_PORT, 5200),
  samplePort: number(env.HONEYSHOP_PORT, 5100),
  dashboardPort: number(env.BACKEND_PORT, 5000),
  frameAncestors: env.FRAME_SOURCES || `http://localhost:${number(env.BACKEND_PORT, 5000)} http://127.0.0.1:${number(env.BACKEND_PORT, 5000)}`,
  nodeModules: join(root, 'node_modules'),
  // Only inside a container is this 0.0.0.0, so the published ports can reach the sample and the decoys.
  bindHost: env.BIND_HOST || '127.0.0.1',
  // auto uses Docker when it is running; docker or process insists on one.
  runtime: env.TWIN_RUNTIME || 'auto',
  // docker: a live decoy (the application itself, any stack) runs in Docker even when written decoys run as processes.
  liveDecoys: env.LIVE_DECOYS || 'off',
};
mkdirSync(config.dataDirectory, { recursive: true });

// Express does not serve files from a folder whose path has a name starting with a dot, so copies of
// applications are tested somewhere else. The name keeps two installations apart.
const hidden = /[\\/]\./.test(config.dataDirectory);
const id = createHash('sha256').update(config.dataDirectory).digest('hex').slice(0, 8);
config.workspaces = hidden ? join(realpathSync.native(tmpdir()), `honeytrap-workspaces-${id}`) : join(config.dataDirectory, 'workspaces');
