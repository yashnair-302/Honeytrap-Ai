import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { config } from './config.js';
import { startSandbox } from './security/sandbox.js';
import { readManifest } from './source-analyzer/index.js';

/** Runs the sample website with an in-memory database that every restart resets. */
export class SampleSite {
  process = null;

  constructor(notify) {
    this.notify = notify;
  }

  async start({ source }) {
    await this.stop();
    const started = await startSandbox({
      directory: source,
      entry: readManifest(source).entry,
      env: { PORT: String(config.samplePort), HOST: config.bindHost, DATABASE_PATH: ':memory:' },
      readable: [config.nodeModules],
      onExit: () => {
        if (this.process !== started) return;
        this.process = null;
        this.notify('sample.stopped', {});
      },
    });
    this.process = started;
    return { port: started.port, frontendBuilt: existsSync(join(source, 'frontend/dist/index.html')) };
  }

  async stop() {
    const current = this.process;
    this.process = null;
    await current?.stop();
    return { stopped: Boolean(current) };
  }
}
