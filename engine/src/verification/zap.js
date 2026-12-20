import { execFile } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { config } from '../config.js';
import { readManifest } from '../source-analyzer/index.js';
import { createWorkspace, removeWorkspaces } from './index.js';

const run = promisify(execFile);
const docker = (timeout, ...args) => run('docker', args, { windowsHide: true, timeout, maxBuffer: 1 << 26 });
const ZAP = 'zaproxy/zap-stable';
const NODE = 'node:24-alpine';
const LABEL = 'com.honeytrap-ai.role=zap';
const MINUTES = 60_000;

/** The blueprint as an OpenAPI document, which tells ZAP exactly which requests exist. Sign-out is left out so the session survives. */
export function openApi(application, endpoints) {
  const paths = {};
  for (const { method, path, bodyFields, kind } of endpoints) {
    if (kind === 'logout') continue;
    const entry = (paths[path.replace(/:(\w+)/g, '{$1}')] ??= {});
    const parameters = [...path.matchAll(/:(\w+)/g)].map(([, name]) => ({ name, in: 'path', required: true, schema: { type: 'string' }, example: 'sample-1' }));
    const properties = Object.fromEntries(bodyFields.map((f) => [f, { type: 'string', example: /mail/i.test(f) ? 'zap@example.test' : 'sample' }]));
    entry[method.toLowerCase()] = {
      ...(parameters.length && { parameters }),
      ...(bodyFields.length && { requestBody: { content: { 'application/json': { schema: { type: 'object', properties } } } } }),
      responses: { 200: { description: 'OK' } },
    };
  }
  return { openapi: '3.0.0', info: { title: application, version: '1' }, servers: [{ url: 'http://target:8080' }], paths };
}

export function readReport(report) {
  const severity = { 3: 'HIGH', 2: 'MEDIUM', 1: 'LOW', 0: 'INFO' };
  return (report.site ?? [])
    .flatMap((site) => site.alerts ?? [])
    .map((a) => ({
      rule: a.alert ?? a.name,
      severity: severity[a.riskcode] ?? 'LOW',
      file: a.instances?.[0]?.uri?.replace('http://target:8080', '') ?? '',
      line: 0,
      message: `${a.alert ?? a.name}. ${String(a.solution ?? '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 300)}`,
      cwe: Number(a.cweid) > 0 ? `CWE-${a.cweid}` : null,
      count: Number(a.count) || 1,
    }))
    .filter((f) => f.severity !== 'INFO');
}

/**
 * Active scan of a copy that exists only for this scan: its own container, its
 * own network with no way out, an in-memory database with synthetic data.
 */
export async function zapScan({ id, source, consent, application, endpoints }) {
  if (!/^scan_\w{1,40}$/.test(id)) throw new Error('Invalid scan identifier');
  const manifest = readManifest(source, consent);
  const skip = (detail) => ({ status: 'NOT_APPLICABLE', detail, findings: [] });
  if (!manifest.entry) return skip('The repository has no honeytrap.json with an entry point, so no copy could be started');
  // Where decoys run as processes, Docker (if reachable at all) is kept for live decoys only.
  if (config.runtime === 'process') return { status: 'NOT_AVAILABLE', detail: 'OWASP ZAP runs only where decoys run in Docker', findings: [] };
  const ready = await docker(15_000, 'info', '--format', '{{.OSType}}').then(({ stdout }) => stdout.trim() === 'linux', () => false);
  if (!ready) return { status: 'NOT_AVAILABLE', detail: 'OWASP ZAP needs Docker, which is not running', findings: [] };
  const image = await docker(15_000, 'image', 'inspect', ZAP).then(() => true, () => false);
  if (!image) await docker(20 * MINUTES, 'pull', '--quiet', ZAP);

  const name = `honeytrap-${id}`;
  const workspace = createWorkspace(join(id, 'copy'), source);
  mkdirSync(join(workspace, 'node_modules'), { recursive: true });
  const exchange = join(config.workspaces, id, 'zap');
  mkdirSync(exchange, { recursive: true });
  writeFileSync(join(exchange, 'openapi.json'), JSON.stringify(openApi(application, endpoints)));
  const limits = ['--label', LABEL, '--network', name, '--cap-drop=ALL', '--security-opt=no-new-privileges'];
  try {
    await docker(30_000, 'network', 'create', '--internal', '--label', LABEL, name);
    await docker(
      60_000, 'run', '--detach', '--name', `${name}-target`, '--network-alias', 'target', ...limits, '--read-only', '--memory=256m', '--pids-limit=64', '--user=node',
      '--volume', `${workspace}:/app:ro`, '--volume', `${config.nodeModules}:/app/node_modules:ro`, '--workdir', '/app',
      '--env', 'HOST=0.0.0.0', '--env', 'PORT=8080', '--env', 'DATABASE_PATH=:memory:', NODE,
      'node', '--permission', '--allow-fs-read=/app', '--disable-warning=ExperimentalWarning', '--disable-warning=SecurityWarning', manifest.entry,
    );
    const cookie = await signIn(`${name}-target`, manifest);
    const session = cookie
      ? ['-z', `-config replacer.full_list(0).description=session -config replacer.full_list(0).enabled=true -config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr=Cookie -config replacer.full_list(0).regex=false -config replacer.full_list(0).replacement=${cookie}`]
      : [];
    // Exit codes 1 and 2 mean findings, so the report decides and not the code.
    const outcome = await docker(
      15 * MINUTES, 'run', '--rm', '--name', `${name}-zap`, ...limits, '--memory=2g', '--user=zap', '--volume', `${exchange}:/zap/wrk:rw`, ZAP,
      'zap-api-scan.py', '-t', '/zap/wrk/openapi.json', '-f', 'openapi', '-J', 'report.json', '-I', '-T', '8', ...session,
    ).catch((error) => error);
    let report;
    try {
      report = JSON.parse(readFileSync(join(exchange, 'report.json'), 'utf8'));
    } catch {
      throw new Error(`ZAP wrote no report. ${String(outcome.stdout ?? outcome.message).slice(-400)}`);
    }
    const findings = readReport(report);
    const requests = String(outcome.stdout ?? '').match(/Number of Imported URLs: (\d+)/)?.[1];
    return { status: 'COMPLETED', detail: `Active scan of an isolated copy${requests ? `, ${requests} addresses` : ''}${cookie ? ', signed in as a synthetic account' : ''}`, findings };
  } finally {
    await docker(60_000, 'rm', '--force', `${name}-target`, `${name}-zap`).catch(() => undefined);
    await docker(30_000, 'network', 'rm', name).catch(() => undefined);
    removeWorkspaces({ workflowId: id });
  }
}

/** Signs in from inside the target's own container, since nothing outside its network can reach it. */
async function signIn(container, { login, testAccounts }) {
  if (!login || !testAccounts.length) return null;
  const { email, password } = testAccounts[0];
  const script = `
const body = ${JSON.stringify(JSON.stringify({ email, password }))};
for (let i = 0; i < 60; i++) {
  const r = await fetch('http://127.0.0.1:8080${login.path}', { method: '${login.method}', headers: { 'content-type': 'application/json' }, body }).catch(() => null);
  if (r) { process.stdout.write(r.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ')); break; }
  await new Promise((done) => setTimeout(done, 500));
}`;
  const { stdout } = await docker(60_000, 'exec', container, 'node', '--input-type=module', '--eval', script);
  return /^[\w.=;%-]{3,300}$/.test(stdout.trim()) ? stdout.trim() : null;
}
