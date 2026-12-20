import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const templates = join(dirname(fileURLToPath(import.meta.url)), 'templates');

/** What the monitor of a live decoy reports. It learns the rest from the traffic. */
export function liveRules({ enumerationThreshold = 4, denialThreshold = 3 } = {}) {
  return [
    { id: 'live-cross-account', template: 'CROSS_ACCOUNT_ACCESS', severity: 'HIGH', description: 'A visitor reaches a record the decoy has seen belong to another account', table: null },
    { id: 'live-unowned-record', template: 'UNOWNED_RECORD_ACCESS', severity: 'MEDIUM', description: 'A visitor opens an identifier that is not their own, at an address known to carry accounts’ records, when the owner is not known', table: null },
    { id: 'live-foreign-change', template: 'FOREIGN_RECORD_CHANGED', severity: 'HIGH', description: 'A visitor changed a record that belongs to another account, and the application carried it out', table: null },
    { id: 'live-unescaped', template: 'INPUT_UNESCAPED_IN_ANSWER', severity: 'HIGH', description: 'Markup a visitor sent came back in a page unescaped, whatever the payload looked like', table: null },
    { id: 'live-engine-error', template: 'INPUT_REACHED_ENGINE', severity: 'HIGH', description: 'A database or another interpreter answered with its own error, so the visitor’s text reached it', table: null },
    { id: 'live-wider-answer', template: 'ANSWER_WIDENED', severity: 'MEDIUM', description: 'An answer far larger than this address usually gives, after a value the visitor chose', table: null },
    { id: 'live-redirect', template: 'REDIRECT_TO_VISITOR_HOST', severity: 'MEDIUM', description: 'The application sent the visitor to a host the visitor chose', table: null },
    { id: 'live-broke', template: 'APPLICATION_BROKE', severity: 'MEDIUM', description: 'The application failed on something the visitor sent', table: null },
    { id: 'live-enumeration', template: 'IDENTIFIER_ENUMERATION', severity: 'MEDIUM', description: `A visitor tries ${enumerationThreshold} or more identifiers that are not their own at one address`, threshold: enumerationThreshold, table: null },
    { id: 'live-denial', template: 'REPEATED_DENIAL', severity: 'MEDIUM', description: `${denialThreshold} or more refusals for one visitor`, threshold: denialThreshold, table: null },
    { id: 'live-admin', template: 'ADMIN_PROBE', severity: 'MEDIUM', description: 'An account that is not an administrator reaches for an administrative address', table: null },
    { id: 'live-input', template: 'SUSPICIOUS_INPUT', severity: 'MEDIUM', description: 'Attack input in the address, the query or the body', table: null },
    { id: 'live-unknown', template: 'UNKNOWN_ENDPOINT', severity: 'LOW', description: 'An API address the application does not have', table: null },
  ];
}

/** Routes an OpenAPI or Swagger file in the repository describes, read without a YAML library. */
function documented(root) {
  const found = [];
  for (const name of readdirSync(root).filter((f) => /^(swagger|openapi)\.(ya?ml|json)$/i.test(f))) {
    const text = readFileSync(join(root, name), 'utf8');
    if (name.endsWith('.json')) {
      try {
        for (const [path, methods] of Object.entries(JSON.parse(text).paths ?? {})) for (const method of Object.keys(methods)) found.push({ method: method.toUpperCase(), path });
      } catch {
        /* Not valid JSON. */
      }
      continue;
    }
    let path = null;
    for (const line of text.split('\n')) {
      const route = line.match(/^ {2}(\/\S*):\s*$/);
      if (route) path = route[1];
      const method = path && line.match(/^ {4}(get|post|put|patch|delete):\s*$/i);
      if (method) found.push({ method: method[1].toUpperCase(), path });
    }
  }
  return found.slice(0, 300);
}

/**
 * Secret files are never downloaded, but an application may refuse to start
 * without them. Each one gets a newly made stand-in with the same name: random
 * text for a key, a throwaway key pair for a certificate file. Nothing real.
 */
function standIns(source, app) {
  const list = join(source, '.honeytrap-left-out.json');
  if (!existsSync(list)) return [];
  let names = [];
  try {
    names = JSON.parse(readFileSync(list, 'utf8')).secrets ?? [];
  } catch {
    return [];
  }
  const made = [];
  for (const name of names) {
    if (!/\.(key|pem)$/i.test(name) || name.includes('..')) continue;
    const target = join(app, name);
    if (!target.startsWith(app) || existsSync(target)) continue;
    mkdirSync(dirname(target), { recursive: true });
    if (/\.pem$/i.test(name)) {
      const pair = generateKeyPairSync('rsa', { modulusLength: 2048, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
      writeFileSync(target, /pub/i.test(name) ? pair.publicKey : pair.privateKey);
    } else writeFileSync(target, randomBytes(32).toString('hex'));
    made.push(name);
  }
  return made;
}

/**
 * A live decoy: the application itself, built from its own Dockerfile (or one
 * written for it) and started on a private network with no way out, behind a
 * monitor. The copy leaves out dependencies, version history, environment
 * files and databases, so no data or secrets of a running system come along.
 */
export function generateLive(blueprint, directory, source, options = {}) {
  if (!source || !existsSync(source)) throw new Error('The source of the application is needed for a live decoy');
  const { stack } = blueprint;
  rmSync(directory, { recursive: true, force: true });
  mkdirSync(directory, { recursive: true });
  const app = join(directory, 'app');
  cpSync(source, app, {
    recursive: true,
    filter: (path) => {
      const within = relative(source, path).replaceAll('\\', '/');
      return !/(^|\/)(node_modules|\.git|\.honeytrap|\.env[^/]*)(\/|$)/.test(within) && !/\.(db|db-\w+|sqlite3?)$/.test(basename(path));
    },
  });
  rmSync(join(app, '.honeytrap-left-out.json'), { force: true });
  const replaced = standIns(source, app);
  if (stack.runnable.dockerfile) writeFileSync(join(app, 'Dockerfile'), `${stack.runnable.dockerfile}\n`);
  for (const file of ['monitor.js', 'brain.js', 'shield.js', 'runtime.js']) writeFileSync(join(directory, file), readFileSync(join(templates, file)));
  writeFileSync(join(directory, 'package.json'), '{ "type": "module", "private": true }\n');
  const rules = liveRules(options.rules ?? options);
  const settings = {
    port: stack.runnable.port,
    endpoints: blueprint.endpoints.map((e) => e.id),
    documented: documented(source),
    enumerationThreshold: rules.find((r) => r.id === 'live-enumeration').threshold,
    denialThreshold: rules.find((r) => r.id === 'live-denial').threshold,
  };
  writeFileSync(join(directory, 'live.json'), `${JSON.stringify(settings, null, 2)}\n`);
  return {
    mode: 'live',
    directory,
    files: ['live.json', 'monitor.js', 'brain.js', 'shield.js', 'runtime.js', 'app/'],
    rules,
    accounts: [],
    entities: [],
    pages: [],
    endpoints: [...new Set([...settings.endpoints, ...settings.documented.map((d) => `${d.method} ${d.path}`)])],
    standIns: replaced,
    stack: { backend: stack.backend, frontend: stack.frontend, database: stack.database, languages: stack.languages, how: stack.runnable.how, port: stack.runnable.port },
    unsupported: [],
  };
}
