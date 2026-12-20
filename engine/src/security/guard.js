// Loaded before sandboxed code. The Node permission model already blocks file
// access outside the workspace, child processes, workers and native addons.
// This closes two gaps it leaves open: outbound connections, and node:sqlite,
// which opens files without consulting the permission model.
import dgram from 'node:dgram';
import dns from 'node:dns';
import module from 'node:module';
import net from 'node:net';
import sqlite from 'node:sqlite';

// Windows adds these to every child process even when they are left out.
for (const key of ['HOMEDRIVE', 'HOMEPATH', 'LOGONSERVER', 'PATH', 'SYSTEMDRIVE', 'TEMP', 'USERDOMAIN', 'USERNAME', 'USERPROFILE']) delete process.env[key];

const refuse = (message, code) => { throw Object.assign(new Error(message), { code }); };
const noNetwork = () => refuse('Outbound network access is blocked in the sandbox', 'ERR_SANDBOX_NETWORK');
// A test suite may reach the one isolated copy it tests, and nothing else.
const allowedPort = Number(process.env.SANDBOX_ALLOW_PORT) || 0;
delete process.env.SANDBOX_ALLOW_PORT;
const { connect } = net.Socket.prototype;
net.Socket.prototype.connect = function guardedConnect(...args) {
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  const target = typeof first === 'object' && first !== null ? first : { port: first, host: args[1] };
  if (!allowedPort || Number(target.port) !== allowedPort || target.host !== '127.0.0.1' || target.path) noNetwork();
  return connect.apply(this, args);
};
if (!allowedPort) {
  net.connect = noNetwork;
  net.createConnection = noNetwork;
}
dgram.createSocket = noNetwork;
for (const target of [dns, dns.promises]) {
  for (const key of Object.keys(target)) if (/^(resolve|reverse)/.test(key)) target[key] = noNetwork;
}

// Only in-memory databases, with ATTACH (which VACUUM INTO also uses) denied.
const SQLITE_OK = 0;
const SQLITE_DENY = 1;
const SQLITE_ATTACH = 24;
const { DatabaseSync } = sqlite;
const { setAuthorizer } = DatabaseSync.prototype;
const noFiles = () => refuse('Only in-memory databases are allowed in the sandbox', 'ERR_SANDBOX_DATABASE');
function SandboxedDatabase(path, options = {}) {
  if (path !== ':memory:') noFiles();
  const database = new DatabaseSync(path, { ...options, open: true, allowExtension: false });
  setAuthorizer.call(database, (action) => action === SQLITE_ATTACH ? SQLITE_DENY : SQLITE_OK);
  return database;
}
SandboxedDatabase.prototype = DatabaseSync.prototype;
DatabaseSync.prototype.constructor = SandboxedDatabase;
for (const key of ['setAuthorizer', 'enableLoadExtension', 'loadExtension']) DatabaseSync.prototype[key] = noFiles;
sqlite.DatabaseSync = SandboxedDatabase;
sqlite.backup = noFiles;

// syncBuiltinESMExports does not refresh node:sqlite, so imports are redirected
// to a module that re-exports the restricted version. Further hooks are refused.
const shim = new URL('./guard-sqlite.js', import.meta.url).href;
module.registerHooks({
  resolve: (specifier, context, next) => specifier === 'node:sqlite' ? { url: shim, format: 'module', shortCircuit: true } : next(specifier, context),
});
module.registerHooks = noFiles;
module.register = noFiles;
module.syncBuiltinESMExports();

// The parent holds the other end of stdin. If it dies, even abruptly, stop too.
process.stdin.on('end', () => process.exit(0)).on('error', () => process.exit(0)).resume();
process.stdin.unref?.();
