const SECRET = /(authorization|password|token|secret|cookie|api[-_]?key)/i;

/** Structured log line. Values under secret-looking keys are never written. */
export function log(level, message, fields = {}) {
  if (process.env.LOG_LEVEL === 'silent') return;
  const safe = Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, SECRET.test(k) ? '[redacted]' : v]));
  process.stdout.write(`${JSON.stringify({ time: new Date().toISOString(), level, message, ...safe })}\n`);
}

export const newId = (prefix) => `${prefix}_${crypto.randomUUID().slice(0, 8)}`;
export const messageOf = (error) => (error instanceof Error ? error.message : String(error));
