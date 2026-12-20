// Shared helpers for the security suites. Configuration arrives as JSON so the
// same tests run unchanged against the original copy and the patched copy.
const config = JSON.parse(process.env.VERIFY_CONFIG);
export const { accounts: [userA, userB], endpoint, listPath, plan, signedIn } = config;

export const urlFor = (resource) => config.baseUrl + endpoint.path.replace(`:${endpoint.parameter}`, encodeURIComponent(resource));

export async function signIn(account) {
  const response = await fetch(config.baseUrl + config.login.path, {
    method: config.login.method,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: account.email, password: account.password }),
  });
  if (!response.ok) throw new Error(`Sign-in for ${account.label} returned HTTP ${response.status}`);
  return response.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
}

export async function request(url, cookie) {
  const response = await fetch(url, { method: endpoint.method, headers: cookie ? { cookie } : {}, redirect: 'manual' });
  return { status: response.status, text: await response.text() };
}

const leaves = (value, path = '') =>
  value !== null && typeof value === 'object' ? Object.entries(value).flatMap(([k, v]) => leaves(v, Array.isArray(value) ? `${path}[]` : `${path}.${k}`)) : [`${path}=${value}`];
const parsed = (text) => {
  try {
    return leaves(JSON.parse(text));
  } catch {
    return null;
  }
};

/**
 * Whether an answer gives away the owner's record. The status and the identifier
 * prove nothing: a refusal can be an HTTP 200 that repeats the identifier. What
 * counts is the data only the owner's own answer contains.
 */
export function leaks(answer, ownersAnswer, strangersOwnAnswer) {
  const [got, owners, strangers] = [answer, ownersAnswer, strangersOwnAnswer].map(parsed);
  if (!got || !owners) return answer.length > 0 && answer === ownersAnswer;
  const common = new Set(strangers ?? []);
  const telling = owners.filter((leaf) => !common.has(leaf));
  const seen = new Set(got);
  const shared = telling.filter((leaf) => seen.has(leaf)).length;
  return telling.length > 0 && shared * 2 >= telling.length;
}

/** One request with the visitor's value where the plan says it goes: the address, the query or the body. */
export async function send(value, cookie) {
  const { input, params = {}, body = {} } = plan;
  const path = endpoint.path.replace(/:(\w+)/g, (_, name) => encodeURIComponent(input.from === 'path' && input.name === name ? value : (params[name] ?? 'test')));
  const query = input.from === 'query' ? `?${input.name}=${encodeURIComponent(value)}` : '';
  const withBody = !['GET', 'DELETE'].includes(endpoint.method);
  const response = await fetch(config.baseUrl + path + query, {
    method: endpoint.method,
    redirect: 'manual',
    headers: { ...(cookie && { cookie }), ...(withBody && { 'content-type': 'application/json' }) },
    ...(withBody && { body: JSON.stringify(input.from === 'body' ? { ...body, [input.name]: value } : body) }),
  });
  return { status: response.status, text: await response.text() };
}

/** One request to the endpoint as a whole, for tests that are about who asks and not about what is sent. */
export async function use(cookie, value = '', body = {}) {
  const withBody = !['GET', 'DELETE'].includes(endpoint.method);
  const response = await fetch(config.baseUrl + endpoint.path.replace(/:\w+/g, encodeURIComponent(value)), {
    method: endpoint.method,
    redirect: 'manual',
    headers: { ...(cookie && { cookie }), ...(withBody && { 'content-type': 'application/json' }) },
    ...(withBody && { body: JSON.stringify(body) }),
  });
  return { status: response.status, text: await response.text() };
}

/** How an owner sees the record that others must not change. */
export async function see(account) {
  const { path, parameter } = plan.reader;
  const address = parameter ? path.replace(`:${parameter}`, encodeURIComponent(account.resource)) : path;
  const response = await fetch(config.baseUrl + address, { headers: { cookie: await signIn(account) } });
  return `${response.status} ${await response.text()}`;
}

// Refused, or sent to the sign-in page.
export const turnedAway = [401, 403, 302, 303];
export const madeUp = async () => (await signIn(userA)).replace(/=.*/, '=0000000000000000');

export const list = async (cookie) => (await fetch(config.baseUrl + listPath, { headers: { cookie } })).text();
