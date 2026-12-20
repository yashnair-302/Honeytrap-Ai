/**
 * Simulated attacks on a live decoy: the application itself, any stack. What the code
 * reader would have found (sign-in, who owns which record) comes instead from what the
 * decoy learned and from its two bait accounts. The requests go in like any outside
 * visitor's, without the validation key, so the decoy has to recognise them itself.
 */
export const LIVE_SCENARIOS = ['idor', 'injection', 'denials', 'admin'];

export async function simulateLiveAttack(base, learned, scenario) {
  const headers = { 'user-agent': 'honeytrap-simulated-attacker' };
  const requests = [];
  const visit = async (path, { method = 'GET', token, json } = {}) => {
    const response = await fetch(base + path, {
      method,
      headers: { ...headers, ...(token && { authorization: `Bearer ${token}` }), ...(json && { 'content-type': 'application/json' }) },
      body: json && JSON.stringify(json),
      signal: AbortSignal.timeout(15_000),
    });
    requests.push({ path: method === 'GET' ? path : `${method} ${path}`, status: response.status });
    return response;
  };
  const fill = (template, id) => template.split(' ').at(-1).replace(':id', encodeURIComponent(id));
  const gets = learned.templates.filter((k) => k.startsWith('GET ')).map((k) => k.slice(4));

  if (scenario === 'idor') {
    const [attacker, victim] = learned.baits;
    // A record whose answer names another owner will do as well as one a second bait account owns.
    const theirs =
      victim?.owned.find((r) => attacker?.owned.some((o) => o.template === r.template)) ?? victim?.owned[0] ?? (learned.others ?? []).find((r) => r.owner && r.owner !== attacker?.visitor);
    if (!attacker?.token || !theirs) throw new Error('The decoy has no bait account with another account’s record to ask for yet');
    const mine = attacker.owned.find((o) => o.template === theirs.template);
    if (mine) await visit(fill(mine.template, mine.id), { token: attacker.token });
    await visit(fill(theirs.template, theirs.id), { token: attacker.token });
  } else if (scenario === 'injection') {
    const search = gets.find((p) => /search/i.test(p) && !p.includes(':id')) ?? gets.find((p) => !p.includes(':id') && /^\/(api|rest)\//.test(p));
    if (!search) throw new Error('The decoy learned no address that takes a search');
    await visit(`${search}?q=${encodeURIComponent("')) OR 1=1--")}`);
  } else if (scenario === 'denials') {
    if (!learned.signIn) throw new Error('The decoy learned no sign-in address');
    const path = learned.signIn.replace(/^POST /, '');
    for (let i = 0; i < 4; i++) await visit(path, { method: 'POST', json: { email: 'admin@example.com', username: 'admin', password: `guess-${i}` } });
  } else if (scenario === 'admin') {
    const admin = gets.find((p) => /admin|administration/i.test(p) && !p.includes(':id')) ?? '/api/admin';
    await visit(admin, { token: learned.baits[0]?.token });
  } else throw new Error(`A live decoy can be attacked with: ${LIVE_SCENARIOS.join(', ')}`);
  return { scenario, requests };
}
