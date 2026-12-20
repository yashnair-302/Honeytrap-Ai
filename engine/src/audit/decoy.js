import { PAIRS } from '../weaknesses/injection.js';

// The same reading of an owner field as the decoy's own (templates/brain.js), so names match.
const OWNER_FIELD = /^(user|owner|account|customer|author|member|seller|creator)_?id$/i;
function ownerIn(text) {
  let answer;
  try {
    answer = JSON.parse(text);
  } catch {
    return null;
  }
  const body = answer && typeof answer === 'object' ? (answer.data ?? answer) : null;
  for (const object of [body, Array.isArray(body) ? body[0] : null])
    for (const [key, value] of Object.entries(object && typeof object === 'object' && !Array.isArray(object) ? object : {}))
      if (OWNER_FIELD.test(key) && ['string', 'number'].includes(typeof value) && String(value).length < 40) return `user_${value}`;
  return null;
}

/**
 * Repeats an attack on a live decoy: the application's own code, built from its own
 * Dockerfile, isolated and holding only synthetic records. It works for any stack the
 * decoy could build, which makes it the copy to test when the repository has no
 * honeytrap.json to start one with. Requests carry the validation key, so the decoy does
 * not take them for a new visitor. The result has the shape of a test suite.
 */
export async function reproduceOnDecoy({ url, key, learned }, { category, endpoint, input }) {
  const [method, template] = String(endpoint ?? '').split(' ');
  const test = (name, passed, error) => ({ name, passed, ...(error && { error }) });
  const ask = async (path, { token, body } = {}) => {
    const response = await fetch(url + path, {
      method: body ? method : 'GET',
      headers: { 'x-validation-key': key, 'user-agent': 'honeytrap-audit', ...(token && { authorization: `Bearer ${token}` }), ...(body && { 'content-type': 'application/json' }) },
      body: body && JSON.stringify(body),
      redirect: 'manual',
      signal: AbortSignal.timeout(15_000),
    });
    return { status: response.status, text: await response.text() };
  };
  const fill = (id) => template.replace(/:\w+|\{\w+\}|<[^>]+>/, encodeURIComponent(id));
  const base = { category, endpoint, where: 'the live decoy', input: input ?? null };

  /**
   * Without two bait accounts that each own a record here, a record whose own answer names
   * another account as its owner (as {"UserId":3}) still shows the weakness: a bait account
   * signed in as somebody else asks for it and is given it.
   */
  const namedOwner = async (attacker) => {
    const same = (t) => t.split(' ').at(-1).replace(/:\w+/g, ':id') === template?.replace(/:\w+|\{\w+\}|<[^>]+>/g, ':id');
    const record = (learned?.others ?? []).find((r) => same(r.template) && r.owner && r.owner !== attacker?.visitor);
    if (!attacker?.token || !record)
      return { ...base, tests: null, problem: 'The decoy has no bait account signed in and knows no record behind this endpoint that belongs to another account' };
    const taken = await ask(fill(record.id), { token: attacker.token });
    const missing = await ask(fill('999999999'), { token: attacker.token });
    const named = ownerIn(taken.text);
    const tests = [
      test('A bait account is signed in', true),
      test(`The record names its owner (${record.owner}), who is not the bait account`, Boolean(named) && named !== attacker.visitor, !named && 'The answer names no owner'),
    ];
    const worked = taken.status < 400 && taken.text !== missing.text && Boolean(named) && named !== attacker.visitor;
    tests.push(test('EXPLOIT: one account receives the record of another', worked, !worked && `Received HTTP ${taken.status}${taken.status < 400 ? ', but not a record of another account' : ''}`));
    return {
      ...base, tests, problem: null,
      accounts: [{ user_id: `bait account (${attacker.visitor ?? 'signed in'})`, resource: null }, { user_id: record.owner, resource: String(record.id) }],
      proof: worked && `A bait account received record ${record.id}, whose own answer names ${record.owner} as its owner`,
    }; // prettier-ignore
  };

  if (category === 'SQL_INJECTION') {
    const [from, name] = String(input ?? '').split('.');
    if (!template || (from !== 'query' && from !== 'body') || !name) return { ...base, tests: null, problem: 'It is not known which field carried the attack, so it cannot be repeated' };
    const token = learned?.baits?.[0]?.token;
    const send = (value) =>
      from === 'query' ? ask(`${template.replace(/\/:\w+.*$/, '')}?${encodeURIComponent(name)}=${encodeURIComponent(value)}`, { token }) : ask(template, { token, body: { [name]: value } });
    // An answer may repeat what was sent; that is no difference in the data.
    const answer = async (value) => {
      const { status, text } = await send(value);
      return `${status} ${text.replaceAll(JSON.stringify(value).slice(1, -1), '').replaceAll(value, '')}`;
    };
    const ordinary = await send('ordinary');
    const tests = [test('Ordinary text is answered without an error', ordinary.status < 500, ordinary.status >= 500 && `Received HTTP ${ordinary.status}`)];
    let worked = null;
    for (const [yes, no] of [...PAIRS.quoted, ...PAIRS.number]) {
      const [always, never] = [await answer(yes), await answer(no)];
      // Asked twice, so that an answer that differs every time is not mistaken for an effect.
      if (Number(always.slice(0, 3)) < 400 && always !== never && always === (await answer(yes))) {
        worked = yes;
        break;
      }
    }
    tests.push(test(`EXPLOIT: a condition sent as "${name}" is carried out by the database`, Boolean(worked), !worked && 'The condition changed nothing'));
    // What an ordinary search gets, so a patch can be checked to answer it the same way.
    return { ...base, tests, problem: null, ordinary: `${ordinary.status} ${ordinary.text.slice(0, 4000)}`, proof: worked && `"${worked}" in ${input} changed what the database returned` };
  }

  if (category === 'IDOR') {
    const same = (t) => t.split(' ').at(-1).replace(/:\w+/g, ':id') === template?.replace(/:\w+|\{\w+\}|<[^>]+>/g, ':id');
    const [attacker, victim] = learned?.baits ?? [];
    const theirs = victim?.owned?.find((r) => same(r.template));
    const mine = attacker?.owned?.find((r) => same(r.template));
    if (!attacker?.token || !victim?.token || !theirs || !mine) return namedOwner(attacker);
    const own = await ask(fill(mine.id), { token: attacker.token });
    const owners = await ask(fill(theirs.id), { token: victim.token });
    const taken = await ask(fill(theirs.id), { token: attacker.token });
    const missing = await ask(fill('999999999'), { token: attacker.token });
    const tests = [
      test('An account can open its own record', own.status < 400, own.status >= 400 && `Received HTTP ${own.status}`),
      test('The owner can open the other record', owners.status < 400, owners.status >= 400 && `Received HTTP ${owners.status}`),
    ];
    // The attacker sees what the owner sees, and not what a record that does not exist shows.
    const worked = taken.status < 400 && taken.text === owners.text && taken.text !== missing.text && taken.text !== own.text;
    tests.push(test('EXPLOIT: one account receives the record of another', worked, !worked && `Received HTTP ${taken.status}${taken.status < 400 ? ', but not the owner’s record' : ''}`));
    return {
      ...base, tests, problem: null,
      accounts: [{ user_id: 'bait account A', resource: String(mine.id) }, { user_id: 'bait account B', resource: String(theirs.id) }],
      proof: worked && `Bait account A received record ${theirs.id}, which belongs to bait account B`,
    }; // prettier-ignore
  }
  return { ...base, tests: null, problem: `Repeating ${category} on a live decoy is not supported yet` };
}
