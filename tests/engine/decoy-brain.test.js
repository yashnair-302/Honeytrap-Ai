// What a live decoy decides about each visit, tested on the shapes real applications answer with.
//
// A decoy that quietly treats an attack as an ordinary visit is worse than no decoy, because the
// customer trusts the green light. These tests are what stands between that and a release: each one
// is a way an application can be built, and the decoy has to come to the right judgement without
// being told anything about the technology behind it.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createBrain } from '../../engine/src/twin-generator/templates/brain.js';

const jwt = (claims) => `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.signature`;
const json = { 'content-type': 'application/json' };
const templates = (indicators) => indicators.map((i) => i.template);

/** Signs an account in the way OWASP Juice Shop does: a token and the account's basket in one answer. */
function signedIn(brain, { email, id, basket, role }) {
  const token = jwt({ data: { id, email, role } });
  const answer = JSON.stringify({ authentication: { token, bid: basket, umail: email } });
  const visitor = brain.learnSignIn('POST', '/rest/user/login', JSON.stringify({ email, password: 'secret' }), 200, json, answer);
  return { visitor, headers: { authorization: `Bearer ${token}` } };
}

test('an account that signs in is recognised again by its token', () => {
  const brain = createBrain();
  const { visitor, headers } = signedIn(brain, { email: 'a@example.test', id: 27, basket: 7 });
  assert.equal(visitor, 'user_27');
  assert.equal(brain.visitorOf(headers), 'user_27');
});

test('a record named in the sign-in answer is learned as that account’s own', () => {
  // The field is called "bid" under "authentication". Reading the whole path instead of the field
  // name made the decoy throw this away as a token, and then it could not tell whose basket was whose.
  const brain = createBrain();
  const { visitor } = signedIn(brain, { email: 'a@example.test', id: 27, basket: 7 });
  assert.ok(brain.state.ownIds.get(visitor).has('7'), 'the basket in the sign-in answer belongs to the account');
});

test('an account reaching its own record is an ordinary visit', () => {
  const brain = createBrain();
  const { visitor } = signedIn(brain, { email: 'a@example.test', id: 27, basket: 7 });
  brain.confirmOwner('/rest/basket/:id', '7', visitor);
  const seen = brain.judge({ method: 'GET', pathname: '/rest/basket/7', url: '/rest/basket/7', sentText: '', status: 200, visitor, ip: '10.0.0.2' });
  assert.deepEqual(seen.indicators, []);
});

test('an account reaching another account’s record is reported, with the owner named', () => {
  const brain = createBrain();
  const owner = signedIn(brain, { email: 'owner@example.test', id: 27, basket: 7 });
  brain.confirmOwner('/rest/basket/:id', '7', owner.visitor);
  const visitor = signedIn(brain, { email: 'other@example.test', id: 28, basket: 8 });
  const seen = brain.judge({ method: 'GET', pathname: '/rest/basket/7', url: '/rest/basket/7', sentText: '', status: 200, visitor: visitor.visitor, ip: '10.0.0.3' });
  assert.deepEqual(templates(seen.indicators), ['CROSS_ACCOUNT_ACCESS']);
  assert.deepEqual([seen.id, seen.owner], ['7', 'user_27']);
});

test('an answer that names the owner teaches the decoy whose record it is', () => {
  // Nothing was learned at sign-in; the application's own answer says UserId.
  const brain = createBrain();
  const body = JSON.stringify({ status: 'success', data: { id: 7, UserId: 27, Products: [] } });
  brain.learnOwnership(null, 'GET', '/rest/basket/:id', '7', 200, body);
  const visitor = signedIn(brain, { email: 'other@example.test', id: 28, basket: 8 });
  const seen = brain.judge({ method: 'GET', pathname: '/rest/basket/7', url: '/rest/basket/7', sentText: '', status: 200, visitor: visitor.visitor, ip: '10.0.0.3' });
  assert.deepEqual(templates(seen.indicators), ['CROSS_ACCOUNT_ACCESS']);
  assert.equal(seen.owner, 'user_27');
});

test('an identifier that is not the visitor’s own is never passed off as normal, even when the owner is unknown', () => {
  const brain = createBrain();
  const owner = signedIn(brain, { email: 'owner@example.test', id: 27, basket: 7 });
  // The decoy knows this address carries accounts' records, but not who owns number 99.
  brain.confirmOwner('/rest/basket/:id', '7', owner.visitor);
  const visitor = signedIn(brain, { email: 'other@example.test', id: 28, basket: 8 });
  const seen = brain.judge({ method: 'GET', pathname: '/rest/basket/99', url: '/rest/basket/99', sentText: '', status: 200, visitor: visitor.visitor, ip: '10.0.0.3' });
  assert.deepEqual(templates(seen.indicators), ['UNOWNED_RECORD_ACCESS']);
  assert.equal(seen.owner, null, 'it does not invent an owner it never saw');
});

test('an address that carries nobody’s records raises no alarm', () => {
  const brain = createBrain();
  const visitor = signedIn(brain, { email: 'a@example.test', id: 28, basket: 8 });
  const seen = brain.judge({ method: 'GET', pathname: '/rest/products/12', url: '/rest/products/12', sentText: '', status: 200, visitor: visitor.visitor, ip: '10.0.0.3' });
  assert.deepEqual(seen.indicators, [], 'a product catalogue is not a record of an account');
});

test('a visitor who walks through identifiers is reported for enumeration', () => {
  const brain = createBrain({ enumerationThreshold: 4 });
  const owner = signedIn(brain, { email: 'owner@example.test', id: 27, basket: 7 });
  brain.confirmOwner('/rest/basket/:id', '7', owner.visitor);
  const visitor = signedIn(brain, { email: 'other@example.test', id: 28, basket: 8 });
  let seen;
  for (const id of [11, 12, 13, 14])
    seen = brain.judge({ method: 'GET', pathname: `/rest/basket/${id}`, url: `/rest/basket/${id}`, sentText: '', status: 200, visitor: visitor.visitor, ip: '10.0.0.3' });
  assert.ok(templates(seen.indicators).includes('IDENTIFIER_ENUMERATION'));
});

test('attack input is recognised wherever the visitor puts it', () => {
  const brain = createBrain();
  const sql = brain.judge({ method: 'GET', pathname: '/rest/products/search', url: "/rest/products/search?q=x')) OR 1=1 --", sentText: '', status: 200, visitor: null, ip: '10.0.0.3' });
  assert.ok(templates(sql.indicators).includes('SUSPICIOUS_INPUT'));
  const body = brain.judge({ method: 'POST', pathname: '/api/notes', url: '/api/notes', sentText: JSON.stringify({ text: "<script>alert(1)</script>" }), status: 201, visitor: null, ip: '10.0.0.3' });
  assert.ok(templates(body.indicators).includes('SUSPICIOUS_INPUT'));
});

test('an ordinary customer doing ordinary things is left alone', () => {
  const brain = createBrain();
  const { visitor } = signedIn(brain, { email: 'a@example.test', id: 28, basket: 8 });
  brain.confirmOwner('/rest/basket/:id', '8', visitor);
  const quiet = [
    { method: 'GET', pathname: '/rest/products', url: '/rest/products' },
    { method: 'GET', pathname: '/rest/basket/8', url: '/rest/basket/8' },
    { method: 'POST', pathname: '/api/BasketItems', url: '/api/BasketItems', sentText: JSON.stringify({ ProductId: 6, quantity: 1 }) },
    { method: 'GET', pathname: '/assets/public/images/products/apple_juice.jpg', url: '/assets/public/images/products/apple_juice.jpg' },
  ];
  for (const request of quiet) {
    const seen = brain.judge({ sentText: '', status: 200, visitor, ip: '10.0.0.4', ...request });
    assert.deepEqual(seen.indicators, [], `${request.method} ${request.pathname} must not be flagged`);
  }
});

test('an administrator is not treated as a probe, and a customer is', () => {
  const brain = createBrain();
  const admin = signedIn(brain, { email: 'admin@example.test', id: 1, basket: 1, role: 'admin' });
  const customer = signedIn(brain, { email: 'a@example.test', id: 28, basket: 8 });
  const asAdmin = brain.judge({ method: 'GET', pathname: '/api/admin/overview', url: '/api/admin/overview', sentText: '', status: 200, visitor: admin.visitor, ip: '10.0.0.5' });
  const asCustomer = brain.judge({ method: 'GET', pathname: '/api/admin/overview', url: '/api/admin/overview', sentText: '', status: 200, visitor: customer.visitor, ip: '10.0.0.6' });
  assert.deepEqual(templates(asAdmin.indicators), []);
  assert.deepEqual(templates(asCustomer.indicators), ['ADMIN_PROBE']);
});

test('a decoy that learned nothing says which rules it cannot apply, instead of looking ready', async () => {
  const brain = createBrain();
  const off = brain.detection().filter((r) => !r.active).map((r) => r.rule);
  assert.deepEqual(off.sort(), ['live-cross-account', 'live-enumeration', 'live-foreign-change', 'live-unknown', 'live-unowned-record', 'live-wider-answer']);
  for (const rule of brain.detection()) assert.ok(rule.reason.length > 10, `${rule.rule} must say why`);
  // Every rule the decoy is told to watch has to appear in what it reports about itself.
  const { liveRules } = await import('../../engine/src/twin-generator/live.js');
  assert.deepEqual(brain.detection().map((r) => r.rule).sort(), liveRules().map((r) => r.id).sort());
});

test('a decoy that learned the application reports its record rules as ready', () => {
  const brain = createBrain({ endpoints: ['GET /rest/basket/:id'] });
  const owner = signedIn(brain, { email: 'owner@example.test', id: 27, basket: 7 });
  brain.confirmOwner('/rest/basket/:id', '7', owner.visitor);
  const ready = brain.detection().filter((r) => r.active).map((r) => r.rule);
  assert.ok(ready.includes('live-cross-account') && ready.includes('live-unowned-record'));
});

test('addresses built in pieces inside a bundle are still found', () => {
  // The Angular bundle of OWASP Juice Shop never writes "/rest/basket/:id" in one piece. Missing
  // this meant the decoy never knew baskets belong to accounts, and an attack looked like a visit.
  const brain = createBrain();
  const bundle = 'get(e){return this.http.get(`${this.host}/rest/basket/${e}`)}' + 'const u="/api/Users/";const s=`${h}/rest/products/search?q=`';
  brain.learnFromText(bundle);
  const found = [...brain.state.templates];
  assert.ok(found.includes('/rest/basket/:id'), `expected the basket address, found ${found.join(', ')}`);
  assert.ok(found.includes('/api/Users/:id'));
  assert.ok(brain.state.surface.has('GET /rest/products/search'), 'an address without an identifier is known too');
});

// ---- What the application did, not what the attack looked like.
//
// An attacker is creative: there is no list of payloads that stays complete. These tests use
// attacks written in ways no pattern in this project looks for, and the decoy still has to
// notice, because it watches what the application did with what it was sent.

const answered = (over) => ({ text: '', contentType: 'application/json', bytes: 200, location: null, ...over });
const kinds = (seen) => seen.indicators.map((i) => i.template);

test('markup a visitor sent, returned in a page unescaped, is noticed however it was written', () => {
  const brain = createBrain();
  // No <script>, no onerror=, nothing this project has a pattern for.
  const payload = '<svg/onload=fetch`//x.test`>';
  const seen = brain.judge({
    method: 'GET', pathname: '/search', url: `/search?q=${encodeURIComponent(payload)}`, sentText: '', status: 200, visitor: null, ip: '10.0.0.9',
    answer: answered({ contentType: 'text/html; charset=utf-8', text: `<h1>No results for ${payload}</h1>`, bytes: 400 }),
  });
  assert.ok(kinds(seen).includes('INPUT_UNESCAPED_IN_ANSWER'));
});

test('an ordinary search is not mistaken for an attack', () => {
  const brain = createBrain();
  const seen = brain.judge({
    method: 'GET', pathname: '/search', url: '/search?q=O%27Brien%20%26%20sons', sentText: '', status: 200, visitor: null, ip: '10.0.0.9',
    answer: answered({ contentType: 'text/html', text: '<h1>No results for O\'Brien &amp; sons</h1>', bytes: 400 }),
  });
  assert.deepEqual(kinds(seen), [], 'an apostrophe in a name is not markup, and the page escaped the rest');
});

test('a database answering in its own words is noticed, whatever reached it', () => {
  const brain = createBrain();
  const seen = brain.judge({
    method: 'POST', pathname: '/api/notes', url: '/api/notes', sentText: JSON.stringify({ title: 'x' }), status: 200, visitor: null, ip: '10.0.0.9',
    answer: answered({ text: '{"error":"SequelizeDatabaseError: unterminated quoted string"}' }),
  });
  assert.ok(kinds(seen).includes('INPUT_REACHED_ENGINE'));
});

test('an answer far wider than the address usually gives is noticed', () => {
  const brain = createBrain();
  const ask = (query, bytes) =>
    brain.judge({ method: 'GET', pathname: '/api/items', url: `/api/items?q=${query}`, sentText: '', status: 200, visitor: null, ip: '10.0.0.9', answer: answered({ bytes }) });
  for (const n of [1, 2, 3, 4, 5]) ask(`item${n}`, 500);
  assert.ok(kinds(ask('anything', 90_000)).includes('ANSWER_WIDENED'), 'every record came back at once');
  assert.deepEqual(kinds(ask('item6', 520)), [], 'an ordinary answer is still ordinary');
});

test('being sent on to a host the visitor chose is noticed', () => {
  const brain = createBrain();
  const seen = brain.judge({
    method: 'GET', pathname: '/go', url: '/go?next=https://attacker.test/take', sentText: '', status: 302, visitor: null, ip: '10.0.0.9',
    answer: answered({ location: 'https://attacker.test/take', bytes: 0 }),
  });
  assert.ok(kinds(seen).includes('REDIRECT_TO_VISITOR_HOST'));
});

test('the application breaking on what a visitor sent is noticed', () => {
  const brain = createBrain();
  const seen = brain.judge({
    method: 'GET', pathname: '/api/items/7', url: '/api/items/7?sort=%00%00', sentText: '', status: 500, visitor: null, ip: '10.0.0.9',
    answer: answered({ text: 'Internal Server Error', contentType: 'text/plain', bytes: 21 }),
  });
  assert.ok(kinds(seen).includes('APPLICATION_BROKE'));
});

test('a change to somebody else’s record that the application carried out is the strongest sign', () => {
  const brain = createBrain();
  const owner = signedIn(brain, { email: 'owner@example.test', id: 27, basket: 7 });
  brain.confirmOwner('/api/orders/:id', '7', owner.visitor);
  const visitor = signedIn(brain, { email: 'other@example.test', id: 28, basket: 8 });
  const seen = brain.judge({
    method: 'PUT', pathname: '/api/orders/7', url: '/api/orders/7', sentText: JSON.stringify({ address: 'elsewhere' }), status: 200, visitor: visitor.visitor, ip: '10.0.0.9',
    answer: answered({ text: '{"ok":true}' }),
  });
  assert.ok(kinds(seen).includes('FOREIGN_RECORD_CHANGED'));
  assert.ok(kinds(seen).includes('CROSS_ACCOUNT_ACCESS'));
});

test('a picture or a script is never judged', () => {
  const brain = createBrain();
  const seen = brain.judge({
    method: 'GET', pathname: '/assets/main.js', url: '/assets/main.js', sentText: '', status: 200, visitor: null, ip: '10.0.0.9',
    answer: answered({ contentType: 'text/javascript', text: 'const x="<div>"', bytes: 90_000 }),
  });
  assert.deepEqual(kinds(seen), []);
});

test('the decoy proves to itself that each rule fires, and says which it cannot prove', () => {
  const ready = createBrain();
  const owner = signedIn(ready, { email: 'owner@example.test', id: 27, basket: 7 });
  const bait = signedIn(ready, { email: 'bait@example.test', id: 28, basket: 8 });
  ready.state.baits.push({ visitor: bait.visitor });
  ready.confirmOwner('/rest/basket/:id', '7', owner.visitor);
  const proven = Object.fromEntries(ready.rehearse().map((r) => [r.rule, r.proven]));
  for (const rule of ['live-cross-account', 'live-foreign-change', 'live-unowned-record', 'live-unescaped', 'live-engine-error', 'live-broke', 'live-redirect', 'live-admin', 'live-unknown', 'live-input'])
    assert.equal(proven[rule], true, `${rule} should prove itself`);

  // A decoy that could not link records to accounts must say so, not claim it is watching.
  const blind = createBrain();
  const unproven = blind.rehearse().filter((r) => !r.proven).map((r) => r.rule);
  assert.deepEqual(unproven.sort(), ['live-cross-account', 'live-foreign-change', 'live-unowned-record']);
});

test('rehearsing changes nothing the decoy knows', () => {
  const brain = createBrain();
  const bait = signedIn(brain, { email: 'bait@example.test', id: 28, basket: 8 });
  brain.state.baits.push({ visitor: bait.visitor });
  const before = JSON.stringify([[...brain.state.templates], [...brain.state.surface], [...brain.state.ownerOf]]);
  brain.rehearse();
  assert.equal(JSON.stringify([[...brain.state.templates], [...brain.state.surface], [...brain.state.ownerOf]]), before);
});
