// The shield writes a patch that works whatever the application is built with. These tests are
// the promise it makes: every kind of attack the decoy sees is stopped, in its other spellings
// too, and no rule is ever offered that would stop a request an ordinary visitor made.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createBrain } from '../../engine/src/twin-generator/templates/brain.js';
import { createShield, exportsOf, fieldsOf, plain } from '../../engine/src/twin-generator/templates/shield.js';

let clock = Date.parse('2026-12-19T10:00:00Z');
const at = () => (clock += 1000);
const get = (pathname, query = '', extra = {}) => ({ method: 'GET', pathname, url: query ? `${pathname}?${query}` : pathname, sentText: '', status: 200, ip: '198.51.100.7', visitor: null, at: at(), ...extra });
const post = (pathname, body, extra = {}) => ({ method: 'POST', pathname, url: pathname, sentText: typeof body === 'string' ? body : JSON.stringify(body), status: 200, ip: '198.51.100.7', visitor: null, at: at(), ...extra });
const mark = (...templates) => templates.map((template) => ({ rule: 'test', template, severity: 'HIGH' }));

function setup() {
  const brain = createBrain();
  return { brain, shield: createShield(brain) };
}

/** Ordinary visitors first, so the shield knows what they send; then one attack. */
function attackAfter(shield, ordinary, attack, signs) {
  for (const r of ordinary) shield.learn(r);
  return shield.propose(shield.learn(attack, mark(...signs)));
}

const searches = ['apple', 'green tea', 'usb-c cable', 'Kaffee Würze', 'size 42'].map((q) => get('/api/products', `q=${encodeURIComponent(q)}`));

test('SQL injection in a search: the rule stops it and every other spelling of it, and searches still work', () => {
  const { shield } = setup();
  const rule = attackAfter(shield, searches, get('/api/products', `q=${encodeURIComponent("1' OR '1'='1")}`), ['INPUT_REACHED_ENGINE']);
  assert.equal(rule.kind, 'input');
  assert.deepEqual(rule.fields.map((f) => f.field), ['query.q']);
  assert.ok(rule.proof.passed, JSON.stringify(rule.proof));
  assert.ok(rule.proof.variants >= 8 && rule.proof.variantsStopped === rule.proof.variants);
  assert.ok(shield.approve(rule.id));
  assert.ok(shield.check(get('/api/products', `q=${encodeURIComponent(encodeURIComponent("1' OR 1=1--"))}`)));
  assert.equal(shield.check(get('/api/products', 'q=green%20tea')), null);
  assert.equal(shield.check(get('/api/products', 'q=Kaffee')), null);
});

test('cross-site scripting in a review: markup is stopped, ordinary punctuation is not', () => {
  const { shield } = setup();
  const reviews = ['Great value, would buy again!', 'Arrived late... still ok?', 'Five stars: works as described.', 'Meh.'].map((text) => post('/api/reviews', { text, stars: 4 }));
  const rule = attackAfter(shield, reviews, post('/api/reviews', { text: '<img src=x onerror=alert(document.cookie)>', stars: 5 }), ['INPUT_UNESCAPED_IN_ANSWER']);
  assert.ok(rule.proof.passed, JSON.stringify(rule.proof));
  shield.approve(rule.id);
  assert.ok(shield.check(post('/api/reviews', { text: '＜svg onload=alert(1)＞', stars: 5 })), 'full-width brackets are the same brackets');
  assert.equal(shield.check(post('/api/reviews', { text: 'Good, fast delivery!', stars: 5 })), null);
});

test('NoSQL injection: an operator object where text belongs is stopped by its shape', () => {
  const { shield } = setup();
  const lookups = ['a@example.test', 'b.c@example.test', 'd_e@example.test'].map((email) => post('/api/orders/lookup', { email }));
  const rule = attackAfter(shield, lookups, post('/api/orders/lookup', { email: { $ne: null } }), ['ANSWER_WIDENED']);
  assert.ok(rule.proof.passed, JSON.stringify(rule.proof));
  shield.approve(rule.id);
  assert.ok(shield.check(post('/api/orders/lookup', { email: { $gt: '' } })));
  assert.equal(shield.check(post('/api/orders/lookup', { email: 'f@example.test' })), null);
});

test('command injection and request forgery in a host field', () => {
  const { shield } = setup();
  const pings = ['example.com', 'shop.example.net', '10.1.2.3', 'cdn-2.example.org'].map((host) => get('/api/tools/ping', `host=${host}`));
  const command = attackAfter(shield, pings, get('/api/tools/ping', `host=${encodeURIComponent('example.com; cat /etc/passwd')}`), ['APPLICATION_BROKE']);
  assert.ok(command.proof.passed, JSON.stringify(command.proof));
  const forgery = shield.propose(shield.learn(get('/api/tools/ping', `host=${encodeURIComponent('http://169.254.169.254/latest/meta-data')}`), mark('SUSPICIOUS_INPUT')));
  assert.equal(forgery.id, command.id, 'the same field gets one rule, with both attacks as evidence');
  assert.ok(forgery.proof.passed && forgery.proof.attacks === 2, JSON.stringify(forgery.proof));
});

test('template injection and path traversal', () => {
  const { shield } = setup();
  const names = ['Alex', 'Sam Lee', 'Jo-Ann'].map((name) => get('/greet', `name=${encodeURIComponent(name)}`));
  assert.ok(attackAfter(shield, names, get('/greet', `name=${encodeURIComponent('{{7*7}}')}`), ['SUSPICIOUS_INPUT']).proof.passed);
  const files = ['manual.pdf', 'terms.pdf', 'size-chart.pdf'].map((f) => get('/api/files', `name=${f}`));
  assert.ok(attackAfter(shield, files, get('/api/files', `name=${encodeURIComponent('../../package.json')}`), ['SUSPICIOUS_INPUT']).proof.passed);
});

test('no rule is offered when the only way to stop the attack would stop real visitors too', () => {
  const { shield } = setup();
  const people = ["O'Brien", 'Smith-Jones', "D'Arcy-Lee", 'van der Berg'].map((n) => get('/api/people', `name=${encodeURIComponent(n)}`));
  assert.equal(attackAfter(shield, people, get('/api/people', `name=${encodeURIComponent("x' or 'a")}`), ['INPUT_REACHED_ENGINE']), null);
});

test('another account’s record: the shield answers it only for its owner', () => {
  const { brain, shield } = setup();
  brain.confirmOwner('/api/orders/:id', '101', 'user_a');
  brain.confirmOwner('/api/orders/:id', '202', 'user_b');
  const ordinary = [get('/api/orders/101', '', { visitor: 'user_a' }), get('/api/orders/202', '', { visitor: 'user_b' }), get('/api/orders/101', '', { visitor: 'user_a' })];
  const rule = attackAfter(shield, ordinary, get('/api/orders/202', '', { visitor: 'user_a' }), ['CROSS_ACCOUNT_ACCESS']);
  assert.equal(rule.kind, 'owner');
  assert.ok(rule.proof.passed, JSON.stringify(rule.proof));
  shield.approve(rule.id);
  assert.ok(shield.check(get('/api/orders/202', '', { visitor: 'user_a' })));
  assert.equal(shield.check(get('/api/orders/202', '', { visitor: 'user_b' })), null);
  assert.equal(exportsOf(rule).awsWaf, null, 'WAF cannot know who owns a record');
});

test('an administrative address: only accounts seen to be administrators get through', () => {
  const { brain, shield } = setup();
  brain.state.roles.set('admin_1', 'admin');
  const ordinary = [get('/api/admin/users', '', { visitor: 'admin_1' }), get('/api/admin/users', '', { visitor: 'admin_1' })];
  const rule = attackAfter(shield, ordinary, get('/api/admin/users', '', { visitor: 'user_b' }), ['ADMIN_PROBE']);
  assert.equal(rule.kind, 'role');
  assert.ok(rule.proof.passed);
});

test('an administrator whose role is unknown would be stopped, so the rule is not offered as safe', () => {
  const { shield } = setup();
  const ordinary = [get('/api/admin/users', '', { visitor: 'boss' }), get('/api/admin/users', '', { visitor: 'boss' })];
  const rule = attackAfter(shield, ordinary, get('/api/admin/users', '', { visitor: 'user_b' }), ['ADMIN_PROBE']);
  assert.equal(rule.proof.passed, false);
  assert.equal(shield.approve(rule.id), false, 'a rule that failed its proof cannot be switched on');
});

test('password guessing: one visitor is slowed down, a forgetful customer is not', () => {
  const { shield } = setup();
  const login = (ok, ip) => post('/api/login', { email: 'a@example.test', password: 'x' }, { status: ok ? 200 : 401, ip });
  for (const ok of [false, false, true]) shield.learn(login(ok, '192.0.2.10'));
  let rule = null;
  for (let i = 0; i < 8; i += 1) {
    const sample = shield.learn(login(false, '203.0.113.66'));
    rule = shield.propose(sample) ?? rule;
  }
  assert.equal(rule.kind, 'rate');
  assert.ok(rule.proof.passed, JSON.stringify(rule.proof));
  assert.ok(exportsOf(rule).awsWaf.Statement.RateBasedStatement);
});

test('a WAF form exists for inputs in the query and in JSON', () => {
  const { shield } = setup();
  const rule = attackAfter(shield, searches, get('/api/products', 'q=%3Cscript%3E'), ['SUSPICIOUS_INPUT']);
  const statement = JSON.stringify(exportsOf(rule).awsWaf);
  assert.ok(statement.includes('SingleQueryArgument') && statement.includes('URL_DECODE'));
});

test('values are read the way the application reads them', () => {
  assert.equal(plain('%2527'), "'");
  assert.equal(plain('a+b'), 'a b');
  assert.deepEqual(fieldsOf(post('/x', { a: { b: 'c' }, password: 'p' })).map((f) => f.field), ['body.a.b', 'body.a']);
});
