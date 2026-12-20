// Describes the secure behaviour. The same file runs before and after a patch.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { leaks, madeUp, request, signIn, turnedAway, urlFor, userA, userB } from './context.js';

const refused = async (account, owner) => {
  const { status, text } = await request(urlFor(owner.resource), await signIn(account));
  // Some applications say 404, so that nobody learns the record exists.
  assert.ok([403, 404].includes(status), `Expected HTTP 403 or 404 but received ${status}`);
  const own = await request(urlFor(account.resource), await signIn(account));
  const theirs = await request(urlFor(owner.resource), await signIn(owner));
  assert.ok(!leaks(text, theirs.text, own.text), 'The refusal must not contain the record');
};

test(`${userA.label} can open ${userA.resource}`, async () => {
  const { status, text } = await request(urlFor(userA.resource), await signIn(userA));
  assert.equal(status, 200);
  assert.ok(text.length > 2);
});

test(`${userB.label} can open ${userB.resource}`, async () => {
  const { status, text } = await request(urlFor(userB.resource), await signIn(userB));
  assert.equal(status, 200);
  assert.ok(text.length > 2);
});

test(`${userA.label} is refused ${userB.resource}`, () => refused(userA, userB));
test(`${userB.label} is refused ${userA.resource}`, () => refused(userB, userA));

test('A request without a session is rejected', async () => {
  assert.ok(turnedAway.includes((await request(urlFor(userA.resource))).status));
});

test('A made-up session is rejected', async () => {
  assert.ok(turnedAway.includes((await request(urlFor(userA.resource), await madeUp())).status));
});
