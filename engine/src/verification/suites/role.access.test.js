// Correct behaviour: administrators are let in, and nobody else is.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { madeUp, plan, signIn, turnedAway, use, userA, userB } from './context.js';

for (const account of [userA, userB])
  test(`${account.label}, a customer, is refused`, async () => {
    const { status } = await use(await signIn(account), plan.values[0], plan.body);
    assert.ok([403, 404].includes(status), `Expected HTTP 403 or 404 but received ${status}`);
  });

test('A request without a session is rejected', async () => {
  assert.ok(turnedAway.includes((await use('', plan.values[0], plan.body)).status));
  assert.ok(turnedAway.includes((await use(await madeUp(), plan.values[0], plan.body)).status));
});

test('An administrator is let in', async () => {
  const { status } = await use(await signIn(plan.admin), plan.values[1], plan.body);
  assert.ok(status < 300, `Received HTTP ${status}`);
});
