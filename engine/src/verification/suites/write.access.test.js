// Correct behaviour: each account changes its own record and nobody else's.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { madeUp, plan, see, signIn, turnedAway, use, userA, userB } from './context.js';

for (const [account, owner] of [[userA, userB], [userB, userA]])
  test(`${account.label} is refused ${owner.resource}`, async () => {
    const before = await see(owner);
    const { status } = await use(await signIn(account), owner.resource, plan.bodies[0]);
    assert.ok([403, 404].includes(status), `Expected HTTP 403 or 404 but received ${status}`);
    assert.equal(await see(owner), before, 'The record was changed all the same');
  });

test('A request without a session is rejected', async () => {
  assert.ok(turnedAway.includes((await use('', userA.resource, plan.bodies[0])).status));
  assert.ok(turnedAway.includes((await use(await madeUp(), userA.resource, plan.bodies[0])).status));
});

for (const account of [userA, userB])
  test(`${account.label} can change ${account.resource}`, async () => {
    const { status } = await use(await signIn(account), account.resource, plan.bodies[1]);
    assert.ok(status < 300, `Received HTTP ${status}`);
  });
