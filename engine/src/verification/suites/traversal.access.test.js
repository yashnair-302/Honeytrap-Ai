// Correct behaviour: the intended files open, and no way leads out of their folder.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { madeUp, plan, send, signedIn, signIn, turnedAway, userA } from './context.js';

for (const name of plan.files)
  test(`${name} can be opened`, async () => {
    assert.equal((await send(name, await signIn(userA))).status, 200);
  });

test('No spelling of the way out works', async () => {
  const cookie = await signIn(userA);
  for (const way of [...plan.ways, ...plan.ways.flatMap((w) => [`./${w}`, `${plan.good}/../${w}`, encodeURIComponent(w)])]) {
    assert.ok(!(await send(way, cookie)).text.includes(plan.marker), way);
  }
});

test('A request without a session is still rejected', { skip: !signedIn }, async () => {
  assert.ok(turnedAway.includes((await send(plan.good)).status));
  assert.ok(turnedAway.includes((await send(plan.good, await madeUp())).status));
});
