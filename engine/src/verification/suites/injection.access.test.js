// Correct behaviour once values are passed as parameters: text is only ever text.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { madeUp, plan, send, signedIn, signIn, turnedAway, userA } from './context.js';

// plan.pairs: the same text twice, once with a condition that is always true and once with one that never is.
// An answer may repeat what was sent, which is no difference in the data.
const answer = async (value, cookie) => {
  const { status, text } = await send(value, cookie);
  return { status, text: `${status} ${text.replaceAll(JSON.stringify(value).slice(1, -1), '').replaceAll(value, '')}` };
};

test('A quotation mark is ordinary text', async () => {
  const { status } = await send("O'Brien", await signIn(userA));
  assert.ok(status < 500, `Received HTTP ${status}`);
});

test('Conditions in the text change nothing', async () => {
  const cookie = await signIn(userA);
  for (const [yes, no] of plan.pairs) assert.equal((await answer(yes, cookie)).text, (await answer(no, cookie)).text);
});

test('A request without a session is still rejected', { skip: !signedIn }, async () => {
  assert.ok(turnedAway.includes((await send(plan.ordinary)).status));
  assert.ok(turnedAway.includes((await send(plan.ordinary, await madeUp())).status));
});
