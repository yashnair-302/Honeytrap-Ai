// jsdom has no server of its own, keeps no cookies for Node's fetch, and lacks
// a few layout APIs. Point requests at the test backend and fill those gaps.
import { vi } from 'vitest';

const base = 'http://localhost:5950';
let cookie = '';
const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init = {}) => {
  const url = typeof input === 'string' && input.startsWith('/') ? base + input : input;
  const response = await realFetch(url, { ...init, headers: { ...init.headers, ...(cookie && { cookie }) } });
  const set = response.headers.getSetCookie().find((c) => c.startsWith('honeytrap_session='));
  if (set) cookie = set.split(';')[0];
  return response;
};

/** Stands in for the live connection: announces a change twice a second. */
class TestSocket extends EventTarget {
  constructor() {
    super();
    this.timer = setInterval(() => this.onmessage?.({ data: '{}' }), 500);
  }
  close() {
    clearInterval(this.timer);
  }
}
globalThis.WebSocket = TestSocket;
globalThis.ResizeObserver = class {
  observe() {}
  unobserve() {}
  disconnect() {}
};
Element.prototype.scrollTo = () => undefined;

// The code editor needs a real browser; tests read the code as plain text instead.
vi.mock('../src/components/CodeDiff.js', () => ({
  CodeDiff: ({ after }) => <pre>{after}</pre>,
  CodeView: ({ code }) => <pre>{code}</pre>,
}));
