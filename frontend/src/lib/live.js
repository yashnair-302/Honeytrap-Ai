import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { get, post } from './api.js';

// One WebSocket is shared by the whole dashboard. Every message means something
// really changed on the server, so each mounted query loads again.
let version = 0;
let online = true;
let socket = null;
let wanted = false;
let pending = null;
const listeners = new Set();
const announce = () => listeners.forEach((l) => l());

function bump() {
  pending ??= setTimeout(() => {
    pending = null;
    version++;
    announce();
  }, 150);
}

function open() {
  const { protocol, host } = window.location;
  socket = new WebSocket(`${protocol === 'https:' ? 'wss' : 'ws'}://${host}/api/ws`);
  socket.onmessage = () => {
    online = true;
    bump();
  };
  const mine = socket;
  socket.onclose = () => {
    if (socket !== mine) return; // An older connection, already replaced.
    socket = null;
    if (!wanted) return;
    online = false;
    announce();
    setTimeout(() => wanted && !socket && open(), 2000);
  };
}

export function connect() {
  wanted = true;
  if (!socket) open();
  return () => {
    wanted = false;
    const closing = socket;
    socket = null;
    closing?.close();
  };
}

const subscribe = (listener) => {
  listeners.add(listener);
  return () => listeners.delete(listener);
};
export const useOnline = () => useSyncExternalStore(subscribe, () => online);

/** Loads a path and keeps it current. A 404 means "nothing yet", not an error. */
export function useLive(path) {
  const current = useSyncExternalStore(subscribe, () => version);
  const [state, setState] = useState({ path, data: null, error: null, loading: true });
  const [tick, setTick] = useState(0);
  // One request at a time per query. Changes during a request cause one more load afterwards, not a queue.
  const flight = useRef({ path: null, busy: false, again: false });
  useEffect(() => {
    if (!path) return undefined;
    const own = flight.current;
    if (own.busy && own.path === path) {
      own.again = true;
      return undefined;
    }
    let active = true;
    Object.assign(own, { path, busy: true, again: false });
    const settle = (next) => {
      if (own.path === path) own.busy = false;
      if (!active) return;
      setState({ path, data: null, error: null, loading: false, ...next });
      if (own.again) setTick((n) => n + 1);
    };
    get(path).then(
      (data) => settle({ data }),
      (error) => {
        if (error.status === 401) window.dispatchEvent(new Event('signed-out'));
        settle({ error: error.status === 404 ? null : error.message });
      },
    );
    // A newer change keeps this answer (it is still the latest); leaving the address drops it.
    return () => {
      active = active && own.busy && own.path === path;
    };
  }, [path, current, tick]);
  // Never show one record's data under another record's address.
  return state.path === path ? state : { data: null, error: null, loading: Boolean(path) };
}

/** Runs one server action at a time and reports whether it is busy or failed. */
export function useAction() {
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const run = useCallback(async (key, work) => {
    setBusy(key);
    setError(null);
    try {
      const result = await (typeof work === 'function' ? work() : post(key, work));
      bump();
      return result ?? true;
    } catch (failure) {
      setError(failure.message);
      return null;
    } finally {
      setBusy(null);
    }
  }, []);
  return { run, busy, error, clear: () => setError(null) };
}
