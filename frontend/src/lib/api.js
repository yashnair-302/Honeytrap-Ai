async function read(response) {
  const text = await response.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    /* An error page from something in between. */
  }
  if (response.ok) return data;
  const details = data?.details?.length ? ` (${data.details.join('; ')})` : '';
  throw Object.assign(new Error(`${data?.error ?? `The server answered ${response.status}`}${details}`), { status: response.status });
}

const send = (method, path, body) =>
  fetch(`/api${path}`, { method, headers: body ? { 'content-type': 'application/json' } : undefined, body: body ? JSON.stringify(body) : undefined }).then(read);

export const get = (path) => send('GET', path);
export const post = (path, body) => send('POST', path, body ?? {});
export const remove = (path) => send('DELETE', path);
export const text = (path) => fetch(`/api${path}`).then((r) => r.text());
