import { useState } from 'react';
import { Button, FIELD, Problem } from '../components/ui.js';
import { Brand } from '../layouts/Shell.js';
import { post } from '../lib/api.js';

export default function Login({ local, onDone, admin = false }) {
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const enter = async (path, body) => {
    setBusy(true);
    setError(null);
    try {
      await post(path, body);
      await onDone();
    } catch (failure) {
      setError(failure.message);
      setBusy(false);
    }
  };
  const submit = (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    void enter('/auth/login', { username: form.get('username'), password: form.get('password') });
  };
  return (
    <main className="grid min-h-dvh place-items-center px-5 py-10">
      <div className="w-full max-w-sm">
        <Brand />
        <h1 className="mt-8">{admin ? 'Administrator sign-in' : 'Sign in'}</h1>
        <p className="mt-1 mb-6 text-dim">Let attackers reveal the weakness. Let AI fix it.</p>
        {error && (
          <div className="mb-4">
            <Problem>{error}</Problem>
          </div>
        )}
        {local && (
          <>
            <Button kind="primary" className="w-full" busy={busy} onClick={() => void enter('/auth/local')}>
              Continue on this computer
            </Button>
            <p className="mt-2 text-[0.8125rem] text-dim">No password is needed here, because the server only answers this computer.</p>
            <p className="my-6 border-t border-line pt-6 text-dim">Or use an account from Settings:</p>
          </>
        )}
        <form className="grid gap-3" onSubmit={submit}>
          <label className="grid gap-1 text-sm">
            Name
            <input className={FIELD} name="username" autoComplete="username" required />
          </label>
          <label className="grid gap-1 text-sm">
            Password
            <input className={FIELD} name="password" type="password" autoComplete="current-password" required />
          </label>
          <Button type="submit" kind={local ? 'quiet' : 'primary'} disabled={busy}>
            Sign in
          </Button>
        </form>
        {admin && (
          <p className="mt-6 text-dim">
            <a className="underline underline-offset-4 hover:text-honey" href="/settings">Back to the dashboard</a>
          </p>
        )}
      </div>
    </main>
  );
}
