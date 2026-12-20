import { useEffect, useState } from 'react';
import { AGENT_NAMES } from '../components/Timeline.js';
import { Button, Facts, FIELD, LinkButton, Loading, Mono, moment, Note, PageHead, Panel, Problem, Status, words } from '../components/ui.js';
import { post, remove } from '../lib/api.js';
import { useAction, useLive } from '../lib/live.js';

const TONES = { CONNECTED: 'good', NOT_CONFIGURED: 'dim', LOCAL: 'cool', FALLBACK: 'honey', UNTESTED: 'honey', INSTALLED: 'cool', ERROR: 'bad' };
const LABELS = { CONNECTED: 'Connected', NOT_CONFIGURED: 'Not configured', LOCAL: 'Runs locally', FALLBACK: 'Partly available', UNTESTED: 'Not tested yet', INSTALLED: 'Installed', ERROR: 'Error' };

/** Sign-in happens on github.com. This page only shows the code to type there. */
function GitHub() {
  const { data: status } = useLive('/github/status');
  const { run, busy, error } = useAction();
  const [device, setDevice] = useState(null);
  const [problem, setProblem] = useState(null);
  useEffect(() => {
    if (!device) return undefined;
    const timer = setInterval(
      () =>
        post('/github/sign-in/check').then(
          (r) => r.signedIn && setDevice(null),
          (e) => {
            setProblem(e.message);
            setDevice(null);
          },
        ),
      (device.interval + 1) * 1000,
    );
    return () => clearInterval(timer);
  }, [device]);
  const begin = async () => {
    setProblem(null);
    const started = await run('/github/sign-in');
    if (started) setDevice(started);
  };
  if (!status) return <Loading />;
  // Nothing to show where GitHub sign-in is not set up: public repositories need none.
  if (!status.signedIn && !status.appConfigured) return null;
  return (
    <Panel title="GitHub" aside={<Status value={status.signedIn ? 'CONNECTED' : 'NOT_CONFIGURED'} label={status.signedIn ? 'Signed in' : 'Not signed in'} />}>
      <div className="grid justify-items-start gap-4">
        {(error || problem) && <Problem>{error ?? problem}</Problem>}
        {status.signedIn ? (
          <>
            <p>
              Signed in{status.account ? ` as ${status.account}` : ''} with GitHub. The token is encrypted on the server, used only for you, and never sent to this page.
            </p>
            {status.method === 'GitHub sign-in' && (
              <Button busy={busy !== null} onClick={() => void run('/github/sign-out')}>
                Sign out of GitHub
              </Button>
            )}
          </>
        ) : device ? (
          <>
            <p>
              Open{' '}
              <a className="underline underline-offset-4 hover:text-honey" href={device.url} target="_blank" rel="noreferrer">
                {device.url}
              </a>{' '}
              and enter this code:
            </p>
            <p className="rounded-md border border-line bg-raised px-5 py-3 font-mono text-2xl tracking-widest">{device.userCode}</p>
            <p className="text-dim" role="status">
              Waiting for you to approve on GitHub.
            </p>
          </>
        ) : (
          <>
            <p className="max-w-[75ch]">
              {status.privateAllowed
                ? 'You can analyse public repositories without signing in. Sign in to analyse private ones and to open pull requests.'
                : 'Sign in with your own GitHub account to turn tested fixes into pull requests in your own public repositories. Your sign-in is used only for you: nobody else using this site can see or use it.'}
            </p>
            {status.appConfigured ? (
              <Button kind="primary" busy={busy !== null} onClick={() => void begin()}>
                Sign in to GitHub
              </Button>
            ) : (
              <Note>
                To turn this on, create a GitHub App and put its client ID in <Mono>GITHUB_APP_CLIENT_ID</Mono> in the .env file. The steps are in docs/setup.md.
              </Note>
            )}
          </>
        )}
      </div>
    </Panel>
  );
}

function Users() {
  const { data: users } = useLive('/users');
  const { run, busy, error } = useAction();
  const add = async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    if (await run('/users', { username: values.get('username'), password: values.get('password'), role: values.get('role') })) form.reset();
  };
  return (
    <Panel title="People" flush>
      {error && (
        <div className="p-5">
          <Problem>{error}</Problem>
        </div>
      )}
      <table className="data">
        <thead>
          <tr>
            <th>Name</th>
            <th>Permission</th>
            <th>Added</th>
            <th>
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {users?.map((u) => (
            <tr key={u.id}>
              <td>{u.username === 'local-operator' ? 'This computer' : u.username}</td>
              <td>{u.role === 'admin' ? 'Administrator: can run agents and decide' : 'View only'}</td>
              <td>{moment(u.created_at)}</td>
              <td className="text-right">
                {u.username !== 'local-operator' && (
                  <Button busy={busy === u.id} onClick={() => void run(u.id, () => remove(`/users/${u.id}`))}>
                    Remove
                  </Button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <form className="flex flex-wrap items-end gap-3 border-t border-line p-5" onSubmit={add}>
        <label className="grid gap-1 text-sm">
          Name
          <input className={FIELD} name="username" autoComplete="off" required minLength={3} maxLength={60} />
        </label>
        <label className="grid gap-1 text-sm">
          Password, at least 10 characters
          <input className={FIELD} name="password" type="password" autoComplete="new-password" required minLength={10} />
        </label>
        <label className="grid gap-1 text-sm">
          Permission
          <select className={FIELD} name="role" defaultValue="viewer">
            <option value="viewer">View only</option>
            <option value="admin">Administrator</option>
          </select>
        </label>
        <Button type="submit" busy={busy === '/users'}>
          Add person
        </Button>
      </form>
    </Panel>
  );
}

/** A guest of the open demo sees only what is theirs: their own GitHub sign-in, and the way to sign in as administrator. */
function GuestSettings() {
  return (
    <>
      <PageHead title="Settings">Connect your own GitHub account. How the platform is set up is visible to the administrator only.</PageHead>
      <div className="grid items-start gap-6 xl:grid-cols-2">
        <GitHub />
        <Panel title="Administrator">
          <div className="grid justify-items-start gap-4">
            <p className="max-w-[75ch]">This is the open demo: anyone can use it without a password. The administrator signs in to manage the platform.</p>
            <LinkButton to="/admin-sign-in">Administrator sign-in</LinkButton>
          </div>
        </Panel>
      </div>
    </>
  );
}

export default function Settings() {
  const { data: session } = useLive('/auth/status');
  if (!session) return <Loading lines={6} />;
  return session.user?.username?.startsWith('guest') ? <GuestSettings /> : <AdminSettings />;
}

function AdminSettings() {
  const { data, error } = useLive('/settings');
  const { data: agents } = useLive('/dashboard/agents');
  const { run, busy, error: failure } = useAction();
  const toggle = (agent) => void run('/settings/agents', { rules_only: agents.filter((a) => (a.id === agent.id ? !a.rules_only : a.rules_only)).map((a) => a.id) });
  if (error) return <Problem>{error}</Problem>;
  if (!data) return <Loading lines={6} />;
  const { model } = data;
  return (
    <>
      <PageHead title="Settings and integrations">What is connected, and what runs on this computer instead. Keys and tokens stay on the server and are never shown.</PageHead>
      <Panel title="Integrations" flush>
        <table className="data">
          <thead>
            <tr>
              <th>Service</th>
              <th>Status</th>
              <th>What it does now</th>
              <th>Where to change it</th>
            </tr>
          </thead>
          <tbody>
            {/* Only what this deployment really uses: nothing that is switched off or unused. */}
            {data.integrations.filter((i) => i.status !== 'NOT_CONFIGURED' && i.name !== 'Amazon Cognito').map((i) => (
              <tr key={i.name}>
                <td className="font-medium whitespace-nowrap">{i.name}</td>
                <td>
                  <Status value={i.status} tone={TONES[i.status]} label={LABELS[i.status]} />
                </td>
                <td>{i.detail}</td>
                <td>
                  <Mono>{i.setting}</Mono>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
      <div className="grid items-start gap-6 xl:grid-cols-2">
        <GitHub />
        <Panel title="Language model">
          <Facts
            items={[
              ['Mode', model.label],
              ['Questions asked', `${model.questions} of at most ${model.maximumQuestions}`],
              ['Tokens used', `${model.tokens.input.toLocaleString('en')} in, ${model.tokens.output.toLocaleString('en')} out`],
              ['What it may do', 'Word explanations and propose one replacement function. It cannot confirm a weakness or approve a patch.'],
              ['Environment', words(data.environment)],
            ]}
          />
        </Panel>
      </div>
      {failure && <Problem>{failure}</Problem>}
      <Panel title="Agent configuration" flush>
        <table className="data">
          <thead>
            <tr>
              <th>Agent</th>
              <th>May use</th>
              <th>Language model</th>
            </tr>
          </thead>
          <tbody>
            {agents?.map((a) => (
              <tr key={a.id}>
                <td className="whitespace-nowrap">{AGENT_NAMES[a.id]}</td>
                <td>{a.tools.length ? <Mono>{a.tools.join(', ')}</Mono> : <span className="text-dim">No tools</span>}</td>
                <td>
                  <label className="flex items-center gap-2 whitespace-nowrap">
                    <input type="checkbox" className="h-4 w-4 accent-[#f5b301]" checked={!a.rules_only} disabled={busy !== null} onChange={() => toggle(a)} />
                    {a.rules_only ? 'Built-in rules only' : 'Used when connected'}
                  </label>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
      <Users />
    </>
  );
}
