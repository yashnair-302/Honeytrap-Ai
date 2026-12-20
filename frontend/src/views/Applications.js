import { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Button, Empty, FIELD, LinkButton, moment, PageHead, Panel, Problem, Resource, Status, TextLink } from '../components/ui.js';
import { get } from '../lib/api.js';
import { useAction, useLive } from '../lib/live.js';
import { LaunchDemo } from './Overview.js';

function Connect({ onClose }) {
  const navigate = useNavigate();
  const { run, busy, error } = useAction();
  const { data: github } = useLive('/github/status');
  const [known, setKnown] = useState([]);
  const [name, setName] = useState('');
  const [branches, setBranches] = useState([]);
  const [authorized, setAuthorized] = useState(false);
  const signedIn = github?.signedIn;
  useEffect(() => {
    if (signedIn) get('/github/repositories').then(setKnown, () => setKnown([]));
  }, [signedIn]);
  const loadBranches = () => /^[\w.-]+\/[\w.-]+$/.test(name) && get(`/github/branches?repository=${encodeURIComponent(name)}`).then(setBranches, () => setBranches([]));

  const submit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const application = await run('/repositories/connect', { repository: name, branch: form.get('branch') || null, folder: form.get('folder') ?? '', authorized });
    if (application) navigate(`/applications/${application.id}`);
  };
  return (
    <Panel title="Connect a GitHub repository" aside={<Button onClick={onClose}>Close</Button>}>
      <form className="grid max-w-2xl gap-4" onSubmit={submit}>
        {error && <Problem>{error}</Problem>}
        <p className="text-dim">
          {signedIn ? (
            `Signed in${github.account ? ` as ${github.account}` : ''}.`
          ) : github?.appConfigured && github.privateAllowed ? (
            <>
              Public repositories work without signing in. For private ones, and to open pull requests, <TextLink to="/settings">sign in to GitHub</TextLink> first.
            </>
          ) : github?.appConfigured ? (
            <>
              Public GitHub repositories can be connected. To get fixes as pull requests in your own repository, <TextLink to="/settings">sign in to GitHub</TextLink> first.
            </>
          ) : (
            'Public GitHub repositories can be connected.'
          )}
        </p>
        <label className="grid gap-1 text-sm">
          Repository
          <input className={FIELD} name="repository" placeholder="owner/name" list="repositories" value={name} onChange={(e) => setName(e.target.value)} onBlur={() => void loadBranches()} required />
          <datalist id="repositories">
            {known.map((r) => (
              <option key={r.fullName} value={r.fullName} />
            ))}
          </datalist>
        </label>
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="grid gap-1 text-sm">
            Branch
            <input className={FIELD} name="branch" placeholder="Default branch" list="branches" />
            <datalist id="branches">
              {branches.map((b) => (
                <option key={b.name} value={b.name} />
              ))}
            </datalist>
          </label>
          <label className="grid gap-1 text-sm">
            Folder, if the application is not at the top
            <input className={FIELD} name="folder" placeholder="apps/shop" />
          </label>
        </div>
        <label className="flex items-start gap-3">
          <input type="checkbox" className="mt-1 h-4 w-4 accent-[#f5b301]" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
          <span>
            I own this repository or have permission to analyse it.
            <span className="block text-[0.8125rem] text-dim">The source is copied to this computer, read without being changed, and tested only in isolated copies.</span>
          </span>
        </label>
        <div>
          <Button type="submit" kind="primary" busy={busy !== null} disabled={!authorized || !name}>
            Connect repository
          </Button>
        </div>
      </form>
    </Panel>
  );
}

export default function Applications() {
  const list = useLive('/applications');
  const [search, setSearch] = useSearchParams();
  const { run, busy, error } = useAction();
  const connecting = search.has('connect');
  return (
    <>
      <PageHead
        title="Applications"
        actions={
          <>
            <Button onClick={() => setSearch('connect')}>Connect GitHub</Button>
            <LaunchDemo />
          </>
        }
      >
        Both kinds of application go through exactly the same agents and steps.
      </PageHead>
      {error && <Problem>{error}</Problem>}
      {connecting && <Connect onClose={() => setSearch('')} />}
      <Panel flush>
        <Resource of={list} empty={<Empty>No application yet. Launch the sample website to see a complete run, or connect a repository you may analyse.</Empty>}>
          {(rows) => (
            <table className="data">
              <thead>
                <tr>
                  <th>Application</th>
                  <th>Source</th>
                  <th>Branch</th>
                  <th>Framework</th>
                  <th>Language</th>
                  <th>Analysis</th>
                  <th>Twin</th>
                  <th>Last analysed</th>
                  <th>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => (
                  <tr key={a.id}>
                    <td className="font-medium">
                      <TextLink to={`/applications/${a.id}`}>{a.name}</TextLink>
                    </td>
                    <td>{a.repository ? a.repository.full_name : 'Built-in sample website'}</td>
                    <td>{a.branch ?? <span className="text-dim">None</span>}</td>
                    <td>{a.framework ?? <span className="text-dim">Not analysed</span>}</td>
                    <td>{a.language ?? <span className="text-dim">Not analysed</span>}</td>
                    <td>
                      <Status value={a.analysis_status} />
                    </td>
                    <td>{a.twin ? <Status value={a.twin.status} /> : <span className="text-dim">None</span>}</td>
                    <td className="whitespace-nowrap">{moment(a.last_analyzed_at)}</td>
                    <td className="text-right whitespace-nowrap">
                      {a.generatable !== null && (
                        <span className="mr-2">
                          <LinkButton to={`/applications/${a.id}#blueprint`}>View blueprint</LinkButton>
                        </span>
                      )}
                      <Button busy={a.busy || busy === `/applications/${a.id}/analyze`} onClick={() => void run(`/applications/${a.id}/analyze`)}>
                        Analyse
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Resource>
      </Panel>
    </>
  );
}
