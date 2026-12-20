import { Download } from 'lucide-react';
import { CodeDiff, CodeView } from '../components/CodeDiff.js';
import { Button, Empty, Facts, FIELD, LinkButton, Loading, Mono, moment, Note, PageHead, Panel, Problem, Severity, Status, TextLink, words } from '../components/ui.js';
import { useAction, useLive } from '../lib/live.js';
import { useChosen } from './Audit.js';

const OUTCOME = {
  chosen: ['good', 'Chosen'],
  possible: ['dim', 'Next in line'],
  'failed before': ['bad', 'Failed its tests'],
  'rejected on reading': ['bad', 'Did not remove the weakness'],
  'not suitable': ['dim', 'Does not fit this attack'],
  'not possible': ['dim', 'Not possible here'],
};

/** Every repair the planner weighed, best first, with the reasons for and against. */
function Choice({ patch }) {
  if (!patch?.plan?.length) return null;
  return (
    <Panel title="How the repair was chosen" aside={patch.rule && <span className="text-dim">{patch.plan.length} options weighed</span>}>
      <div className="grid gap-4">
        {patch.rule && (
          <p className="max-w-[75ch]">
            <span className="text-dim">Rule the attack broke: </span>
            {patch.rule}
          </p>
        )}
        <ol className="grid gap-3">
          {patch.plan.map((option) => {
            const [tone, label] = OUTCOME[option.status] ?? ['dim', words(option.status)];
            const why = option.status === 'chosen' || option.status === 'possible' ? option.reasons : [option.problem];
            return (
              <li key={option.id} className="grid gap-1 rounded-md border border-line px-4 py-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Status value={option.status} tone={tone} label={label} />
                  <span className={option.status === 'chosen' ? 'font-medium' : ''}>{option.name}</span>
                </div>
                {why?.filter(Boolean).length > 0 && <p className="text-dim">{why.filter(Boolean).join('. ')}.</p>}
              </li>
            );
          })}
        </ol>
      </div>
    </Panel>
  );
}

const writtenBy = (patch) =>
  patch.source === 'language model' ? 'Language model, checked by the engine' : patch.plan?.length ? `Repair planner, best of ${patch.plan.length} options` : 'Repair planner';

function Review({ item }) {
  const { run, busy, error } = useAction();
  // A pull request needs a GitHub sign-in that may write to the repository.
  const { data: github } = useLive('/github/status');
  const decide = (approve) => () => void run(`/remediations/${item.id}/decision`, { approve });
  const pull = item.pull_request;
  return (
    <Panel title="Your decision" aside={<Status value={item.decision ?? (item.status === 'VERIFIED' ? 'AWAITING_APPROVAL' : item.status)} />}>
      <div className="grid gap-4">
        {error && <Problem>{error}</Problem>}
        {item.error && <Note>{item.error}</Note>}
        {item.status === 'VERIFIED' && !item.decision && (
          <>
            <p className="max-w-[75ch]">The patch passed its tests. HONEYTRAP AI never merges or deploys, so nothing changes until you act. Approving records your decision here; you still merge the change yourself.</p>
            <div className="flex flex-wrap gap-2">
              <Button kind="primary" disabled={busy !== null} onClick={decide(true)}>
                Approve patch
              </Button>
              <Button disabled={busy !== null} onClick={decide(false)}>
                Reject patch
              </Button>
            </div>
          </>
        )}
        {item.decision && (
          <p>
            {words(item.decision)} by {item.decided_by === 'local-operator' ? 'you, on this computer' : item.decided_by}, {moment(item.decided_at)}.
          </p>
        )}
        {item.status === 'NEEDS_HUMAN' && (
          <>
            <p>Two patches did not pass the tests, so a person has to look at this.</p>
            <div>
              <Button busy={busy !== null} onClick={() => void run(`/remediations/${item.vulnerability_id}/start`)}>
                Try again
              </Button>
            </div>
          </>
        )}
        <div className="flex flex-wrap gap-2 border-t border-line pt-4">
          <LinkButton href={`/api/remediations/${item.id}/patch/download`}>
            <Download size={15} aria-hidden />
            Patch file
          </LinkButton>
          {item.verification && (
            <LinkButton href={`/api/remediations/${item.id}/report/download`}>
              <Download size={15} aria-hidden />
              Report
            </LinkButton>
          )}
          {pull ? (
            <LinkButton href={pull.url} target="_blank" rel="noreferrer">
              Open pull request #{pull.number}
            </LinkButton>
          ) : (
            item.status === 'VERIFIED' &&
            item.mode === 'GITHUB' &&
            github?.signedIn && (
              <Button busy={busy === '/pull-requests/create'} disabled={item.decision === 'REJECTED'} onClick={() => void run('/pull-requests/create', { remediation_id: item.id })}>
                Open pull request
              </Button>
            )
          )}
        </div>
      </div>
    </Panel>
  );
}

const CHANGES = {
  'CWE-89': ['any visitor could change what the database does through', 'the text a visitor sends is only ever data.'],
  'CWE-862': ['every signed-in customer could use', 'only administrators are let in, everyone else gets a 403.'],
  'CWE-22': ['a visitor could read files outside the intended folder through', 'only files in that folder can be opened.'],
};
const impactOf = ({ cwe, endpoint }) => {
  const write = !endpoint.startsWith('GET ');
  const [before, after] = CHANGES[cwe] ?? [`any signed-in account could ${write ? 'change' : 'read'} another account’s record through`, `the server answers 403 before any data is ${write ? 'changed' : 'returned'}.`];
  return `Before: ${before} ${endpoint}. After: ${after}`;
};

export default function Remediation() {
  const { data: list, loading } = useLive('/remediations');
  const [chosen, choose] = useChosen(list);
  const item = list?.find((r) => r.id === chosen);
  const { data: patch } = useLive(item?.patch ? `/remediations/${chosen}/patch` : null);
  const changed = patch?.files.find((f) => f.path === patch.file)?.content;
  const test = patch?.files.find((f) => f.path === patch.regression_test);
  return (
    <>
      <PageHead
        title="Remediation"
        actions={
          list?.length > 0 && (
            <select className={FIELD} aria-label="Patch" value={chosen} onChange={(e) => choose(e.target.value)}>
              {list.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.application_name}, {r.patch?.file ?? 'no patch yet'}, {moment(r.created_at)}
                </option>
              ))}
            </select>
          )
        }
      >
        Small patches for confirmed weaknesses, written in a separate copy. The original source is never edited.
      </PageHead>
      {!list && loading && <Loading />}
      {list && !list.length && (
        <Panel>
          <Empty action={<LinkButton to="/applications">Applications</LinkButton>}>No patch has been written yet. One is written as soon as the Auditor confirms a weakness.</Empty>
        </Panel>
      )}
      {item && (
        <>
          <div className="grid items-start gap-6 xl:grid-cols-2">
            <Panel title="The fix">
              <div className="grid gap-5">
                <p>{item.patch?.summary ?? 'The patch is being written.'}</p>
                <Facts
                  items={[
                    ['Weakness', item.vulnerability && <TextLink to={`/investigations/${item.vulnerability.investigation_id}`}>{`${item.vulnerability.name} (${item.vulnerability.cwe})`}</TextLink>],
                    ['Severity', item.vulnerability && <Severity value={item.vulnerability.severity} />],
                    ['Security impact', item.vulnerability && impactOf(item.vulnerability)],
                    ['Changed file', item.patch && <Mono>{item.patch.file}</Mono>],
                    ['Added test', item.patch?.regression_test && <Mono>{item.patch.regression_test}</Mono>],
                    ['Repair', item.patch?.strategy],
                    ['Written by', item.patch && writtenBy(item.patch)],
                    ['Attempts', item.attempts],
                    ['Tests', item.verification && <TextLink to={`/verification?id=${item.id}`}>{`${item.verification.passed} of ${item.verification.total} passed`}</TextLink>],
                    ['Branch', item.branch && <Mono>{item.branch}</Mono>],
                    ['Pull request', item.pull_request ? <Status value={item.pull_request.state} /> : 'Not opened'],
                  ]}
                />
              </div>
            </Panel>
            <Review item={item} />
          </div>
          <Choice patch={item.patch} />
          {patch && changed && (
            <Panel title="Original and patched code" aside={<Mono>{patch.file}</Mono>} flush>
              <CodeDiff before={patch.original_file} after={changed} file={patch.file} />
            </Panel>
          )}
          {test && (
            <Panel title="New regression test" aside={<Mono>{test.path}</Mono>} flush>
              <CodeView code={test.content} file={test.path} />
            </Panel>
          )}
        </>
      )}
    </>
  );
}
