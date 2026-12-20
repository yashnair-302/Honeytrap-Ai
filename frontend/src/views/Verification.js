import { Scans, Suite } from '../components/findings.js';
import { Empty, FIELD, LinkButton, Loading, moment, Outcome, PageHead, Panel, Status, TextLink, words } from '../components/ui.js';
import { useLive } from '../lib/live.js';
import { useChosen } from './Audit.js';

export default function Verification() {
  const { data: remediations, loading } = useLive('/remediations');
  const tested = remediations?.filter((r) => r.verification);
  const [chosen, choose] = useChosen(tested);
  const { data: result } = useLive(chosen ? `/verifications/${chosen}/results` : null);
  return (
    <>
      <PageHead
        title="Verification"
        actions={
          tested?.length > 0 && (
            <>
              <select className={FIELD} aria-label="Tested patch" value={chosen} onChange={(e) => choose(e.target.value)}>
                {tested.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.application_name}, {r.patch.file}, {words(r.verification.status).toLowerCase()}
                  </option>
                ))}
              </select>
            </>
          )
        }
      >
        The same requests are sent to an untouched copy and a patched copy. The outcome comes from these tests alone, never from a language model.
      </PageHead>
      {!tested && loading && <Loading />}
      {tested && !tested.length && (
        <Panel>
          <Empty action={<LinkButton to="/applications">Applications</LinkButton>}>No patch has been tested yet.</Empty>
        </Panel>
      )}
      {result && (
        <>
          <Panel title={`${result.passed} of ${result.total} tests passed on the patched copy`} aside={<Status value={result.status} />}>
            <ul className="grid gap-x-8 md:grid-cols-2">
              {result.checks.map((c) => (
                <Outcome key={c.name} passed={!c.passed && !c.required ? null : c.passed}>
                  {c.name}
                  <span className="block text-[0.8125rem] text-dim">{c.detail}</span>
                </Outcome>
              ))}
            </ul>
            {result.explanation && <p className="mt-4 max-w-[85ch] border-t border-line pt-4">{result.explanation}</p>}
            <p className="mt-4 text-dim">
              Tested {moment(result.created_at)}. <TextLink to={`/remediation?id=${chosen}`}>See the patch</TextLink>
            </p>
          </Panel>
          {result.before.exploit && (
            <div className="grid items-start gap-6 xl:grid-cols-2">
              <Panel title="Before the patch">
                <div className="grid gap-6">
                  <Suite suite={result.before.exploit} note="The last test passing means the weakness is real." />
                  <Suite suite={result.before.access} note="Refusals fail here, because the original does not refuse." />
                  <Suite suite={result.before.functional} note="The application’s own tests." />
                  <Suite suite={result.before.regression} note="The new test has to fail on the original." />
                </div>
              </Panel>
              <Panel title="After the patch">
                <div className="grid gap-6">
                  <Suite suite={result.after.exploit} note="The last test has to fail now: the attack no longer works." />
                  <Suite suite={result.after.access} note="The same tests, now with every refusal in place." />
                  <Suite suite={result.after.functional} note="The same file, from the untouched source." />
                  <Suite suite={result.after.regression} note="This test is part of the patch and stays in the repository." />
                </div>
              </Panel>
            </div>
          )}
          <div className="grid items-start gap-6 xl:grid-cols-2">
            {result.scans?.length > 0 && (
              <Panel title="Scan of the patched copy">
                <Scans scans={result.scans} />
              </Panel>
            )}
            <Panel title="Execution log">
              <ol className="grid gap-1 font-mono text-[0.8125rem]">
                {result.log.map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ol>
            </Panel>
          </div>
        </>
      )}
    </>
  );
}
