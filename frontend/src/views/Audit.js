import { useSearchParams } from 'react-router-dom';
import { Scans, Suite, VulnerableCode } from '../components/findings.js';
import { Empty, Facts, FIELD, LinkButton, Loading, moment, Note, Outcome, PageHead, Panel, percent, Severity, Status, TextLink, words } from '../components/ui.js';
import { useLive } from '../lib/live.js';

/** Remembers the chosen record in the address, so it can be linked to. */
export function useChosen(list) {
  const [search, setSearch] = useSearchParams();
  const wanted = search.get('id');
  const chosen = list?.find((i) => i.id === wanted)?.id ?? list?.[0]?.id ?? null;
  return [chosen, (id) => setSearch({ id })];
}

const CHECKED = {
  IDOR: 'The server compares the owner with the signed-in account',
  SQL_INJECTION: 'What the visitor sends stays out of the text of SQL statements',
  MISSING_ROLE: 'The server checks the role of the account',
  PATH_TRAVERSAL: 'File names from the visitor stay inside their folder',
};

export default function Audit() {
  const { data, loading } = useLive('/investigations');
  const audited = data?.filter((i) => ['CONFIRMED', 'NOT_CONFIRMED', 'INCONCLUSIVE'].includes(i.status));
  const [chosen, choose] = useChosen(audited);
  const { data: investigation } = useLive(chosen ? `/investigations/${chosen}` : null);
  const audit = investigation?.audit;
  return (
    <>
      <PageHead
        title="Code audit"
        actions={
          audited?.length > 0 && (
            <select className={FIELD} aria-label="Audit" value={chosen} onChange={(e) => choose(e.target.value)}>
              {audited.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.endpoint}: {words(i.status).toLowerCase()}, {moment(i.created_at)}
                </option>
              ))}
            </select>
          )
        }
      >
        The Auditor reads the original source without relying on the Detective, then attacks an isolated copy. An attack that works there is proof. An endpoint is cleared only when the attack fails and the code shows why.
      </PageHead>
      {!audited && loading && <Loading />}
      {audited && !audited.length && (
        <Panel>
          <Empty action={<LinkButton to="/applications">Applications</LinkButton>}>No audit has run yet. One starts when a visitor of the decoy does something that could be a weakness in the original.</Empty>
        </Panel>
      )}
      {audit && (
        <>
          <Panel title={`${audit.name} in ${investigation.application_name}`} aside={<Status value={audit.status} />}>
            <div className="grid gap-8 lg:grid-cols-2">
              <div>
                <h3 className="mb-1 font-semibold">Root cause</h3>
                <p>{audit.root_cause}</p>
                <h3 className="mt-5 mb-1 font-semibold">Recommendation</h3>
                <p>{audit.recommended_fix}</p>
              </div>
              <Facts
                items={[
                  ['Category', `${audit.cwe}, ${audit.owasp}`],
                  audit.status === 'CONFIRMED' && ['Severity', <Severity key="s" value={audit.severity} />],
                  ['Confidence', percent(audit.confidence)],
                  ['Investigation', <TextLink key="i" to={`/investigations/${chosen}`}>Open</TextLink>],
                ]}
              />
            </div>
          </Panel>
          <Panel title="Source">
            <VulnerableCode audit={audit} />
          </Panel>
          <div className="grid items-start gap-6 xl:grid-cols-2">
            <Panel title="Evidence from the source">
              <ul className="grid list-disc gap-1.5 pl-5">
                {audit.evidence
                  .filter((e) => !/in the isolated copy/.test(e))
                  .map((e) => (
                    <li key={e}>{e}</li>
                  ))}
              </ul>
            </Panel>
            <Panel title="Evidence from the isolated copy">
              {audit.test_evidence.length ? (
                <Suite suite={{ suite: 'Attack reproduction', passed: audit.test_evidence.filter((t) => t.passed).length, total: audit.test_evidence.length, tests: audit.test_evidence }} />
              ) : (
                <Note>{audit.facts.problem ?? 'No test was run.'}</Note>
              )}
            </Panel>
          </div>
          <Panel title="Scanners">
            <Scans scans={audit.scans} />
          </Panel>
          <Panel title="What was checked">
            <ul className="grid gap-x-8 md:grid-cols-2">
              <Outcome passed={audit.facts.route_found}>The endpoint exists in the original source</Outcome>
              <Outcome passed={Boolean(audit.facts.authentication?.length)}>The current user has to be signed in</Outcome>
              <Outcome passed={Boolean(audit.facts.protected)}>{CHECKED[audit.facts.category] ?? CHECKED.IDOR}</Outcome>
              <Outcome passed={audit.facts.tests ? !audit.facts.reproduced : null}>An isolated copy resists the attack</Outcome>
              <Outcome passed={audit.facts.route_found ? !audit.facts.siblings.length : null}>No other endpoint has the same mistake</Outcome>
            </ul>
          </Panel>
        </>
      )}
    </>
  );
}
