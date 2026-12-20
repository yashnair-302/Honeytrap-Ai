import { Search } from 'lucide-react';
import { useState } from 'react';
import { Button, Empty, Facts, FIELD, Loading, moment, PageHead, Panel, plural, Problem, Resource, Status, Tag } from '../components/ui.js';
import { useAction, useLive } from '../lib/live.js';

const External = ({ href, children }) => (
  <a className="underline decoration-line underline-offset-4 hover:text-honey" href={href} target="_blank" rel="noreferrer">
    {children}
  </a>
);

function Results({ query }) {
  const { data, error } = useLive(`/intelligence/search?q=${encodeURIComponent(query)}`);
  if (error) return <Problem>{error}</Problem>;
  if (!data) return <Loading />;
  if (!data.results.length) return <Empty>Nothing in the library matches “{query}”.</Empty>;
  return (
    <ol className="grid gap-5 p-5">
      {data.results.map((r) => (
        <li key={r.id}>
          <p className="font-medium">
            <External href={r.url}>{r.title}</External>
          </p>
          <p className="flex flex-wrap items-center gap-2 text-dim">
            {r.heading}
            {r.cwe.slice(0, 4).map((c) => (
              <Tag key={c}>{c}</Tag>
            ))}
          </p>
          <p className="mt-1 max-w-[90ch] text-[0.8125rem] whitespace-pre-line">
            {r.text.slice(0, 520)}
            {r.text.length > 520 && '…'}
          </p>
        </li>
      ))}
    </ol>
  );
}

export default function Intelligence() {
  const { data: library, error } = useLive('/intelligence/sources');
  const weaknesses = useLive('/intelligence/vulnerabilities');
  const { run, busy, error: failure } = useAction();
  const [query, setQuery] = useState('');
  const [chosen, setChosen] = useState('CWE-639');
  const weakness = weaknesses.data?.find((w) => w.cwe === chosen);
  const submit = (event) => {
    event.preventDefault();
    setQuery(new FormData(event.currentTarget).get('q').trim());
  };
  return (
    <>
      <PageHead
        title="Threat intelligence"
        actions={
          <Button busy={library?.refreshing || busy !== null} onClick={() => void run('/intelligence/refresh')}>
            {library?.refreshing ? 'Updating the library' : 'Update from the official sites'}
          </Button>
        }
      >
        Official documents from OWASP, MITRE, NIST and the National Vulnerability Database. The agents search this library and quote it. No model was trained on it.
      </PageHead>
      {(error || failure) && <Problem>{error ?? failure}</Problem>}

      <Panel title="Search the library" aside={library && <span className="text-dim">{plural(library.passages, 'passage')}, {library.method}</span>} flush>
        <form className="flex gap-2 border-b border-line p-5" onSubmit={submit}>
          <input className={`${FIELD} min-w-0 flex-1`} type="search" name="q" aria-label="Search the library" placeholder="For example: check record ownership on the server" />
          <Button type="submit" kind="primary">
            <Search size={15} aria-hidden />
            Search
          </Button>
        </form>
        {query ? <Results query={query} /> : <Empty>Search for a weakness, a technique or a defence.</Empty>}
      </Panel>

      <Panel title="Weaknesses" flush>
        <Resource of={weaknesses} empty="The library is empty. Update it from the official sites.">
          {(list) => (
            <div className="grid lg:grid-cols-[19rem_minmax(0,1fr)]">
              <ul className="border-b border-line p-2 lg:border-r lg:border-b-0">
                {list.map((w) => (
                  <li key={w.cwe}>
                    <button type="button" aria-pressed={w.cwe === chosen} onClick={() => setChosen(w.cwe)} className={`w-full rounded px-3 py-1.5 text-left ${w.cwe === chosen ? 'bg-raised' : 'text-dim hover:text-ink'}`}>
                      <span className="font-medium">{w.cwe}</span> {w.name}
                    </button>
                  </li>
                ))}
              </ul>
              {weakness && (
                <div className="grid content-start gap-5 p-5">
                  <h3 className="text-lg font-semibold">
                    <External href={weakness.url}>
                      {weakness.cwe}: {weakness.name}
                    </External>
                  </h3>
                  <p className="max-w-[80ch] whitespace-pre-line">{weakness.description}</p>
                  <Facts items={[['OWASP categories', weakness.owasp.join(', ') || null], ['Also discussed in', weakness.references.join('; ') || null]]} />
                  {weakness.cves.length > 0 && (
                    <div>
                      <h4 className="mb-2 font-semibold">Published cases</h4>
                      <ul className="grid gap-3">
                        {weakness.cves.slice(0, 6).map((c) => (
                          <li key={c.id}>
                            <External href={`https://nvd.nist.gov/vuln/detail/${c.id}`}>{c.id}</External>
                            <p className="max-w-[85ch] text-[0.8125rem] text-dim">{c.summary}</p>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </Resource>
      </Panel>

      <Panel title="Documents" aside={library && <span className="text-dim">{library.refresh_days ? `Updated automatically every ${library.refresh_days} days` : 'Automatic updates are off'}</span>} flush>
        {library ? (
          <div className="max-h-[32rem] overflow-auto">
            <table className="data">
              <thead>
                <tr>
                  <th>Publisher</th>
                  <th>Document</th>
                  <th>Version</th>
                  <th>Passages</th>
                  <th>Published</th>
                  <th>Retrieved</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {library.sources.map((s) => (
                  <tr key={s.id}>
                    <td>{s.organization}</td>
                    <td>
                      <External href={s.url}>{s.title}</External>
                      {s.error && <span className="block text-[0.8125rem] text-bad">Last update failed: {s.error}</span>}
                    </td>
                    <td>{s.version}</td>
                    <td className="tabular-nums">{s.chunks}</td>
                    <td className="whitespace-nowrap">{s.published ?? <span className="text-dim">Kept current</span>}</td>
                    <td className="whitespace-nowrap">{moment(s.retrieved_at)}</td>
                    <td>
                      <Status value={s.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Loading />
        )}
      </Panel>
    </>
  );
}
