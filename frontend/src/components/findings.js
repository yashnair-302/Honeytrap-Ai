import { CodeView } from './CodeDiff.js';
import { Empty, Facts, Mono, Outcome, Severity, Status } from './ui.js';

export function Scans({ scans }) {
  if (!scans?.length) return <Empty>No scanner has run.</Empty>;
  return (
    <ul className="grid gap-4">
      {scans.map((s) => (
        <li key={s.tool}>
          <p className="flex flex-wrap items-center gap-3">
            <span className="font-medium">{s.tool}</span>
            <Status value={s.status} tone={s.status === 'COMPLETED' ? 'good' : s.status === 'FAILED' ? 'bad' : 'dim'} />
          </p>
          <p className="text-dim">
            {s.detail}
            {s.status === 'COMPLETED' && `. ${s.findings.length || 'No'} ${s.findings.length === 1 ? 'finding' : 'findings'}`}
          </p>
          {s.findings.length > 0 && (
            <ul className="mt-2 grid gap-2 rounded-md bg-raised px-4 py-3">
              {s.findings.slice(0, 20).map((f, i) => (
                <li key={i}>
                  <Severity value={f.severity} /> <Mono>{`${f.file}${f.line ? `:${f.line}` : ''}`}</Mono>
                  <p className="mt-0.5 text-[0.8125rem]">{f.message}</p>
                </li>
              ))}
            </ul>
          )}
        </li>
      ))}
    </ul>
  );
}

export function Suite({ suite, title, note }) {
  if (!suite) return null;
  return (
    <div className="min-w-0">
      <div className="flex items-baseline justify-between gap-3">
        <h3 className="font-semibold">{title ?? suite.suite}</h3>
        <span className="text-dim tabular-nums">
          {suite.passed} of {suite.total} passed
        </span>
      </div>
      {note && <p className="text-[0.8125rem] text-dim">{note}</p>}
      <ul className="mt-1.5">
        {suite.tests.map((t) => (
          <Outcome key={t.name} passed={t.passed}>
            {t.name}
            {t.error && <span className="block text-[0.8125rem] text-dim">{t.error}</span>}
          </Outcome>
        ))}
      </ul>
    </div>
  );
}

export function References({ items }) {
  return (
    <ul className="grid gap-4">
      {items.map((r, i) => (
        <li key={i}>
          <a className="font-medium underline decoration-line underline-offset-4 hover:text-honey" href={r.url} target="_blank" rel="noreferrer">
            {r.title}
          </a>
          <p className="text-dim">
            {r.relevance}. Section: {r.heading}.
          </p>
          <p className="mt-1 border-l-2 border-line pl-4 text-[0.8125rem] text-dim">{r.excerpt}</p>
          <p className="mt-1 text-[0.8125rem] text-dim">
            {r.organization}, {r.version}. {r.license}.
          </p>
        </li>
      ))}
    </ul>
  );
}

export function VulnerableCode({ audit }) {
  const { facts } = audit;
  if (!facts?.code) return <Empty>The endpoint is not in the original source.</Empty>;
  return (
    <div className="grid gap-5">
      <Facts
        items={[
          ['File', <Mono key="f">{`${audit.file}, line ${audit.line}`}</Mono>],
          ['Function', <Mono key="n">{audit.function}</Mono>],
          ['Sign-in check', facts.authentication.join(', ') || null],
          ['Protection', facts.protected ? facts.checks.map((c) => c.code).join('; ') || 'In place' : facts.state === 'unclear' ? 'Could not be followed' : 'Missing'],
          ['Query', facts.query && <Mono>{facts.query}</Mono>],
          ['Owner column', facts.owner_column && <Mono>{facts.owner_column}</Mono>],
          ['Input', facts.input_fields.join(', ') || null],
          ['Files inspected', facts.files_inspected.length],
        ]}
      />
      <div className="overflow-hidden rounded-md border border-line">
        <CodeView code={facts.code} file={audit.file} firstLine={facts.code_line} marked={audit.status === 'CONFIRMED' ? [audit.line] : []} />
      </div>
    </div>
  );
}
