import { Check, LoaderCircle, Minus, X } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';

const TONES = {
  good: 'bg-good-deep text-good',
  bad: 'bg-bad-deep text-bad',
  honey: 'bg-honey-deep text-honey',
  cool: 'bg-cool-deep text-cool',
  dim: 'bg-raised text-dim',
};

export function Tag({ tone = 'dim', children }) {
  return <span className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-[0.8125rem] font-medium whitespace-nowrap ${TONES[tone]}`}>{children}</span>;
}

const STATUS = {
  good: 'CONFIRMED_FIXED LIVE VALIDATED ANALYZED VERIFIED APPROVED PASSED COMPLETED DONE CONNECTED READY RUNNING_OK NOT_CONFIRMED merged',
  honey: 'RUNNING WORKING ANALYZING GENERATING VALIDATING DEPLOYING STARTING MONITORING INVESTIGATING AWAITING_APPROVAL PENDING PARTIALLY_PASSED NEEDS_HUMAN UNTESTED FALLBACK open',
  bad: 'FAILED CONFIRMED ERROR REJECTED INTERRUPTED NOT_AVAILABLE',
  cool: 'RESUMED GENERATED RECORDED LINKED RESOLVED LOCAL INSTALLED INCONCLUSIVE',
};
const toneOf = (status) => Object.keys(STATUS).find((t) => STATUS[t].split(' ').includes(status)) ?? 'dim';

const ACRONYMS = { IDOR: 'IDOR', api: 'API', SQL_INJECTION: 'SQL injection' };
export const words = (text) => {
  if (!text) return '';
  if (ACRONYMS[text]) return ACRONYMS[text];
  const t = text.toLowerCase().replaceAll('_', ' ');
  return t[0].toUpperCase() + t.slice(1);
};
export const Status = ({ value, tone, label }) => <Tag tone={tone ?? toneOf(value)}>{label ?? words(value)}</Tag>;
export const Severity = ({ value }) => <Tag tone={{ HIGH: 'bad', MEDIUM: 'honey', LOW: 'cool' }[value] ?? 'dim'}>{words(value)}</Tag>;

export function Panel({ title, aside, children, flush = false }) {
  return (
    <section className="min-w-0 rounded-lg border border-line bg-panel">
      {title && (
        <header className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-line px-5 py-3">
          <h2>{title}</h2>
          {aside}
        </header>
      )}
      <div className={flush ? 'overflow-x-auto' : 'p-5'}>{children}</div>
    </section>
  );
}

export function PageHead({ title, children, actions }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4">
      <div className="max-w-[70ch]">
        <h1>{title}</h1>
        {children && <p className="mt-1 text-dim">{children}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

const BUTTONS = {
  primary: 'bg-honey text-ground hover:bg-honey-bright disabled:bg-honey-deep disabled:text-dim',
  quiet: 'border border-line bg-raised text-ink hover:border-dim disabled:text-dim disabled:hover:border-line',
};
const SHAPE = 'inline-flex h-9 items-center justify-center gap-2 rounded-md px-3.5 text-sm font-semibold whitespace-nowrap transition-colors';

export function Button({ kind = 'quiet', busy = false, children, className = '', ...props }) {
  return (
    <button type="button" {...props} disabled={props.disabled || busy} className={`${SHAPE} ${BUTTONS[kind]} ${className}`}>
      {busy && <LoaderCircle size={15} className="animate-spin" aria-hidden />}
      {children}
    </button>
  );
}

export function LinkButton({ kind = 'quiet', to, href, children, ...props }) {
  const look = `${SHAPE} ${BUTTONS[kind]}`;
  return to ? (
    <Link to={to} className={look} {...props}>
      {children}
    </Link>
  ) : (
    <a href={href} className={look} {...props}>
      {children}
    </a>
  );
}

export const TextLink = ({ to, children }) => (
  <Link to={to} className="underline decoration-line underline-offset-4 hover:text-honey hover:decoration-honey">
    {children}
  </Link>
);

export function Problem({ children }) {
  return (
    <p role="alert" className="rounded-md border border-bad/40 bg-bad-deep px-4 py-2.5 text-bad">
      {children}
    </p>
  );
}

export const Note = ({ children }) => <p className="rounded-md border border-line bg-raised px-4 py-2.5 text-dim">{children}</p>;

export function Empty({ children, action }) {
  return (
    <div className="grid justify-items-center gap-4 px-5 py-10 text-center text-dim">
      <p className="max-w-[60ch]">{children}</p>
      {action}
    </div>
  );
}

export function Loading({ lines = 3 }) {
  return (
    <div className="grid gap-3 p-5" aria-label="Loading" role="status">
      {Array.from({ length: lines }, (_, i) => (
        <span key={i} className="h-4 animate-pulse rounded bg-raised" style={{ width: `${92 - i * 17}%` }} />
      ))}
    </div>
  );
}

/** Shows a problem, a loading state or an empty state, and otherwise the content. */
export function Resource({ of, empty, children }) {
  if (of.error) return <Problem>{of.error}</Problem>;
  if (of.loading && of.data === null) return <Loading />;
  if (of.data === null || (Array.isArray(of.data) && !of.data.length)) return typeof empty === 'string' ? <Empty>{empty}</Empty> : empty;
  return children(of.data);
}

export function Facts({ items }) {
  return (
    <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-6 gap-y-2">
      {items.filter(Boolean).map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-dim">{label}</dt>
          <dd className="min-w-0 break-words">{value ?? <span className="text-dim">None</span>}</dd>
        </div>
      ))}
    </dl>
  );
}

export const Mono = ({ children }) => <code className="font-mono text-[0.8125rem] break-all">{children}</code>;

export function Outcome({ passed, children }) {
  const [Icon, tone, label] = passed === null ? [Minus, 'text-dim', 'Not applicable'] : passed ? [Check, 'text-good', 'Passed'] : [X, 'text-bad', 'Failed'];
  return (
    <li className="flex items-start gap-2.5 py-1.5">
      <Icon size={17} className={`mt-0.5 shrink-0 ${tone}`} aria-label={label} role="img" />
      <div className="min-w-0">{children}</div>
    </li>
  );
}

/** Figures that belong together, in one strip instead of separate cards. */
export function Figures({ items }) {
  return (
    <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-line bg-line sm:grid-cols-3 xl:grid-cols-6">
      {items.map(({ label, value, note, to }) => (
        <div key={label} className="relative flex flex-col-reverse justify-end gap-0.5 bg-panel px-4 py-3.5 has-[a:hover]:bg-raised">
          <dt className="text-[0.8125rem] text-dim">
            {to ? (
              <Link to={to} className="after:absolute after:inset-0">
                {label}
              </Link>
            ) : (
              label
            )}
            {note && <span className="block">{note}</span>}
          </dt>
          <dd className="text-2xl font-semibold tabular-nums">{value ?? <span className="text-dim">-</span>}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Tabs({ tabs, children }) {
  const [active, setActive] = useState(tabs[0]);
  const current = tabs.includes(active) ? active : tabs[0];
  return (
    <div>
      <div role="tablist" className="flex gap-1 overflow-x-auto border-b border-line px-3">
        {tabs.map((t) => (
          <button
            key={t}
            type="button"
            role="tab"
            aria-selected={t === current}
            onClick={() => setActive(t)}
            className={`-mb-px border-b-2 px-3 py-2.5 text-sm font-medium whitespace-nowrap ${t === current ? 'border-honey text-ink' : 'border-transparent text-dim hover:text-ink'}`}
          >
            {t}
          </button>
        ))}
      </div>
      {children(current)}
    </div>
  );
}

export const FIELD = 'h-9 rounded-md border border-line bg-raised px-3 text-sm text-ink placeholder:text-dim';

export function Select({ label, value, onChange, options }) {
  return (
    <label className="flex items-center gap-2 text-[0.8125rem] text-dim">
      {label}
      <select className={FIELD} value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => (
          <option key={o.value ?? o} value={o.value ?? o}>
            {o.label ?? o}
          </option>
        ))}
      </select>
    </label>
  );
}

export const clock = (iso) => (iso ? new Date(iso).toLocaleTimeString('en-GB') : '');
export const moment = (iso) => (iso ? new Date(iso).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : 'Never');
export const percent = (value) => (value === null || value === undefined ? null : `${Math.round(value * 100)}%`);
export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
