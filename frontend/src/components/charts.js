import { useState } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { words } from './ui.js';

// Checked for colour blindness and contrast against the panel colour.
const NORMAL = '#3987e5';
const SUSPICIOUS = '#c98500';
const INK = '#9aa7bd';
const LINE = '#26334a';
const TICK = { fill: INK, fontSize: 12 };
const BOX = { background: '#1b2637', border: `1px solid ${LINE}`, borderRadius: 6, color: '#e9edf5', fontSize: 13 };
const minute = (iso) => new Date(iso).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });

const Key = ({ colour, children }) => (
  <span className="inline-flex items-center gap-2">
    <span className="h-2.5 w-2.5 rounded-[3px]" style={{ background: colour }} aria-hidden />
    {children}
  </span>
);

/** Requests to all decoys by minute, with the suspicious part on top. */
export function ActivityChart({ data }) {
  const [table, setTable] = useState(false);
  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3 text-[0.8125rem] text-dim">
        <span className="flex gap-5">
          <Key colour={NORMAL}>Normal requests</Key>
          <Key colour={SUSPICIOUS}>Suspicious requests</Key>
        </span>
        <button type="button" className="underline underline-offset-4 hover:text-ink" onClick={() => setTable(!table)}>
          {table ? 'Show the chart' : 'Show as a table'}
        </button>
      </div>
      {table ? (
        <div className="max-h-56 overflow-y-auto">
          <table className="data">
            <thead>
              <tr>
                <th>Minute</th>
                <th>Normal</th>
                <th>Suspicious</th>
              </tr>
            </thead>
            <tbody>
              {data.map((d) => (
                <tr key={d.minute}>
                  <td>{minute(d.minute)}</td>
                  <td>{d.normal}</td>
                  <td>{d.suspicious}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="h-56" role="img" aria-label="Requests to decoys by minute. The table view has the same numbers.">
          <ResponsiveContainer>
            <BarChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: -18 }} maxBarSize={26}>
              <CartesianGrid vertical={false} stroke={LINE} />
              <XAxis dataKey="minute" tickFormatter={minute} tick={TICK} tickLine={false} axisLine={{ stroke: LINE }} minTickGap={24} />
              <YAxis allowDecimals={false} tick={TICK} tickLine={false} axisLine={false} />
              <Tooltip contentStyle={BOX} cursor={{ fill: '#ffffff0d' }} labelFormatter={minute} itemStyle={{ color: '#e9edf5' }} />
              <Bar dataKey="normal" name="Normal" stackId="a" fill={NORMAL} stroke="#131b29" strokeWidth={1} isAnimationActive={false} />
              <Bar dataKey="suspicious" name="Suspicious" stackId="a" fill={SUSPICIOUS} stroke="#131b29" strokeWidth={1} radius={[4, 4, 0, 0]} isAnimationActive={false} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}

/** A ranked list with bars. The number is always written out, so nothing depends on colour or length. */
export function Ranking({ items, unit }) {
  const most = Math.max(1, ...items.map((i) => i.value));
  return (
    <ul className="grid gap-3">
      {items.map(({ label, value, note }) => (
        <li key={label} title={`${label}: ${value} ${unit}`}>
          <div className="flex items-baseline justify-between gap-4">
            <span className="min-w-0 break-words">{/^[A-Z_]+$/.test(label) ? words(label) : label}</span>
            <span className="tabular-nums">{value}</span>
          </div>
          <div className="mt-1 h-1.5 rounded-r bg-raised">
            <div className="h-full rounded-r" style={{ width: `${(value / most) * 100}%`, background: SUSPICIOUS }} />
          </div>
          {note && <p className="mt-1 text-[0.8125rem] text-dim">{note}</p>}
        </li>
      ))}
    </ul>
  );
}
