import { allowListName, bindValues, containPath, lastPartOnly } from './data.js';
import { reusePeerCheck, roleCheckInHandler } from './guards.js';
import { ownerCheckBeforeChange, ownerCheckOnRead } from './owner.js';

/**
 * The Remediation agent's planner. It does not look up a fix by the name of a
 * weakness. It reads what the attack did, works out which rule that broke,
 * lets every repair move that could restore the rule write its change, and
 * ranks the changes by what the project already does, what ordinary visitors
 * would notice, how small they are, what the attack tried, and what passed
 * the tests before. Tests, not this ranking, decide whether a change is kept.
 */

/** The rules an attack can show to be missing, named by what the visitor's input reached. */
export const RULES = {
  owner: { reached: 'record', text: 'A record may only be read or changed by the account it belongs to.' },
  privilege: { reached: 'operation', text: 'An administrative function may only be used by an administrator.' },
  separation: { reached: 'statement', text: 'What a visitor sends must stay data and never become part of a database command.' },
  containment: { reached: 'file', text: 'A file name a visitor sends must never lead outside the folder meant for visitors.' },
};
const RULE_OF = Object.fromEntries(Object.entries(RULES).map(([rule, { reached }]) => [reached, rule]));

/**
 * Every repair move. `restores` is the rule it can bring back, `preserves`
 * says whether ordinary visitors get the same answers as before, and `fits`
 * looks at the attack for reasons to prefer or avoid it.
 */
export const MOVES = [
  {
    id: 'reuse-peer-check',
    name: 'Reuse the check the project already puts on similar routes',
    restores: ['owner', 'privilege'],
    write: reusePeerCheck,
    fits: (trace) => (trace.rule === 'privilege' && trace.attacker.signedIn === false ? [{ weight: 0, reason: 'The attacker was not signed in, so the project’s sign-in check comes first' }] : []),
  },
  {
    id: 'owner-check-after-lookup',
    name: 'Compare the owner as soon as the record is loaded',
    restores: ['owner'],
    write: (context, trace) => ownerCheckOnRead(context, trace, 'after-lookup'),
    fits: (trace) => [
      trace.effect === 'write' ? { reject: 'The attack changed a record, so the check has to happen before the change, not after a lookup' } : { weight: 0.3, reason: 'Stops a stranger at the earliest point, so nothing else runs for them' },
    ],
  },
  {
    id: 'owner-check-before-response',
    name: 'Compare the owner just before the answer is sent',
    restores: ['owner'],
    write: (context, trace) => ownerCheckOnRead(context, trace, 'before-response'),
    fits: (trace) => (trace.effect === 'write' ? [{ reject: 'The attack changed a record, so a check before the answer would come after the change' }] : []),
  },
  {
    id: 'owner-check-before-change',
    name: 'Load the record and compare the owner before changing it',
    restores: ['owner'],
    write: ownerCheckBeforeChange,
    fits: (trace) => (trace.effect === 'write' ? [{ weight: 0.5, reason: 'The attack changed somebody else’s record, and this check runs before anything is written' }] : [{ reject: 'The attack only read a record' }]),
  },
  {
    id: 'role-check-in-handler',
    name: 'Check the role of the signed-in account at the start of the handler',
    restores: ['privilege'],
    write: roleCheckInHandler,
  },
  {
    id: 'bind-values',
    name: 'Keep the SQL text fixed and pass the value separately',
    restores: ['separation'],
    preserves: true,
    write: bindValues,
    fits: (trace) => (trace.attacker.spellings.length > 1 ? [{ weight: 0.3, reason: `Works for every one of the ${trace.attacker.spellings.length} ways the attack wrote its condition, because no text is ever read as SQL` }] : []),
  },
  {
    id: 'allow-list-name',
    name: 'Accept only names that are columns of the table',
    restores: ['separation'],
    preserves: true,
    write: allowListName,
  },
  {
    id: 'last-part-only',
    name: 'Use only the last part of the file name',
    restores: ['containment'],
    preserves: true,
    write: lastPartOnly,
    fits: (trace) => (trace.attacker.spellings.some((s) => /\\|%2f|%5c|\.\.\.\./i.test(s)) ? [{ weight: 0.3, reason: 'The attack also tried backslashes and doubled dots, and dropping every folder handles all of them' }] : []),
  },
  {
    id: 'contain-path',
    name: 'Refuse a name that leads outside the folder',
    restores: ['containment'],
    write: containPath,
  },
];

/** What the attack showed. Behaviour comes from the decoy and from reproducing the attack; the sink from reading the code. */
export function traceOf(context, behaviour = {}) {
  const { finding, endpoint } = context;
  const sink = finding.sink ?? { kind: 'operation' };
  const records = behaviour.records ?? 0;
  const kinds = behaviour.kinds ?? [];
  return {
    rule: RULE_OF[sink.kind],
    sink,
    effect: endpoint.method === 'GET' ? 'read' : 'write',
    attacker: { signedIn: behaviour.signedIn ?? null, records, kinds, spellings: behaviour.spellings ?? [], requests: behaviour.requests ?? 0 },
    // Somebody who walks through record numbers learns from every different answer, so a refusal must look like "not found".
    hide: records >= 3 || kinds.includes('enumeration'),
  };
}

const changedLines = (edits) => edits.reduce((n, e) => n + Math.max(1, e.text.split('\n').length - 1) + (e.end > e.start ? 1 : 0), 0);

/** Every move that restores the rule, written, scored and explained, best first. */
export function planRepair(context, { behaviour, history = {}, tried = [] } = {}) {
  const trace = traceOf(context, behaviour);
  const options = [];
  for (const move of MOVES) {
    if (!move.restores.includes(trace.rule)) continue;
    const option = { id: move.id, name: move.name, score: 0, reasons: [], status: 'possible' };
    options.push(option);
    const fits = move.fits?.(trace) ?? [];
    const rejected = fits.find((f) => f.reject);
    if (rejected) {
      Object.assign(option, { status: 'not suitable', problem: rejected.reject });
      continue;
    }
    let written;
    try {
      written = move.write(context, trace);
    } catch (error) {
      written = { problem: `The change could not be written (${error.message})` };
    }
    if (written.problem) {
      Object.assign(option, { status: 'not possible', problem: written.problem });
      continue;
    }
    option.written = written;
    const add = (weight, reason) => {
      option.score += weight;
      option.reasons.push(reason);
    };
    if (written.reuses) add(2, `Follows the project’s own habit: ${written.reuses}`);
    if (move.preserves) add(1, 'Ordinary visitors get exactly the same answers as before');
    if (trace.hide && trace.rule === 'owner' && /404/.test(written.summary)) add(0, `Answers like a missing record, because the attacker tried ${trace.attacker.records || 'many'} different records and must learn nothing from the refusal`);
    for (const fit of fits) add(fit.weight, fit.reason);
    const lines = changedLines(written.edits);
    add(-0.05 * Math.min(lines, 20), `${lines} changed line${lines === 1 ? '' : 's'}`);
    const past = history[move.id];
    if (past && past.passed + past.failed) {
      const total = past.passed + past.failed;
      add(5 * ((past.passed + 1) / (total + 2) - 0.5), `Passed its tests ${past.passed} of ${total} time${total === 1 ? '' : 's'} before`);
    }
    if (tried.includes(move.id)) Object.assign(option, { status: 'failed before', problem: 'Tried in this investigation and did not pass the tests' });
  }
  const order = { possible: 0, 'failed before': 1, 'not suitable': 2, 'not possible': 3 };
  options.sort((a, b) => order[a.status] - order[b.status] || b.score - a.score);
  return { trace, rule: trace.rule, ruleText: RULES[trace.rule]?.text ?? null, options };
}
