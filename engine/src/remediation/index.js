import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { createTwoFilesPatch } from 'diff';
import { locate } from '../audit/index.js';
import { planRepair } from '../repair/index.js';
import { createWorkspace } from '../verification/index.js';
import { applyEdits, textIn } from '../weaknesses/common.js';
import { applyCandidate, modelCandidate } from './patch.js';

function audited({ endpoint, source, consent, sha256, category }) {
  const context = locate(endpoint, source, consent, category);
  if (!context.route) throw new Error('The affected endpoint is no longer in the source');
  if (context.analyzer.project.sha256 !== sha256) throw new Error('The source changed after the audit, so the finding must be audited again');
  return context;
}

export const targetOf = (request) => audited(request).target;

/** What a model needs to write a replacement: one function, the rule the attack broke, and the moves the planner would try. */
export function patchContext(request) {
  const context = audited(request);
  const { finding, weakness } = context;
  // A check that belongs on the route is not a function a model could replace.
  const replaceable = /Function|Method/.test(finding.node.type);
  const plan = planRepair(context, request);
  return {
    code: replaceable ? textIn(finding.file, finding.node) : null,
    guidance: weakness.guidance(context, finding),
    rule: plan.ruleText,
    options: plan.options.filter((o) => o.status === 'possible').map((o) => `${o.name}: ${o.written.summary}`),
    hide: plan.trace.hide,
  };
}

const difference = (path, before, after) =>
  createTwoFilesPatch(before === null ? '/dev/null' : `a/${path}`, `b/${path}`, before ?? '', after, undefined, undefined, { context: 4 });

const lineStart = (code, at) => code.lastIndexOf('\n', at - 1) + 1;
const lineEnd = (code, at) => (code.indexOf('\n', at) < 0 ? code.length : code.indexOf('\n', at));
const growth = (edits) => edits.reduce((n, e) => n + e.text.length - (e.end - e.start), 0);
const isImport = (e) => e.start === e.end && /^\s*(import\s|const\s*\{[^}]*\}\s*=\s*require\()|^\w+, $/.test(e.text);

/** The code before and after, for a person to compare: the function that changed, or the lines around the change. */
function excerpt(finding, file, content, edits) {
  const { node } = finding;
  if (file === finding.file && edits.some((e) => e.start <= node.end && e.end >= node.start)) {
    const moved = growth(edits.filter((e) => e.end <= node.start));
    const grown = growth(edits.filter((e) => e.end > node.start && e.start <= node.end));
    return { original: textIn(file, node), patched: content.slice(node.start + moved, node.end + moved + grown), line: node.loc.start.line };
  }
  const main = edits.filter((e) => !isImport(e));
  const [first, last] = [Math.min(...main.map((e) => e.start)), Math.max(...main.map((e) => e.end))];
  const from = lineStart(file.code, first);
  const before = growth(edits.filter((e) => e.end <= from));
  const to = lineEnd(file.code, last);
  return {
    original: file.code.slice(from, to),
    patched: content.slice(from + before, lineEnd(content, to + before + growth(main) - 1)),
    line: file.code.slice(0, from).split('\n').length,
  };
}

/** What the dashboard shows of each option: no code, only what it is and why it was or was not chosen. */
const shown = ({ written, ...option }) => ({ ...option, summary: written?.summary ?? null, file: written?.file?.path ?? null });

/**
 * Plans the repair, then writes the best options into their own copies one by
 * one and reads each copy again, until one removes the weakness without
 * changing any other endpoint. `answer` is a model's replacement, if there is
 * one; it is checked the same way. The original source is never written to.
 */
export function createPatch(request) {
  const context = audited(request);
  const { finding, weakness, target } = context;
  const plan = planRepair(context, request);
  const queue = plan.options.filter((o) => o.status === 'possible');
  const written = request.answer && modelCandidate(finding, request.answer);
  if (written) {
    const option = { id: 'language-model', name: 'Replacement written by the language model', score: null, reasons: ['Written from the attack, the broken rule and the code'], status: 'possible', written: { ...written, file: finding.file } };
    plan.options.unshift(option);
    queue.unshift(option);
  }
  let chosen = null;
  for (const [index, option] of queue.entries()) {
    const file = option.written.file ?? finding.file;
    const content = applyEdits(file.code, option.written.edits);
    const directory = createWorkspace(join(request.workflowId, 'remediation', `${request.attempt ?? 1}-${index}`), request.source);
    const problem = applyCandidate(content, context, directory, file);
    if (problem) Object.assign(option, { status: 'rejected on reading', problem });
    else {
      option.status = 'chosen';
      chosen = { option, file, content };
      break;
    }
  }
  const about = { rule: plan.rule, ruleText: plan.ruleText, attacker: plan.trace.attacker, plan: plan.options.map(shown), function: finding.name, originalFile: finding.file.code };
  if (!chosen) {
    // Repairs that fit the attack but could not be written explain the most; those ruled out by the attack come last.
    const fitting = [...plan.options].sort((a, b) => (a.status === 'not suitable') - (b.status === 'not suitable'));
    const reasons = fitting.map((o) => `${o.name}: ${o.problem}`);
    const failed = plan.options.some((o) => o.status === 'failed before');
    return {
      ...about,
      move: null,
      source: 'repair planner',
      file: finding.file.path,
      startLine: finding.node.loc.start.line,
      originalCode: textIn(finding.file, finding.node),
      problem: failed ? 'Every repair that could restore the rule has been tried, and none passed the tests.' : `No repair could be written safely. ${reasons.join(' ')}`.trim(),
      strategy: 'Left to a person',
      summary: reasons.join(' ') || 'No repair move restores this rule.',
      patchedCode: textIn(finding.file, finding.node),
      files: [],
      regressionTest: null,
      diff: '',
    };
  }
  const { option, file, content } = chosen;
  const shownCode = excerpt(finding, file, content, option.written.edits);
  const test = finding.config && weakness.regression(context, finding);
  const added = test && target.manifest.tests && !existsSync(join(request.source, test.path)) ? test : null;
  return {
    ...about,
    move: option.id,
    source: option.id === 'language-model' ? 'language model' : 'repair planner',
    file: file.path,
    startLine: shownCode.line,
    originalCode: shownCode.original,
    problem: null,
    strategy: option.name,
    summary: option.written.summary,
    patchedCode: shownCode.patched,
    files: [{ path: file.path, content }, ...(added ? [added] : [])],
    regressionTest: added?.path ?? null,
    diff: difference(file.path, file.code, content) + (added ? difference(added.path, null, added.content) : ''),
  };
}
