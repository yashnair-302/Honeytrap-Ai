import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from '@babel/parser';
import { BackendAnalyzer } from '../source-analyzer/backend.js';
import { isFunction, Project } from '../source-analyzer/project.js';
import { weaknessOf } from '../weaknesses/index.js';

const FORBIDDEN = /\b(import|require|eval|Function|process|globalThis|child_process|fetch|exec|spawn|writeFile|unlink)\b/;

/** Checks a replacement function a language model wrote. Anything outside that one function is kept byte for byte. */
export function modelCandidate({ file, node }, answer) {
  if (!isFunction(node)) return null;
  const original = file.code.slice(node.start, node.end);
  if (!answer || FORBIDDEN.test(answer.replacement) || answer.replacement.length > original.length * 2 + 800) return null;
  try {
    // A method of an object or class is only valid inside one.
    const method = ['ObjectMethod', 'ClassMethod'].includes(node.type);
    const text = answer.replacement.trim();
    const plugins = /\.ts$/.test(file.path) ? ['typescript', 'decorators-legacy'] : /\.tsx$/.test(file.path) ? ['typescript', 'jsx', 'decorators-legacy'] : [];
    const [statement, ...rest] = parse(method ? `({${text}})` : `(${text})`, { sourceType: 'module', plugins }).program.body;
    const written = method ? statement.expression.properties[0] : statement.expression;
    if (rest.length || !isFunction(written) || (method && statement.expression.properties.length !== 1)) return null;
    if ((written.id ?? written.key)?.name !== (node.id ?? node.key)?.name || written.params.length !== node.params.length || written.async !== node.async) return null;
  } catch {
    return null;
  }
  return {
    strategy: 'Replacement written by the language model',
    source: 'language model',
    edits: [{ start: node.start, end: node.end, text: answer.replacement.trim() }],
    summary: answer.summary,
  };
}

/**
 * Writes a candidate into the working copy and re-analyses the whole copy. The
 * weakness must be gone and every other endpoint must be unchanged.
 */
export function applyCandidate(content, context, directory, file = context.finding.file) {
  const path = join(directory, file.path);
  const windowsLines = readFileSync(path, 'utf8').includes('\r\n');
  writeFileSync(path, windowsLines ? content.replaceAll('\n', '\r\n') : content);
  const patched = new BackendAnalyzer(new Project(directory));
  // Files that did not parse before the patch (samples, fixtures, newer syntax) are not the patch's doing.
  // Only the patched file, or a file that parsed before and no longer does, counts against it.
  const already = new Set(context.analyzer.project.parseErrors.map((e) => `${e.file}|${e.detail}`));
  const broken = patched.project.parseErrors.find((e) => e.file === file.path || !already.has(`${e.file}|${e.detail}`));
  if (broken) return `The patched file does not parse: ${broken.file}: ${broken.detail}`;
  const describe = (a) =>
    new Map(
      a.routes.map((r) => {
        // A repaired query may be shared, so how its text is built is not part of what an endpoint does.
        const { line, pastesSql, ...rest } = a.describe(r);
        return [rest.id, JSON.stringify(rest)];
      }),
    );
  const [before, after] = [describe(context.analyzer), describe(patched)];
  if (before.size !== after.size) return 'The patch added or removed an endpoint';
  for (const [id, value] of before)
    if (id !== context.endpoint.id && after.get(id)?.replace(/\(line \d+\)/, '') !== value.replace(/\(line \d+\)/, ''))
      return `The patch changed another endpoint: ${id}`;
  const route = patched.routes.find((r) => `${r.method} ${r.path}` === context.endpoint.id);
  const again = weaknessOf(context.category).inspect({ ...context, analyzer: patched, route, endpoint: patched.describe(route) });
  return again.state === 'enforced' ? null : 'Reading the patched code still finds the weakness';
}
