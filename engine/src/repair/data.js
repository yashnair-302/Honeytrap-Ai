import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { blocksOf } from '../source-analyzer/ownership.js';
import { errorField, importEdit, indentAt, textIn } from '../weaknesses/common.js';

/**
 * Ways to keep what a visitor sends as data: in an SQL statement, and in the
 * name of a file.
 */

const quoteFor = (text) => (/['\n\\]/.test(text) ? `\`${text.replaceAll('\\', '\\\\').replaceAll('`', '\\`').replaceAll('${', '\\${')}\`` : `'${text}'`);

/** The same statement with question marks, and the values handed over separately. */
export function bindValues(context, trace) {
  const place = trace.sink.place;
  if (!place) return { problem: 'The statement could not be traced.' };
  const { source, holes, origin, call, callFile, names } = place;
  if (names.length) return { problem: 'The visitor chooses a column or table name, and a name cannot be passed as a value.' };
  if (callFile !== origin.file) return { problem: 'The statement is written in one file and run in another, so both would have to change together.' };
  if (call.arguments.some((a) => a.type === 'SpreadElement' || a.type === 'ObjectExpression')) return { problem: 'The statement already takes its values as a list or by name, so the new ones would have to be added by hand.' };
  const fixedParts = source.some((s) => s.code);
  const text = fixedParts
    ? `\`${source.map((s) => (s.code ? `\${${s.code}}` : s.text.replaceAll('\\', '\\\\').replaceAll('`', '\\`').replaceAll('${', '\\${'))).join('')}\``
    : quoteFor(source.map((s) => s.text).join(''));
  const values = call.arguments.map((a) => textIn(callFile, a));
  for (const { pieces, position, cast } of holes) {
    const one = pieces.length === 1 ? textIn(origin.file, pieces[0]) : `\`${pieces.map((p) => (typeof p === 'string' ? p.replaceAll('`', '\\`') : `\${${textIn(origin.file, p)}}`)).join('')}\``;
    values.splice(position, 0, cast ? `${cast}(${one}) || 0` : one);
  }
  const open = origin.file.code.indexOf('(', call.callee.end);
  const { name } = place.input;
  // The statement is the call's own argument, as in sequelize.query(`... ${q} ...`): one edit writes both,
  // with the values where that library takes them.
  if (call.arguments.includes(origin.node)) {
    const handed = values.filter((v) => v !== textIn(callFile, origin.node));
    const callee = textIn(callFile, call.callee);
    const numbered = (sql) => {
      let n = 0;
      return sql.replace(/\?/g, () => `$${++n}`);
    };
    let statement = text;
    let rest;
    if (/sequelize/i.test(callee) && /\.query$/.test(callee)) rest = `{ replacements: [${handed.join(', ')}] }`;
    else if (/\$(query|execute)RawUnsafe$/.test(callee)) {
      statement = numbered(text);
      rest = handed.join(', ');
    } else if (/from\s+['"](pg|postgres|@neondatabase\/serverless|@vercel\/postgres)['"]|require\(\s*['"]pg['"]\s*\)/.test(callFile.code)) {
      statement = numbered(text);
      rest = `[${handed.join(', ')}]`;
    } else rest = `[${handed.join(', ')}]`;
    return {
      edits: [{ start: open + 1, end: call.end - 1, text: `${statement}, ${rest}` }],
      file: origin.file,
      summary: `${context.finding.name} now keeps the SQL text fixed and passes "${name}" as a separate value. The database treats it as data only, whatever the visitor writes.`,
    };
  }
  return {
    edits: [
      { start: origin.node.start, end: origin.node.end, text },
      { start: open + 1, end: call.end - 1, text: values.join(', ') },
    ],
    file: origin.file,
    summary: `${context.finding.name} now keeps the SQL text fixed and passes "${name}" as a separate value. The database treats it as data only, whatever the visitor writes.`,
  };
}

/**
 * A column name cannot be a value, so it is compared with the columns that
 * exist. Anything else falls back to the first column, which is what "1" in
 * ORDER BY means, so ordinary requests keep their answer.
 */
export function allowListName(context, trace) {
  const place = trace.sink.place;
  if (!place?.names.length) return { problem: 'The visitor sends a value, not a name, so there is no fixed list of names to compare it with.' };
  const { analyzer } = context;
  const sql = place.source.map((s) => s.text ?? '').join(' ');
  const tables = [...sql.matchAll(/\b(?:FROM|JOIN|UPDATE|INTO)\s+["`]?(\w+)/gi)].map((m) => m[1].toLowerCase());
  const models = analyzer.models.filter((m) => tables.includes(m.table.toLowerCase()));
  const columns = [...new Set(models.flatMap((m) => m.columns.map((c) => c.name)))];
  if (!columns.length) return { problem: 'The columns of the table could not be read, so there is no list of allowed names.' };
  const edits = place.names.map((node) => {
    const value = textIn(place.origin.file, node);
    return { start: node.start, end: node.end, text: `(${JSON.stringify(columns).replaceAll('"', "'").replaceAll(',', ', ')}.includes(${value}) ? ${value} : '${columns[0]}')` };
  });
  return {
    edits,
    file: place.origin.file,
    summary: `${context.finding.name} now accepts "${place.input.name}" only if it is one of the ${columns.length} columns of ${models.map((m) => m.table).join(', ')}. Any other text is replaced by ${columns[0]}, so it can never become SQL.`,
  };
}

/** Folders inside the folder: if there are any, a name with a folder in it can be an ordinary request. */
const subfolders = (root, folder) =>
  folder && existsSync(join(root, folder)) ? readdirSync(join(root, folder), { withFileTypes: true }).filter((f) => f.isDirectory() && !f.name.startsWith('.')).map((f) => f.name) : [];

export function lastPartOnly(context, trace) {
  const { analyzer, finding } = context;
  const place = trace.sink.place;
  if (!place) return { problem: 'The place where the file is opened could not be traced.' };
  if (place.part.type === 'TemplateElement') return { problem: 'The file name is part of a longer text.' };
  const nested = subfolders(analyzer.project.root, place.folder);
  if (nested.length) return { problem: `${place.folder} has folders of its own (${nested.slice(0, 3).join(', ')}), so dropping folders from the name would break ordinary requests.` };
  const import_ = importEdit(analyzer.project, place.file, 'basename', 'node:path');
  if (!import_) return { problem: 'The name "basename" is already used for something else in this file.' };
  return {
    edits: [{ start: place.part.start, end: place.part.end, text: `${import_.local}(${textIn(place.file, place.part)})` }, ...(import_.edit ? [import_.edit] : [])],
    file: place.file,
    summary: `${finding.name} now takes only the file name from "${place.input.name}" and drops every folder in front of it, so the file can only come from ${place.folder ?? 'its own folder'}.`,
  };
}

/** Resolves the whole name and refuses it unless it is still inside the folder. Subfolders keep working. */
export function containPath(context, trace) {
  const { analyzer, finding } = context;
  const place = trace.sink.place;
  if (!place?.argument || !place.before?.length || place.before.some((p) => p.type === 'TemplateElement')) return { problem: 'The folder and the name are not put together in one place that could be checked.' };
  if (place.holder.fn !== place.env.fn) return { problem: 'The path is put together in another function than the one that opens it.' };
  const fn = place.env.fn;
  const [, response] = fn?.params.map((p) => p.name) ?? [];
  if (!response || !/^res(ponse)?$/.test(response)) return { problem: 'The file is opened outside a request handler, so there is no answer to refuse with.' };
  const file = place.env.file;
  const statement = blocksOf(fn.body)
    .reverse()
    .flat()
    .find((s) => s.start <= place.call.start && s.end >= place.call.end);
  if (!statement) return { problem: 'The statement that opens the file could not be found.' };
  const names = ['resolve', 'sep'].map((n) => importEdit(analyzer.project, file, n, 'node:path'));
  if (names.some((n) => !n)) return { problem: 'The names "resolve" or "sep" are already used for something else in this file.' };
  const [resolve, sep] = names.map((n) => n.local);
  const folder = place.before.map((p) => textIn(file, p)).join(', ');
  const indent = indentAt(file.code, statement.start);
  const field = errorField(analyzer, { file, node: fn });
  const check = `if (!${resolve}(${textIn(file, place.call.arguments[0])}).startsWith(${resolve}(${folder}) + ${sep})) return ${response}.status(404).json({ ${field}: 'Not found' });\n${indent}`;
  return {
    edits: [{ start: statement.start, end: statement.start, text: check }, ...joined(names.map((n) => n.edit).filter(Boolean))],
    file,
    summary: `${finding.name} now works out where "${place.input.name}" really leads and refuses it with HTTP 404 unless it is still inside ${place.folder ?? 'its folder'}. Names with subfolders keep working.`,
  };
}

/** Two names imported at the same place become one edit. */
function joined(edits) {
  const byPlace = new Map();
  for (const e of edits) {
    const key = `${e.start}-${e.end}`;
    byPlace.set(key, byPlace.has(key) ? { ...e, text: byPlace.get(key).text + e.text } : e);
  }
  return [...byPlace.values()];
}
