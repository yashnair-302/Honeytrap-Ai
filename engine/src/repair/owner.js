import { blocksOf, exits } from '../source-analyzer/ownership.js';
import { isFunction, walk } from '../source-analyzer/project.js';
import { errorField, importEdit, indentAt, textIn } from '../weaknesses/common.js';

/**
 * Ways to restore the rule that a record belongs to its owner. They share the
 * facts below, taken from the traced source, and differ in where the check goes.
 */

const mentions = (node, name) => {
  let found = false;
  walk(node, (n) => {
    if (n.type === 'Identifier' && n.name === name) found = true;
  });
  return found;
};

/** Where the record is loaded: a statement that names it, or an expression that uses it straight away. */
function findLookup(analyzer, handler, query) {
  const env = analyzer.environment(handler);
  const loads = (node) => {
    const value = node && analyzer.evaluate(node, env);
    return value?.type === 'row' && value.query.sql === query.sql;
  };
  for (const statements of blocksOf(handler.node.body)) {
    for (const [index, s] of statements.entries()) {
      const named = s.type === 'VariableDeclaration' ? s.declarations.map((d) => [d.id, d.init]) : [];
      if (s.type === 'ExpressionStatement' && s.expression.type === 'AssignmentExpression') named.push([s.expression.left, s.expression.right]);
      const [id] = named.find(([target, value]) => target.type === 'Identifier' && value?.type !== 'Identifier' && loads(value)) ?? [];
      if (id) return { statements, index, variable: id.name };
    }
  }
  // Not named anywhere: find the smallest expression that loads it, and the statement around it.
  let inline = null;
  walk(handler.node.body, (node) => {
    if (isFunction(node)) return false;
    if (['CallExpression', 'AwaitExpression'].includes(node.type) && !inline && loads(node)) inline = node;
  });
  if (!inline) return null;
  for (const statements of blocksOf(handler.node.body).reverse()) {
    const index = statements.findIndex((s) => s.start <= inline.start && s.end >= inline.end);
    if (index >= 0) return { statements, index, inline };
  }
  return { inline };
}

/** The facts a correct ownership rule needs, all taken from the traced source, or the reason they are not there. */
export function ownershipFacts({ analyzer, route, endpoint }) {
  const no = (problem) => ({ problem });
  const { principal } = analyzer;
  if (!route.middleware.some((m) => m.kind === 'authentication') || !principal)
    return no('Nobody has to sign in for this endpoint, so there is no account to compare with. A person has to decide who may see these records.');
  const query = analyzer.inspectOwnership(route).resourceQuery;
  const model = analyzer.models.find((m) => m.entity === endpoint.resource);
  if (!query || !model) return no('The query that loads the record could not be traced.');
  // An account is its own owner. Any other record names its owner in a column.
  const isAccount = model.table === analyzer.principalTable;
  const ownerColumn = isAccount ? model.primaryKey : model.owner?.column;
  const owner = query.columns.find((c) => c.table === model.table && c.column === ownerColumn)?.name;
  if (!owner) return no(`The query does not load the owner of the ${model.entity}, so the handler cannot compare it. Add ${ownerColumn ? `${model.table}.${ownerColumn}` : 'the owner column'} to the query first.`);
  const keyColumn = isAccount ? model.primaryKey : model.columns.find((c) => c.name === ownerColumn)?.references?.column;
  const key = principal.shape.type === 'row' ? principal.shape.query.columns.find((c) => c.column === keyColumn)?.name : undefined;
  const [request, response] = route.handler.node.params.map((p) => p.name);
  if (!key || !request || !response) return no('The signed-in account could not be traced in the handler.');
  const lookup = findLookup(analyzer, route.handler, query);
  if (!lookup) return no('The place where the handler loads the record could not be traced.');
  const entity = model.entity.toLowerCase();
  const { code } = route.handler.file;
  const variable = lookup.variable ?? (new RegExp(`\\b${entity}\\b`).test(code.slice(route.handler.node.start, route.handler.node.end)) ? `${entity}Record` : entity);
  // Refuse in the same words the handler already uses for its other errors.
  const field = errorField(analyzer, route.handler);
  return { ...lookup, variable, owner, account: `${request}.${principal.property}.${key}`, response, entity, field };
}

/**
 * How a stranger is turned away. When the attacker walked through many records,
 * the refusal is the project's own "not found", so it tells them nothing about
 * which records exist.
 */
export function refusalFor(context, trace, entity, field) {
  const { analyzer, route } = context;
  if (trace.hide) {
    const missing = analyzer.responses(route.handler).find((r) => r.status === 404 && r.body);
    const name = entity[0].toUpperCase() + entity.slice(1);
    return { status: 404, body: missing ? textIn(route.handler.file, missing.body) : `{ ${field}: '${name} not found' }` };
  }
  return { status: 403, body: `{ ${field}: 'You do not have access to this ${entity}' }` };
}

const PLACES = { 'after-lookup': 'as soon as the record is loaded', 'before-response': 'just before the answer is sent', named: 'after the record is loaded into a name of its own' };

/** Inserts one guard into a handler that reads a record. `position` says where. */
export function ownerCheckOnRead(context, trace, position) {
  const facts = ownershipFacts(context);
  if (facts.problem) return facts;
  const { statements, index, inline, variable, owner, account, response, entity, field } = facts;
  const refusal = refusalFor(context, trace, entity, field);
  const { file, node } = context.route.handler;
  const { code } = file;
  const guard = (missing) => [`if (${missing ? `${variable} && ` : ''}${variable}.${owner} !== ${account}) {`, `  return ${response}.status(${refusal.status}).json(${refusal.body});`, '}'];
  const built = (edits, place) => ({
    edits,
    file,
    summary: `${context.endpoint.handler} now compares ${variable}.${owner} with the account in the server-side session (${account}) ${PLACES[place]}, and answers HTTP ${refusal.status} when they differ, before any ${entity} data is returned.`,
  });

  if (inline) {
    if (position === 'before-response') return { problem: 'The record is loaded and returned in one expression, so there is no separate moment before the answer.' };
    const lines = [`const ${variable} = ${code.slice(inline.start, inline.end)};`, ...guard(true)];
    if (statements) {
      const at = statements[index].start;
      const indent = indentAt(code, at);
      return built([{ start: at, end: at, text: `${lines.map((l, i) => (i ? indent + l : l)).join('\n')}\n${indent}` }], 'named');
    }
    // (req, res) => res.json(find(...)) has no room for a check, so it becomes a block.
    const { body } = node;
    const indent = `${indentAt(code, node.start)}  `;
    const block = ['{', ...[...lines, `return ${code.slice(body.start, body.end)};`].map((l) => indent + l), `${indent.slice(2)}}`].join('\n');
    return built([{ start: body.start, end: body.end, text: block }], 'named');
  }

  // The handler may already deal with a missing record. Without that, the guard has to allow for one.
  const handled = statements.findIndex((s, i) => i > index && s.type === 'IfStatement' && mentions(s.test, variable) && exits(s.consequent));
  let anchor = statements[index];
  if (position === 'after-lookup') {
    if (handled === index + 1) anchor = statements[handled];
  } else {
    const answers = statements.findIndex((s, i) => i > index && i !== handled && mentions(s, response));
    anchor = statements[Math.max(index, answers - 1)];
    if (anchor === statements[index] || (handled >= 0 && anchor === statements[handled])) return { problem: 'The answer follows the lookup straight away, so this is the same place as checking after the lookup.' };
  }
  const covered = handled >= 0 && statements.indexOf(anchor) >= handled;
  const indent = indentAt(code, anchor.start);
  return built([{ start: anchor.end, end: anchor.end, text: guard(!covered).map((l) => `\n${indent}${l}`).join('') }], position);
}

/** The first change of a record by its identifier, with the statement of the handler it happens in. */
function firstChange({ analyzer, route, endpoint }) {
  const model = analyzer.models.find((m) => m.entity === endpoint.resource);
  const env = analyzer.environment(route.handler);
  const changes = (node, scope, depth = 0) => {
    let found = null;
    walk(node, (n) => {
      if (found || (n !== node && isFunction(n))) return false;
      if (n.type !== 'CallExpression') return;
      const { statement } = analyzer.databaseCall(n, scope) ?? {};
      const key = ['update', 'delete'].includes(statement?.kind) && statement.table === model?.table && statement.params.findLast((p) => p.from === 'path');
      if (key) found = key.name;
      else if (depth < 4) {
        const called = analyzer.called(n, scope);
        if (called) found = changes(called.node.body, called.env, depth + 1);
      }
    });
    return found;
  };
  // Innermost blocks last, so the statement closest to the change wins.
  for (const statements of blocksOf(route.handler.node.body).reverse())
    for (const [index, statement] of statements.entries()) {
      const parameter = changes(statement, env);
      if (parameter) return { statements, index, statement, parameter, model };
    }
  return null;
}

/** A function of the project that loads one record of a table by its key, including the owner. */
function loaderOf(analyzer, model, ownerColumn) {
  for (const file of analyzer.project.files.values())
    for (const [name, node] of file.declarations) {
      if (!isFunction(node) || node.params.length !== 1 || node.params[0].type !== 'Identifier') continue;
      const binding = { from: 'path', name: 'id' };
      const env = analyzer.environment({ file, node }, [{ value: { type: 'value', binding } }]);
      const result = node.body.type === 'BlockStatement' ? node.body.body.find((s) => s.type === 'ReturnStatement')?.argument : node.body;
      const value = result && analyzer.evaluate(result, env);
      if (value?.type !== 'row' || value.query.table !== model.table) continue;
      const byKey = value.query.filters.length === 1 && value.query.filters[0].column === model.primaryKey && value.query.filters[0].param === binding;
      const owner = value.query.columns.find((c) => c.table === model.table && c.column === ownerColumn)?.name;
      const exported = [...file.exports].find(([key, v]) => key !== 'default' && (v === node || v.name === name))?.[0];
      if (byKey && owner && exported) return { file, node, name: exported, owner };
    }
  return null;
}

/** Puts an ownership check in front of the statement that changes a record, loading the record first if needed. */
export function ownerCheckBeforeChange(context, trace) {
  const { analyzer, route } = context;
  const { principal } = analyzer;
  if (!route.middleware.some((m) => m.kind === 'authentication') || !principal)
    return { problem: 'Nobody has to sign in for this endpoint, so there is no account to compare with. A person has to decide who may change these records.' };
  const change = firstChange(context);
  if (!change) return { problem: 'The place where the handler changes the record could not be traced.' };
  const { model, parameter, statement } = change;
  const isAccount = model.table === analyzer.principalTable;
  const ownerColumn = isAccount ? model.primaryKey : model.owner?.column;
  const { file, node } = route.handler;
  const [request, response] = node.params.map((p) => p.name);
  const keyColumn = isAccount ? model.primaryKey : model.columns.find((c) => c.name === ownerColumn)?.references?.column;
  const key = principal.shape.type === 'row' ? principal.shape.query.columns.find((c) => c.column === keyColumn)?.name : undefined;
  if (!key || !request || !response) return { problem: 'The signed-in account could not be traced in the handler.' };
  const entity = model.entity.toLowerCase();
  const account = `${request}.${principal.property}.${key}`;
  const field = errorField(analyzer, route.handler);
  // If the handler has loaded the record before the change, the check belongs right there.
  const loaded = ownershipFacts(context);
  if (!loaded.problem && loaded.statements === change.statements && loaded.variable && !loaded.inline && loaded.index < change.index) return ownerCheckOnRead(context, trace, 'after-lookup');
  const refusal = refusalFor(context, trace, entity, field);
  const refuse = `return ${response}.status(${refusal.status}).json(${refusal.body});`;
  const indent = indentAt(file.code, statement.start);
  const insert = (lines) => ({ start: statement.start, end: statement.start, text: lines.map((l) => `${l}\n${indent}`).join('') });
  const done = (edits, how) => ({ edits, file, summary: `${context.endpoint.handler} now ${how} and answers HTTP ${refusal.status} when they differ, before anything is changed.` });
  if (isAccount) return done([insert([`if (${request}.params.${parameter} !== ${account}) ${refuse}`])], 'compares the account in the address with the signed-in account');

  const loader = loaderOf(analyzer, model, ownerColumn);
  if (!loader) return { problem: `No function in the project loads one ${model.entity} together with its owner, so there is nothing to compare before the change.` };
  let name = entity;
  const used = textIn(file, node);
  for (const option of [entity, `existing${model.entity}`, `stored${model.entity}`]) {
    name = option;
    if (!new RegExp(`\\b${option}\\b`).test(used)) break;
  }
  const local = file === loader.file ? { local: loader.name, edit: null } : importEdit(analyzer.project, file, loader.name, loader.file.path);
  if (!local) return { problem: `${loader.name} cannot be imported into ${file.path}.` };
  const missing = analyzer.responses(route.handler).find((r) => r.status === 404);
  const notFound = missing?.body ? textIn(file, missing.body) : `{ ${field}: '${model.entity} not found' }`;
  const lines = [
    `const ${name} = ${local.local}(${request}.params.${parameter});`,
    `if (!${name}) return ${response}.status(404).json(${notFound});`,
    `if (${name}.${loader.owner} !== ${account}) ${refuse}`,
  ];
  return done([insert(lines), ...(local.edit ? [local.edit] : [])], `loads the ${entity} first, compares ${name}.${loader.owner} with the signed-in account (${account})`);
}
