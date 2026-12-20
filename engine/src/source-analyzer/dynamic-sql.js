import { isFunction, walk } from './project.js';

const NUMERIC = new Set(['Number', 'parseInt', 'parseFloat', 'BigInt']);
const CLIENT = new Set(['path', 'query', 'body']);

/** Text that is known without running the code, also when it is a constant inside the function. */
function fixedText(analyzer, file, node, env, depth = 0) {
  const text = analyzer.project.staticString(file, node);
  if (text !== null || node.type !== 'Identifier' || depth > 6) return text;
  const slot = env.vars.get(node.name);
  return slot?.node && slot.node !== node ? fixedText(analyzer, slot.env.file, slot.node, slot.env, depth + 1) : null;
}

/** Breaks a string expression into fixed text and the expressions put into it. Null if it is changed along the way. */
function pieces(analyzer, file, node, env, depth = 0) {
  if (!node || depth > 8) return null;
  const { project } = analyzer;
  const next = (n) => pieces(analyzer, file, n, env, depth + 1);
  if (node.type === 'StringLiteral') return [{ text: node.value }];
  if (node.type === 'TemplateLiteral') {
    const found = [];
    for (let i = 0; i < node.quasis.length; i++) {
      found.push({ text: node.quasis[i].value.cooked });
      const inner = node.expressions[i];
      if (!inner) continue;
      const fixed = fixedText(analyzer, file, inner, env);
      if (fixed !== null) found.push({ text: fixed, source: project.text(file, inner) });
      else if (inner.type === 'TemplateLiteral') found.push(...(next(inner) ?? [{ node: inner }]));
      else found.push({ node: inner });
    }
    return found;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const side = (n) => {
      const fixed = n.type === 'StringLiteral' ? null : fixedText(analyzer, file, n, env);
      if (fixed !== null) return [{ text: fixed, source: project.text(file, n) }];
      return ['StringLiteral', 'TemplateLiteral', 'BinaryExpression'].includes(n.type) ? next(n) : [{ node: n }];
    };
    const [left, right] = [side(node.left), side(node.right)];
    return left && right ? [...left, ...right] : null;
  }
  return null;
}

/** The expression that builds the SQL text. Follows one local constant, but not text that is extended later. */
function textOf(analyzer, file, node, env) {
  if (node?.type !== 'Identifier') return { file, node };
  const slot = env.vars.get(node.name);
  if (!slot?.node) return null;
  let extended = false;
  walk(slot.env.file.ast, (n) => {
    if (n.type === 'AssignmentExpression' && n.left.name === node.name) extended = true;
  });
  return extended ? null : { file: slot.env.file, node: slot.node };
}

/**
 * Reads SQL text with values pasted into it and finds the parameterised form:
 * the same statement with a question mark for every value. Values that stand
 * for a column or table name have no such form and are listed under `names`.
 * Without any of them the text is fixed after all, only spread over constants.
 */
export function readDynamicSql(analyzer, file, argument, env) {
  const origin = textOf(analyzer, file, argument, env);
  const parts = origin && pieces(analyzer, origin.file, origin.node, env);
  if (!parts) return null;

  let sql = '';
  const source = []; // What the patched expression consists of: text, and fixed parts that stay as they are.
  const holes = [];
  const names = [];
  let literal = null;
  const put = (text, code) => {
    sql += text;
    if (code) source.push({ code });
    else if (source.at(-1)?.text !== undefined) source.at(-1).text += text;
    else source.push({ text });
  };
  const position = () => (sql.match(/\?/g) ?? []).length;
  const add = (hole) => {
    holes.push({ ...hole, position: position() });
    put('?');
  };

  parts.forEach((part, index) => {
    if (part.node) {
      if (literal) literal.push(part.node);
      else {
        const before = sql.trimEnd();
        const keyword = before.match(/\b(SELECT|FROM|JOIN|ORDER BY|GROUP BY|IN|VALUES|SET|WHERE|UPDATE|INTO)\b(?!.*\b(?:SELECT|FROM|JOIN|ORDER BY|GROUP BY|IN|VALUES|SET|WHERE|UPDATE|INTO)\b)/is)?.[1]?.toUpperCase();
        const isValue = /(=|<|>|\bLIKE|\bLIMIT|\bOFFSET|\bBETWEEN)$/i.test(before) || (/[(,]$/.test(before) && ['IN', 'VALUES'].includes(keyword)) || /\bBETWEEN\b[^()]*\bAND$/i.test(before);
        const joined = /^\w/.test(parts[index + 1]?.text ?? '') || /\w$/.test(sql);
        if (isValue && !joined) add({ pieces: [part.node], quoted: false, cast: /\b(LIMIT|OFFSET)$/i.test(before) ? 'Number' : null });
        else {
          names.push(part.node);
          // The decoy still needs a statement that runs; the first column always exists.
          put('1');
        }
      }
      return;
    }
    if (part.source && !literal && !part.text.includes("'")) return put(part.text, part.source);
    let { text } = part;
    while (text) {
      const quote = text.indexOf("'");
      const upTo = quote < 0 ? text : text.slice(0, quote);
      if (literal) {
        if (upTo) literal.push(upTo);
        if (quote < 0) break;
        if (text[quote + 1] === "'") {
          literal.push("'");
          text = text.slice(quote + 2);
          continue;
        }
        if (literal.some((p) => typeof p !== 'string')) add({ pieces: literal, quoted: true, cast: null });
        else put(`'${literal.join('').replaceAll("'", "''")}'`);
        literal = null;
      } else {
        if (upTo) put(upTo);
        if (quote < 0) break;
        literal = [];
      }
      text = text.slice(quote + 1);
    }
  });
  return { sql, source, holes, names, origin, complete: literal === null };
}

/** Where a value comes from, if a visitor controls it. Numbers cannot carry an attack, so converting to one ends the search. */
export function clientInput(analyzer, node, env, depth = 0) {
  if (!node || depth > 8) return null;
  if (node.type === 'Identifier') {
    const slot = env.vars.get(node.name);
    if (slot?.node && slot.node !== node) return clientInput(analyzer, slot.node, slot.env, depth + 1);
  }
  if (node.type === 'AwaitExpression') return clientInput(analyzer, node.argument, env, depth + 1);
  if (node.type === 'CallExpression' && (NUMERIC.has(node.callee.name) || node.callee.object?.name === 'Math')) return null;
  if (node.type === 'LogicalExpression' || node.type === 'ConditionalExpression') {
    const [a, b] = node.type === 'LogicalExpression' ? [node.left, node.right] : [node.consequent, node.alternate];
    return clientInput(analyzer, a, env, depth + 1) ?? clientInput(analyzer, b, env, depth + 1);
  }
  if (node.type === 'UnaryExpression' && ['+', '-', '!'].includes(node.operator)) return null;
  const value = analyzer.evaluate(node, env);
  if (value.type === 'value') return CLIENT.has(value.binding.from) && value.binding.name ? { from: value.binding.from, name: value.binding.name, altered: false } : null;
  if (value.type !== 'unknown') return null;
  // Something is done to the value first. It may or may not make it safe, so it still counts, with a note.
  let found = null;
  walk(node, (n) => {
    if (found || n === node) return !found;
    if (isFunction(n)) return false;
    if (['Identifier', 'MemberExpression', 'OptionalMemberExpression', 'CallExpression'].includes(n.type)) {
      const inner = clientInput(analyzer, n, env, depth + 1);
      if (inner) found = { ...inner, altered: true };
      return !inner && n.type !== 'MemberExpression';
    }
  });
  return found;
}
