const SENSITIVE = /pass(word|wd)|secret|token|hash|salt|card|cvv|ssn|api_?key/i;

export function splitTopLevel(text) {
  const parts = [];
  let depth = 0;
  let quote = '';
  let current = '';
  for (const char of text) {
    if (quote) {
      if (char === quote) quote = '';
    } else if (char === "'" || char === '"') quote = char;
    else if (char === '(') depth++;
    else if (char === ')') depth--;
    if (char === ',' && depth === 0 && !quote) {
      parts.push(current.trim());
      current = '';
    } else current += char;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

export function entityName(table) {
  const singular = table
    .replace(/ies$/, 'y')
    .replace(/(ss|us)$/, '$1 ')
    .replace(/s$/, '')
    .trim();
  return singular
    .split('_')
    .map((w) => w[0].toUpperCase() + w.slice(1))
    .join('');
}

function parseColumn(definition) {
  const match = definition.match(/^["`[]?(\w+)["`\]]?\s+(\w+)/);
  if (!match || /^(primary|foreign|unique|check|constraint)$/i.test(match[1])) return null;
  const type = /INT/i.test(match[2]) ? 'INTEGER' : /REAL|FLOA|DOUB|DEC|NUM/i.test(match[2]) ? 'REAL' : /BLOB/i.test(match[2]) ? 'BLOB' : 'TEXT';
  const reference = definition.match(/REFERENCES\s+(\w+)\s*\(\s*(\w+)\s*\)/i);
  const check = definition.match(/CHECK\s*\(\s*\w+\s+IN\s*\(([^)]*)\)/i);
  const primaryKey = /PRIMARY\s+KEY/i.test(definition);
  return {
    name: match[1],
    type,
    primaryKey,
    nullable: !primaryKey && !/NOT\s+NULL/i.test(definition),
    unique: /UNIQUE/i.test(definition),
    autoIncrement: /AUTOINCREMENT|AUTO_INCREMENT|SERIAL/i.test(definition),
    ...(check && { values: splitTopLevel(check[1]).map((v) => v.replace(/^'|'$/g, '')) }),
    ...(reference && { references: { table: reference[1], column: reference[2] } }),
    sensitive: SENSITIVE.test(match[1]),
  };
}

export function parseSchema(sql, source) {
  const models = [];
  const pattern = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["`]?(\w+)["`]?\s*\(([\s\S]*?)\)\s*;/gi;
  for (const [, table, body] of sql.replace(/--.*$/gm, '').matchAll(pattern)) {
    const columns = splitTopLevel(body)
      .map(parseColumn)
      .filter((c) => c !== null);
    models.push({
      entity: entityName(table),
      table,
      source,
      columns,
      primaryKey: columns.find((c) => c.primaryKey)?.name ?? null,
      owner: null,
      idFormat: null,
    });
  }
  return models;
}

/** Parses the single-SELECT subset the twin can reproduce. Returns null for anything else. */
export function parseSelect(sql, models) {
  const text = sql.replace(/\s+/g, ' ').trim().replace(/;$/, '');
  const match = text.match(
    /^SELECT (.+?) FROM (\w+)(?: (?:AS )?(?!JOIN|LEFT|INNER|WHERE|ORDER|LIMIT|GROUP)(\w+))?((?: (?:INNER |LEFT )?JOIN \w+(?: (?:AS )?\w+)? ON [\w.]+ = [\w.]+)*)(?: WHERE (.+?))?(?: GROUP BY [\w., ]+)?(?: ORDER BY [\w., ]+?)?(?: LIMIT \d+)?$/i,
  );
  if (!match || text.includes(';')) return null;
  const aliases = new Map([[match[3] ?? match[2], match[2]]]);
  for (const join of (match[4] ?? '').matchAll(/JOIN (\w+)(?: (?:AS )?(?!ON\b)(\w+))? ON/gi)) aliases.set(join[2] ?? join[1], join[1]);
  const tables = [...aliases.values()];
  if (tables.some((t) => !models.some((m) => m.table === t))) return null;
  const owner = (column, alias) =>
    alias ? (aliases.get(alias) ?? alias) : (tables.find((t) => models.find((m) => m.table === t)?.columns.some((c) => c.name === column)) ?? match[2]);

  const columns = [];
  for (const item of splitTopLevel(match[1])) {
    const [, expression, alias] = item.match(/^(.*?)(?: AS (\w+))?$/i);
    if (expression === '*') {
      for (const column of models.find((m) => m.table === match[2]).columns) columns.push({ name: column.name, table: match[2], column: column.name });
      continue;
    }
    const aggregate = expression.match(/^(\w+)\((.*)\)$/);
    if (aggregate) {
      columns.push({ name: alias ?? expression, table: match[2], column: null, aggregate: aggregate[1].toUpperCase() });
      continue;
    }
    const [, prefix, column] = expression.match(/^(?:(\w+)\.)?(\w+)$/) ?? [];
    if (!column) return null;
    columns.push({ name: alias ?? column, table: owner(column, prefix), column });
  }
  // `position` says which question mark a filter belongs to, because others (LIKE ?, LIMIT ?) may come in between.
  const filters = [...text.matchAll(/(?:(\w+)\.)?(\w+) = \?/g)].map(({ index, 0: found, 1: prefix, 2: column }) => ({
    table: owner(column, prefix),
    column,
    position: (text.slice(0, index + found.length - 1).match(/\?/g) ?? []).length,
  }));
  return { table: match[2], tables, columns, filters, parameterCount: (text.match(/\?/g) ?? []).length };
}

export function parseMutation(sql) {
  const match = sql.trim().match(/^(UPDATE|INSERT INTO|DELETE FROM)\s+(\w+)/i);
  if (!match || /;\s*\S/.test(sql)) return null;
  return { kind: match[1].split(' ')[0].toLowerCase(), table: match[2] };
}
