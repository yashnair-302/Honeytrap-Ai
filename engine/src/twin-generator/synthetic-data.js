import { randomBytes, scryptSync } from 'node:crypto';

const FIRST = ['Ishaan', 'Tara', 'Vikram', 'Leela'];
const LAST = ['Deshmukh', 'Pillai', 'Chauhan', 'Banerjee'];
const STREETS = ['Station Road', 'Garden Street', 'Canal View', 'Market Lane', 'Museum Road', 'Orchard Avenue'];
const PLACES = ['Mysuru', 'Nashik', 'Shillong', 'Udaipur', 'Coimbatore', 'Dehradun', 'Vizag', 'Bhopal'];
const ITEM_A = ['Monsoon', 'Hillside', 'Old Orchard', 'Riverbend', 'Sunlit', 'Cedar', 'Morning', 'Harvest'];
const ITEM_B = ['Reserve', 'Select', 'Gold', 'Classic', 'Batch', 'Blend', 'Press', 'Amber'];
const COLOURS = ['#D9920F', '#E9B949', '#A8621B', '#F0D48A', '#C77C12', '#8F5A20', '#E3A52B', '#B8731F'];
const SENTENCES = [
  'Made in small quantities and checked by hand.',
  'A dependable favourite with a smooth finish.',
  'Rich and full, best enjoyed slowly.',
  'Light in character and easy to share.',
];

/** Small seeded generator, so one source version always yields the same twin records. */
function randomFrom(seed) {
  let state = parseInt(seed.slice(0, 8), 16) || 1;
  return (max) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 2 ** 32) * max);
  };
}

/** Category-like words the interface filters on, taken from the component code. */
function vocabulary(blueprint) {
  const words = {};
  for (const component of Object.values(blueprint.components)) {
    const fields = new Set();
    const lists = [];
    const visit = (value) => {
      if (Array.isArray(value)) return value.forEach(visit);
      if (!value || typeof value !== 'object') return;
      if (value.k === 'bin' && value.op === '===')
        for (const side of [value.a, value.b]) if (side.k === 'get' && typeof side.p === 'string') fields.add(side.p);
      if (value.k === 'arr') {
        const items = value.items.map((e) => (e.k === 'lit' && typeof e.v === 'string' ? e.v : null));
        if (items.length > 1 && items.every((i) => i !== null)) lists.push(items);
      }
      Object.values(value).forEach(visit);
    };
    visit(component.steps);
    if (lists.length) for (const field of fields) words[field] ??= lists[0].filter((w) => !/^(all|any|everything)$/i.test(w));
  }
  return words;
}

/** Parents before children, so foreign keys can be filled in. */
function inDependencyOrder(models) {
  const sorted = [];
  const pending = [...models];
  while (pending.length) {
    const index = pending.findIndex((m) =>
      m.columns.every((c) => !c.references || c.references.table === m.table || sorted.some((s) => s.table === c.references.table)),
    );
    sorted.push(...pending.splice(Math.max(index, 0), 1));
  }
  return sorted;
}

/** `recordsPerAccount` and `valueMultiplier` come from an approved evolution strategy. */
export function synthesize(blueprint, { recordsPerAccount = 2, valueMultiplier = 1 } = {}) {
  const random = randomFrom(blueprint.source.sha256);
  const pick = (list) => list[random(list.length)];
  const words = vocabulary(blueprint);
  const principal = blueprint.authentication?.principalTable ?? null;
  const tables = [];
  const rowsOf = (table) => tables.find((t) => t.table === table)?.rows ?? [];
  const passwords = FIRST.map(() => `Twin-${randomBytes(5).toString('hex')}`);
  const identifier = (model, n) => `${model.idFormat?.prefix ?? `${model.entity.toLowerCase()}_`}${String(n).padStart(model.idFormat?.digits ?? 3, '0')}`;

  const value = (model, column, index, parent) => {
    const { name } = column;
    const isAccount = model.table === principal;
    if (column.sensitive) {
      if (!isAccount || !/pass/i.test(name)) return 'synthetic';
      const salt = randomBytes(16).toString('hex');
      return `${salt}:${scryptSync(passwords[index], salt, 32).toString('hex')}`;
    }
    if (column.values) {
      if (isAccount && /role/i.test(name)) return (index === FIRST.length - 1 && column.values.find((v) => /admin/i.test(v))) || column.values[0];
      return column.values[(index + random(2)) % column.values.length];
    }
    if (words[name]?.length) return words[name][index % words[name].length];
    if (column.type === 'INTEGER' || column.type === 'REAL') {
      if (/^(is|has)_|_(opt_in|enabled|active|verified)$/i.test(name)) return random(2);
      if (/quantity|qty/i.test(name)) return 1 + random(3);
      if (/price|total|amount|cost/i.test(name)) return (299 + random(12) * 100) * valueMultiplier;
      if (/weight|grams/i.test(name)) return pick([250, 350, 500, 1000]);
      return 3 + random(60);
    }
    if (/email/i.test(name)) return `${FIRST[index % FIRST.length].toLowerCase()}@${blueprint.application.toLowerCase().replace(/\W/g, '')}.example`;
    if (/phone|mobile/i.test(name)) return `+91 55500 ${10000 + random(89999)}`;
    if (/address/i.test(name))
      return (
        (parent && Object.entries(parent).find(([k]) => /address/i.test(k))?.[1]) ?? `${1 + random(90)} ${pick(STREETS)}, ${PLACES[index % PLACES.length]}`
      );
    if (/_at$|date|time/i.test(name)) return new Date(Date.UTC(2026, isAccount ? random(6) : 9, 1 + random(70), 6 + random(12), random(60))).toISOString();
    if (/tone|colou?r|shade/i.test(name)) return COLOURS[index % COLOURS.length];
    if (/origin|city|location|region|place/i.test(name)) return PLACES[index % PLACES.length];
    if (/name|title/i.test(name))
      return isAccount ? `${FIRST[index]} ${LAST[index]}` : `${ITEM_A[index % ITEM_A.length]} ${ITEM_B[(index + random(3)) % ITEM_B.length]}`;
    if (/description|summary|notes?|body|text/i.test(name)) return pick(SENTENCES);
    return column.nullable ? null : `${model.entity} ${index + 1}`;
  };

  for (const model of inDependencyOrder(blueprint.models)) {
    const rows = [];
    const add = (n, links, parent) => {
      const row = {};
      const index = rows.length;
      for (const column of model.columns) {
        if (column.autoIncrement) continue;
        if (column.name in links) row[column.name] = links[column.name];
        else if (column.primaryKey) row[column.name] = column.type === 'INTEGER' ? n : identifier(model, n);
        else row[column.name] = value(model, column, index, parent);
      }
      rows.push(row);
    };
    const references = model.columns.filter((c) => c.references && c.references.table !== model.table);
    const link = references.find((c) => c.name === model.owner?.column) ?? references[0];
    if (!link || model.table === principal) {
      for (let i = 1; i <= (model.table === principal ? FIRST.length : 8); i++) add(i, {}, null);
    } else {
      const perAccount = link.references.table === principal;
      const parents = rowsOf(link.references.table).slice(0, perAccount ? FIRST.length - 1 : undefined);
      parents.forEach((parent, p) => {
        const used = new Set();
        for (let j = 1; j <= (perAccount ? recordsPerAccount : 1 + random(2)); j++) {
          const links = { [link.name]: parent[link.references.column] };
          for (const other of references.filter((c) => c !== link)) {
            const all = rowsOf(other.references.table);
            const chosen = pick(all.filter((r) => !used.has(r)));
            used.add(chosen);
            links[other.name] = chosen[other.references.column];
            const price = model.columns.find((c) => /price/i.test(c.name));
            const listed = Object.entries(chosen).find(([k]) => /price/i.test(k));
            if (price && listed) links[price.name] = listed[1];
          }
          add((p + 1) * 100 + j, links, parent);
        }
      });
    }
    tables.push({ table: model.table, entity: model.entity, rows });
  }

  // Keep totals consistent with their line items, as a real store would.
  for (const child of blueprint.models) {
    const quantity = child.columns.find((c) => /quantity|qty/i.test(c.name));
    const price = child.columns.find((c) => /price/i.test(c.name));
    for (const link of child.columns.filter((c) => c.references)) {
      const total = blueprint.models.find((m) => m.table === link.references.table)?.columns.find((c) => /^total/i.test(c.name));
      if (!quantity || !price || !total) continue;
      for (const parent of rowsOf(link.references.table)) {
        parent[total.name] = rowsOf(child.table)
          .filter((r) => r[link.name] === parent[link.references.column])
          .reduce((sum, r) => sum + Number(r[quantity.name]) * Number(r[price.name]), 0);
      }
    }
  }

  const model = blueprint.models.find((m) => m.table === principal);
  const identityField = blueprint.authentication?.identityField;
  if (!model?.primaryKey || !identityField) return { tables, accounts: [] };
  const key = model.primaryKey;
  const role = model.columns.find((c) => /role/i.test(c.name))?.name;
  const owned = blueprint.models.filter((m) => m.owner && m.primaryKey);
  return {
    tables,
    accounts: rowsOf(model.table).map((row, i) => ({
      id: String(row[key]),
      identity: String(row[identityField]),
      password: passwords[i],
      role: role ? String(row[role]) : null,
      owns: Object.fromEntries(
        owned.map((m) => [
          m.table,
          rowsOf(m.table)
            .filter((r) => r[m.owner.column] === row[key])
            .map((r) => String(r[m.primaryKey])),
        ]),
      ),
    })),
  };
}
