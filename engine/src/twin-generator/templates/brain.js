// What a live decoy knows and decides, apart from the plumbing that carries requests.
// Kept separate so it can be tested on its own: engine tests feed it the shapes real
// applications answer with, so a mistake here is caught by the test suite and never by
// a customer whose decoy silently treats an attack as an ordinary visit.
import { createHash } from 'node:crypto';
import { probeField, probeKind } from './runtime.js';


/**
 * Where a live decoy reports what it has learned. Derived from the validation key so the
 * address is unguessable and names nothing: a visitor who finds it learns nothing from it.
 */
export const reportPath = (key) => `/${createHash('sha256').update(`report:${key}`).digest('hex').slice(0, 24)}`;

/** One decoy's memory and judgement. Everything it knows is learned from the traffic it sees. */
export function createBrain(settings = {}) {
  const THRESHOLDS = { enumeration: settings.enumerationThreshold ?? 4, denial: settings.denialThreshold ?? 3, window: 600_000 };
// ---- What has been learned
  
  const surface = new Map(); // "METHOD /template" -> times seen
  const templates = new Set(); // address templates with :id
  const sessions = new Map(); // token -> visitor
  const ownIds = new Map(); // visitor -> Set of identifiers seen in their own answers
  const ownerOf = new Map(); // "template|id" -> visitor, confirmed by that visitor's own access
  const ownedTemplates = new Set(); // addresses known to carry records that belong to an account
  const anyOwner = new Map(); // id -> visitor, from a visitor's own answers
  const history = new Map(); // visitor -> recent requests
  const sizes = new Map(); // template -> how large its answers usually are
  const roles = new Map(); // visitor -> role, when a token says it
  let signIn = null;
  const baits = [];
  
  const ID_SEGMENT = /^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[a-z]+[_-]\d+)$/i;
  const ASSET = /\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|txt|html?|json|xml|md|pdf)$/i;
  const ADMIN = /(^|\/)(admin|administration|internal|manage(ment)?|config(uration)?|metrics|debug|actuator)(\/|$)/i;
  const PASSWORD = /pass(word)?|pwd|secret/i;
  // Markup a visitor can only have meant as markup. An apostrophe is left out: people have them in their names.
  const MARKUP = /<[a-z!/?]|<\s*\w+[\s>]|>/i;
  // An interpreter answering in its own words means the visitor's text reached it.
  const ENGINE_ERROR =
    /SQLITE_ERROR|SequelizeDatabaseError|SQLSTATE|\bORA-\d{5}\b|ER_PARSE_ERROR|syntax error at or near|unterminated quoted string|MongoError|CastError|QueryFailedError|error in your SQL syntax|psycopg2\.|sqlalchemy\.exc|java\.sql\.SQLException/i;
  const TOKEN = /token|jwt|session|access|auth/i;
  
  
  function learnTemplate(method, path) {
    surface.set(`${method} ${path}`, (surface.get(`${method} ${path}`) ?? 0) + 1);
    if (path.includes(':id')) templates.add(path);
  }
  
  /** An address with its identifiers replaced: /rest/basket/7 becomes /rest/basket/:id. */
  function templateOf(pathname) {
    const parts = pathname.split('/');
    for (const known of templates) {
      const shape = known.split('/');
      if (shape.length === parts.length && shape.every((s, i) => s === ':id' || s.toLowerCase() === parts[i].toLowerCase())) {
        const index = shape.indexOf(':id');
        return { template: known, id: decodeURIComponent(parts[index] ?? '') };
      }
    }
    const index = parts.findIndex((p, i) => i > 1 && ID_SEGMENT.test(decodeURIComponent(p)));
    if (index < 0) return { template: pathname, id: null };
    const shape = [...parts];
    shape[index] = ':id';
    return { template: shape.join('/'), id: decodeURIComponent(parts[index]) };
  }
  
  const leaves = (value, path = '', out = []) => {
    if (out.length > 400) return out;
    if (Array.isArray(value)) value.slice(0, 50).forEach((v) => leaves(v, path, out));
    else if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) leaves(v, path ? `${path}.${k}` : k, out);
    else out.push([path, value]);
    return out;
  };
  const parse = (text) => {
    try {
      return JSON.parse(text);
    } catch {
      return null;
    }
  };
  const hashed = (text) => `account_${createHash('sha256').update(String(text).toLowerCase()).digest('hex').slice(0, 10)}`;
  
  /** Who a token belongs to: learned at sign-in, or read from a JSON Web Token. */
  function fromToken(token) {
    if (sessions.has(token)) return sessions.get(token);
    const [, payload] = token.split('.');
    if (!payload) return null;
    const claims = parse(Buffer.from(payload.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    if (!claims || typeof claims !== 'object') return null;
    const data = claims.data && typeof claims.data === 'object' ? claims.data : claims;
    const id = data.id ?? data.userId ?? data.user_id ?? claims.sub;
    const email = data.email ?? claims.email;
    const visitor = id !== undefined && id !== null ? `user_${id}` : email ? hashed(email) : null;
    if (visitor) {
      sessions.set(token, visitor);
      if (data.role ?? claims.role) roles.set(visitor, String(data.role ?? claims.role));
      if (id !== undefined && id !== null) own(visitor, id);
    }
    return visitor;
  }
  
  function tokensOf(headers) {
    const found = [];
    const bearer = String(headers.authorization ?? '').match(/^Bearer\s+(\S+)/i)?.[1];
    if (bearer) found.push(bearer);
    for (const pair of String(headers.cookie ?? '').split(/;\s*/)) {
      const value = pair.slice(pair.indexOf('=') + 1);
      if (value.length >= 16) found.push(decodeURIComponent(value));
    }
    return found;
  }
  const visitorOf = (headers) => tokensOf(headers).map(fromToken).find(Boolean) ?? null;
  
  function own(visitor, id) {
    const key = String(id);
    if (!ownIds.has(visitor)) ownIds.set(visitor, new Set());
    ownIds.get(visitor).add(key);
    if (!anyOwner.has(key)) anyOwner.set(key, visitor);
  }
  
  /** A successful sign-in teaches the sign-in address, the token and who it belongs to. */
  function learnSignIn(method, pathname, sentText, status, headers, answerText) {
    if (method !== 'POST' || status >= 300) return null;
    const sent = parse(sentText);
    if (!sent || typeof sent !== 'object' || !Object.keys(sent).some((k) => PASSWORD.test(k))) return null;
    const answer = parse(answerText);
    const tokens = [];
    for (const [path, value] of answer ? leaves(answer) : []) if (TOKEN.test(path) && typeof value === 'string' && value.length >= 16) tokens.push(value);
    for (const cookie of [headers['set-cookie'] ?? []].flat()) {
      const value = String(cookie).split(';')[0].split('=').slice(1).join('=');
      if (value.length >= 16) tokens.push(value);
    }
    if (!tokens.length) return null;
    const identity = Object.entries(sent).find(([k]) => /mail|user|login|name/i.test(k))?.[1];
    let visitor = tokens.map(fromToken).find(Boolean) ?? (identity ? hashed(identity) : null);
    if (!visitor) return null;
    for (const token of tokens) sessions.set(token, visitor);
    // Identifiers in the sign-in answer, such as the account's basket, are the account's own.
    // The name of the field decides, not the path: "authentication.bid" is a record of the account, not a token.
    for (const [path, value] of answer ? leaves(answer) : []) {
      const field = path.split('.').pop();
      if (/^\w*id$/i.test(field) && !TOKEN.test(field) && ['string', 'number'].includes(typeof value) && String(value).length < 40) own(visitor, value);
    }
    signIn ??= `${method} ${pathname}`;
    return visitor;
  }
  
  /** Records that link to the visitor (for example UserId equal to the visitor's id) are the visitor's own. */
  const OWNER_FIELD = /^(user|owner|account|customer|author|member|seller|creator)_?id$/i;
  
  /** The owner an answer names for a record, as the visitor identifier used elsewhere. */
  function ownerNamed(object) {
    for (const [key, value] of Object.entries(object ?? {}))
      if (OWNER_FIELD.test(key) && ['string', 'number'].includes(typeof value) && String(value).length < 40) return `user_${value}`;
    return null;
  }
  
  /** The owner a single record's answer names, such as {"data":[{"UserId":3}]}, or null. */
  function ownerIn(answerText) {
    const answer = parse(answerText);
    const body = answer && typeof answer === 'object' ? (answer.data ?? answer) : null;
    return ownerNamed(body) ?? ownerNamed(Array.isArray(body) ? body[0] : null);
  }

  function learnOwnership(visitor, method, template, id, status, answerText) {
    if (status >= 300) return;
    const answer = parse(answerText);
    const mine = visitor ? (ownIds.get(visitor) ?? new Set()) : new Set();
    if (id !== null) {
      // The answer itself may say whose record it is, whoever asked for it.
      const named = ownerIn(answerText);
      if (named) {
        ownerOf.set(`${template}|${id}`, named);
        ownedTemplates.add(template);
        if (!anyOwner.has(String(id))) anyOwner.set(String(id), named);
      } else if (visitor && mine.has(String(id))) {
        ownerOf.set(`${template}|${id}`, visitor);
        ownedTemplates.add(template);
      }
      return;
    }
    if (!visitor) return;
    const number = visitor.startsWith('user_') ? visitor.slice(5) : null;
    const objects = [];
    const walk = (value) => {
      if (Array.isArray(value)) value.slice(0, 100).forEach(walk);
      else if (value && typeof value === 'object') {
        objects.push(value);
        Object.values(value).forEach((v) => typeof v === 'object' && walk(v));
      }
    };
    if (answer) walk(answer);
    for (const object of objects) {
      const linked = Object.entries(object).some(([k, v]) => /^(user|owner|account|customer|author|member)_?id$/i.test(k) && number !== null && String(v) === number);
      const created = method === 'POST' && objects[0] === object;
      if ((linked || created) && object.id !== undefined && ['string', 'number'].includes(typeof object.id)) own(visitor, object.id);
    }
  }
  
  function recent(visitor, entry) {
    const now = Date.now();
    const list = [...(history.get(visitor) ?? []), { ...entry, at: now }].filter((e) => now - e.at < THRESHOLDS.window).slice(-300);
    if (history.size > 5000) history.clear();
    history.set(visitor, list);
    return list;
  }
  
  // ---- Every request
  
  /** Everything the visitor put into this request: the address, the query and the body. */
  function valuesSent(pathname, url, sentText) {
    const out = [];
    const add = (value) => {
      const text = String(value);
      if (text.length >= 3 && text.length <= 600) out.push(text);
    };
    const plain = (text) => {
      try {
        return decodeURIComponent(text);
      } catch {
        return text;
      }
    };
    for (const part of pathname.split('/')) if (part) add(plain(part));
    const mark = url.indexOf('?');
    if (mark >= 0) for (const [name, value] of new URLSearchParams(url.slice(mark + 1))) if (!PASSWORD.test(name)) add(value);
    const body = parse(sentText);
    if (body && typeof body === 'object') {
      for (const [path, value] of leaves(body)) if (typeof value === 'string' && !PASSWORD.test(path)) add(value);
    } else if (sentText) {
      for (const pair of sentText.split('&')) {
        const [name, ...rest] = pair.split('=');
        if (!PASSWORD.test(name)) add(plain(rest.join('=').replaceAll('+', ' ')));
      }
    }
    return out;
  }

  const hostOf = (location) => {
    try {
      return new URL(location, 'http://decoy').host;
    } catch {
      return null;
    }
  };

  /**
   * What the application did with what the visitor sent. These signs say nothing about the
   * shape of the attack, so a way of attacking that nobody has thought of is caught the same
   * as a known one: what counts is that the application did something it should not have.
   */
  function effects({ method, pathname, url, sentText, status, visitor, template, id, mine, owner, answer, rehearsal }) {
    const found = [];
    const sent = valuesSent(pathname, url, sentText);
    const text = answer.text ?? '';
    const html = /html|xml/i.test(answer.contentType ?? '');
    if (html && text) {
      // Markup the visitor sent came back as markup. Whatever the payload was, it was not escaped.
      const raw = sent.find((value) => MARKUP.test(value) && text.includes(value));
      if (raw) found.push({ rule: 'live-unescaped', template: 'INPUT_UNESCAPED_IN_ANSWER', severity: 'HIGH' });
    }
    if (text && ENGINE_ERROR.test(text.slice(0, 20_000))) found.push({ rule: 'live-engine-error', template: 'INPUT_REACHED_ENGINE', severity: 'HIGH' });
    if (status >= 500 && sent.length) found.push({ rule: 'live-broke', template: 'APPLICATION_BROKE', severity: 'MEDIUM' });
    if (answer.location) {
      const host = hostOf(answer.location);
      if (host && sent.some((value) => value.includes(host))) found.push({ rule: 'live-redirect', template: 'REDIRECT_TO_VISITOR_HOST', severity: 'MEDIUM' });
    }
    if (id !== null && visitor && !mine.has(String(id)) && method !== 'GET' && method !== 'HEAD' && status < 300 && (owner || ownedTemplates.has(template)))
      found.push({ rule: 'live-foreign-change', template: 'FOREIGN_RECORD_CHANGED', severity: 'HIGH' });
    // Far more came back than this address usually gives, so the visitor's value widened the answer.
    const seen = sizes.get(template);
    if (status < 300 && sent.length && seen?.n >= 5) {
      const typical = seen.total / seen.n;
      if (answer.bytes > Math.max(4000, typical * 8)) found.push({ rule: 'live-wider-answer', template: 'ANSWER_WIDENED', severity: 'MEDIUM' });
    }
    if (status < 400 && answer.bytes >= 0 && !rehearsal) {
      const entry = sizes.get(template) ?? { n: 0, total: 0 };
      if (entry.n < 500) sizes.set(template, { n: entry.n + 1, total: entry.total + answer.bytes });
    }
    return found;
  }

  function judge({ method, pathname, url, sentText, status, visitor, ip, answer = {}, rehearsal = false }) {
    const { template, id } = templateOf(pathname);
    const asset = ASSET.test(pathname) || pathname === '/';
    if (!asset && status < 404 && !rehearsal) learnTemplate(method, template);
    const indicators = [];
    let owner = null;
    const who = visitor ?? `anonymous|${ip}`;
    const mine = ownIds.get(visitor) ?? new Set();
    if (id !== null && visitor && !mine.has(String(id))) {
      // A bare identifier says nothing about an address known to hold other things: product 7 is not basket 7.
      const guessable = ownedTemplates.has(template) || ownedTemplates.size === 0;
      owner = ownerOf.get(`${template}|${id}`) ?? (guessable ? anyOwner.get(String(id)) : undefined) ?? null;
      if (owner && owner !== visitor) indicators.push({ rule: 'live-cross-account', template: 'CROSS_ACCOUNT_ACCESS', severity: 'HIGH' });
      else if (!owner && ownedTemplates.has(template) && status < 300)
        indicators.push({ rule: 'live-unowned-record', template: 'UNOWNED_RECORD_ACCESS', severity: 'MEDIUM' });
      const tried = rehearsal ? [] : recent(`${who}|ids|${template}`, { id: String(id) });
      if (new Set(tried.map((e) => e.id)).size >= THRESHOLDS.enumeration) indicators.push({ rule: 'live-enumeration', template: 'IDENTIFIER_ENUMERATION', severity: 'MEDIUM' });
    }
    if ((status === 401 || status === 403) && `${method} ${pathname}` !== signIn) {
      if (!rehearsal && recent(`${who}|denied`, {}).length >= THRESHOLDS.denial) indicators.push({ rule: 'live-denial', template: 'REPEATED_DENIAL', severity: 'MEDIUM' });
    }
    if (ADMIN.test(pathname) && roles.get(visitor) !== 'admin' && !asset) indicators.push({ rule: 'live-admin', template: 'ADMIN_PROBE', severity: 'MEDIUM' });
    // The shape of a known attack is one sign among many, never the only one.
    const kind = probeKind(url.slice(0, 4000), PASSWORD.test(sentText) ? '' : sentText.slice(0, 10_000));
    if (kind) {
      const field = probeField(url.slice(0, 4000), PASSWORD.test(sentText) ? '' : sentText.slice(0, 10_000));
      // Only a plain name is passed on; the platform refuses an event with anything else in it.
      indicators.push({ rule: 'live-input', template: 'SUSPICIOUS_INPUT', severity: 'MEDIUM', kind, ...(field && /^(path|(query|body)\.[\w.\-[\]]{1,100})$/.test(field) && { field }) });
    }
    if (!asset) indicators.push(...effects({ method, pathname, url, sentText, status, visitor, template, id, mine, owner, answer, rehearsal }));
    const known = surface.has(`${method} ${template}`);
    if (status === 404 && !asset && !known && /^\/(api|rest|graphql|v\d)\b/i.test(pathname)) indicators.push({ rule: 'live-unknown', template: 'UNKNOWN_ENDPOINT', severity: 'LOW' });
    return { template: asset ? null : template, id, owner, indicators, known };
  }
  
  /**
   * The decoy puts its own judgement to the test. For each rule it asks itself what it would say
   * about a visit of that kind, made up from what it has already learned. Nothing is sent anywhere
   * and nothing is remembered: this is the decoy reasoning about itself. A rule it cannot show
   * firing is reported as such, so a customer is never told a decoy is watching when it is not.
   */
  function rehearse() {
    const results = [];
    const ask = (rule, request) => {
      let fired = false;
      try {
        fired = judge({ sentText: '', ip: '127.0.0.1', answer: {}, ...request, rehearsal: true }).indicators.some((i) => i.rule === rule);
      } catch {
        fired = false;
      }
      results.push({ rule, proven: fired });
    };
    // Somebody else's record: a bait account asks for one the decoy knows belongs to the other.
    const [first] = baits;
    const foreign = [...ownerOf.entries()].find(([, who]) => first && who !== first.visitor);
    if (first && foreign) {
      const at = foreign[0].lastIndexOf('|');
      const path = foreign[0].slice(0, at).replace(':id', encodeURIComponent(foreign[0].slice(at + 1)));
      ask('live-cross-account', { method: 'GET', pathname: path, url: path, status: 200, visitor: first.visitor });
      ask('live-foreign-change', { method: 'PUT', pathname: path, url: path, status: 200, visitor: first.visitor, sentText: '{}' });
    } else results.push({ rule: 'live-cross-account', proven: false }, { rule: 'live-foreign-change', proven: false });
    const [owned] = [...ownedTemplates];
    if (owned && first) {
      const path = owned.replace(':id', 'zz-unknown-record');
      ask('live-unowned-record', { method: 'GET', pathname: path, url: path, status: 200, visitor: first.visitor });
    } else results.push({ rule: 'live-unowned-record', proven: false });
    // Signs that need nothing learned.
    const mark = '<rehearsal-tag>';
    ask('live-unescaped', { method: 'GET', pathname: '/search', url: `/search?q=${encodeURIComponent(mark)}`, status: 200, visitor: null, answer: { text: `<p>${mark}</p>`, contentType: 'text/html', bytes: 40 } });
    ask('live-engine-error', { method: 'GET', pathname: '/search', url: '/search?q=x', status: 200, visitor: null, answer: { text: '{"error":"SQLITE_ERROR"}', contentType: 'application/json', bytes: 40 } });
    ask('live-broke', { method: 'GET', pathname: '/search', url: '/search?q=rehearsal', status: 500, visitor: null, answer: { text: '', contentType: 'text/plain', bytes: 0 } });
    ask('live-redirect', { method: 'GET', pathname: '/go', url: '/go?next=https://rehearsal.invalid/x', status: 302, visitor: null, answer: { text: '', contentType: 'text/html', bytes: 0, location: 'https://rehearsal.invalid/x' } });
    ask('live-admin', { method: 'GET', pathname: '/admin/rehearsal', url: '/admin/rehearsal', status: 200, visitor: first?.visitor ?? null });
    ask('live-unknown', { method: 'GET', pathname: '/api/rehearsal-not-here', url: '/api/rehearsal-not-here', status: 404, visitor: null });
    ask('live-input', { method: 'GET', pathname: '/search', url: "/search?q=1'%20OR%20'1'%3D'1", status: 200, visitor: null });
    return results;
  }

  function detection() {
    const idTemplates = [...templates].length;
    return [
      { rule: 'live-cross-account', active: ownerOf.size > 0, reason: ownerOf.size ? `${ownerOf.size} records whose owner is known` : 'No record could be linked to an account, so another account’s record cannot be recognised' },
      { rule: 'live-foreign-change', active: ownedTemplates.size > 0, reason: ownedTemplates.size ? 'A change to a record of another account is recognised' : 'No address is known to carry records that belong to an account' },
      { rule: 'live-unescaped', active: true, reason: 'Compares what the visitor sent with what the page gave back' },
      { rule: 'live-engine-error', active: true, reason: 'Reads the answer for a database or interpreter speaking in its own words' },
      { rule: 'live-redirect', active: true, reason: 'Compares where the visitor is sent with what they sent' },
      { rule: 'live-broke', active: true, reason: 'Notices the application failing on what a visitor sent' },
      { rule: 'live-unowned-record', active: ownedTemplates.size > 0, reason: ownedTemplates.size ? `${ownedTemplates.size} addresses known to carry accounts’ records` : 'No address is known to carry records that belong to an account' },
      // These two count what happens over time, so a single made-up visit cannot show them firing.
      { rule: 'live-enumeration', active: idTemplates > 0, rehearsable: false, reason: idTemplates ? `${idTemplates} addresses take an identifier` : 'No address with an identifier was found' },
      { rule: 'live-denial', active: true, rehearsable: false, reason: 'Counts refusals over time, which needs nothing learned' },
      { rule: 'live-wider-answer', active: sizes.size > 0, rehearsable: false, reason: sizes.size ? `Knows how large the answers of ${sizes.size} addresses usually are` : 'Not enough answers seen yet to know what is usual' },
      { rule: 'live-admin', active: true, reason: roles.size ? `${roles.size} visitors whose role is known` : 'Recognised by the address; the role of an account is read from its token when it says one' },
      { rule: 'live-input', active: true, reason: 'Reads the shape of the request, which needs nothing learned' },
      { rule: 'live-unknown', active: surface.size > 0, reason: surface.size ? `${surface.size} addresses the application has` : 'The addresses of the application are not known' },
    ];
  }
  
  function summary() {
    const proven = new Map(rehearse().map((r) => [r.rule, r.proven]));
    return {
      signIn,
      detection: detection().map((r) => ({ rehearsable: true, ...r, proven: proven.has(r.rule) ? proven.get(r.rule) : null })),
      ownedTemplates: [...ownedTemplates].slice(0, 20),
      addresses: surface.size,
      templates: [...templates].slice(0, 50),
      visitors: sessions.size ? new Set(sessions.values()).size : 0,
      ownedRecords: [...ownIds.values()].reduce((n, s) => n + s.size, 0),
      baitAccounts: baits.map((b) => ({ visitor: b.visitor, records: [...(ownIds.get(b.visitor) ?? [])].slice(0, 10) })),
    };
  }
  
  for (const id of settings.endpoints ?? []) learnTemplate(id.split(' ')[0], id.slice(id.indexOf(' ') + 1).replace(/:\w+/g, ':id'));

  /**
   * Addresses mentioned anywhere in a page or a script. A single-page application builds most
   * of its addresses in pieces, as `${host}/rest/basket/` + id, so the path has to be found
   * wherever it sits inside the text and not only where a string begins.
   */
  function learnFromText(text, method = 'GET') {
    for (const [, path] of String(text).matchAll(/(\/(?:api|rest|graphql|v\d)\/[\w\-.]+(?:\/[\w\-.]*)*)/gi)) {
      if (path.length > 120) continue;
      // A path that stops at a separator is one that an identifier is added to.
      learnTemplate(method, path.endsWith('/') ? `${path}:id` : path);
    }
  }

  /** A record the decoy opened with an account's own credentials belongs to that account. */
  const confirmOwner = (template, id, visitor) => {
    ownerOf.set(`${template}|${id}`, visitor);
    ownedTemplates.add(template);
    // Knowing a record lives there means the address itself is known.
    learnTemplate('GET', template);
  };

  return {
    learnTemplate, learnFromText, templateOf, fromToken, visitorOf, own, learnSignIn, learnOwnership, ownerIn, confirmOwner, judge, detection, rehearse, summary,
    state: { sessions, ownerOf, ownIds, templates, surface, roles, baits, ownedTemplates },
  };  // prettier-ignore
}
