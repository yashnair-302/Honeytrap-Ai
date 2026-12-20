// The shield: a patch that works on any application, whatever it is built with, because it
// sits in front of it. When an attack works on the decoy, the shield writes a rule that stops
// it, and only proposes the rule if the attacker's requests, and new spellings of them, are
// stopped while every request real visitors made still gets through. A person switches a
// rule on. The rules come from what the decoy learned, not from a list of known attacks:
//
//   input   an address takes only the characters and lengths its ordinary visitors send
//   owner   a record is answered only for the account the decoy saw it belong to
//   role    an administrative address is answered only for accounts seen to be administrators
//   rate    an address stops answering one visitor who keeps being refused
//
// Pure, like brain.js: nothing here sends a request, so it is tested on its own.

const SAMPLES = { normal: 600, attack: 150 };
const DEFAULT_LIMIT = 200; // Longest value accepted where no ordinary visitor has used a field yet.
const RATE = { limit: 5, window: 10 * 60_000 };
const PASSWORD = /pass(word)?|pwd|secret/i;
const INPUT_SIGNS = new Set(['SUSPICIOUS_INPUT', 'INPUT_REACHED_ENGINE', 'INPUT_UNESCAPED_IN_ANSWER', 'APPLICATION_BROKE', 'REDIRECT_TO_VISITOR_HOST', 'ANSWER_WIDENED']);
const OWNER_SIGNS = new Set(['CROSS_ACCOUNT_ACCESS', 'FOREIGN_RECORD_CHANGED']);
// Letters and digits of any alphabet and a space are always allowed: refusing them would refuse people.
const ALWAYS = /[\p{L}\p{N} ]/u;

/** A value as the application will finally read it: decoded until decoding changes nothing. */
export function plain(value) {
  let text = String(value);
  for (let i = 0; i < 4; i += 1) {
    let next = text;
    try {
      next = decodeURIComponent(text.replaceAll('+', ' '));
    } catch {
      next = text.replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(Number.parseInt(hex, 16)));
    }
    if (next === text) break;
    text = next;
  }
  return text.normalize('NFKC');
}

const leaves = (value, path, out) => {
  if (out.length > 200) return out;
  if (Array.isArray(value)) value.slice(0, 50).forEach((v) => leaves(v, path, out));
  else if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) leaves(v, path ? `${path}.${k}` : k, out);
  // A number or a true/false sent as JSON is checked like text, so an object sent where text belongs stands out.
  else out.push([path, value]);
  return out;
};

/** Every place a visitor can put text into one request, named so the same place is found again. */
export function fieldsOf({ pathname, url = pathname, sentText = '' }, template) {
  const fields = [];
  const tParts = (template ?? pathname).split('/');
  pathname.split('/').forEach((part, i) => {
    if (tParts[i] === ':id') fields.push({ field: 'path.id', value: part });
  });
  const mark = url.indexOf('?');
  if (mark >= 0) for (const [name, value] of new URLSearchParams(url.slice(mark + 1))) if (!PASSWORD.test(name)) fields.push({ field: `query.${name}`, value });
  if (sentText) {
    let body = null;
    try {
      body = JSON.parse(sentText);
    } catch {
      body = null;
    }
    if (body && typeof body === 'object') {
      for (const [path, value] of leaves(body, '', [])) if (!PASSWORD.test(path)) fields.push({ field: `body.${path}`, value: value === null ? '' : typeof value === 'object' ? JSON.stringify(value) : value });
      // Operators like {"$ne": null} where text was expected: the shape is wrong, whatever the value.
      for (const [path, value] of Object.entries(body)) if (value && typeof value === 'object' && !Array.isArray(value)) fields.push({ field: `body.${path}`, value: JSON.stringify(value), shape: 'object' });
    } else if (/=/.test(sentText)) {
      for (const pair of sentText.split('&')) {
        const [name, ...rest] = pair.split('=');
        if (name && !PASSWORD.test(name)) fields.push({ field: `form.${plain(name)}`, value: rest.join('=') });
      }
    }
  }
  return fields;
}

/** What ordinary visitors send in one field: which unusual characters, how long, and in what shape. */
function profile() {
  return { seen: 0, extra: new Set(), longest: 0, objects: 0 };
}

function violates(rule, value, shape) {
  const text = plain(value);
  if (shape === 'object' && !rule.objects) return 'a structure where ordinary visitors send plain text';
  if (text.length > rule.limit) return `${text.length} characters where ordinary visitors send at most ${rule.longest}`;
  const odd = [...text].find((c) => !ALWAYS.test(c) && !rule.allowed.includes(c));
  return odd === undefined ? null : `the character ${JSON.stringify(odd)}, which ordinary visitors never send here`;
}

/** Other spellings of the same attack value. A rule that stops only the first spelling is no rule. */
export function spellings(value) {
  const text = String(value);
  return [...new Set([
    text, encodeURIComponent(text), encodeURIComponent(encodeURIComponent(text)), text.toUpperCase(), text.toLowerCase(),
    text.replaceAll(' ', '\t'), text.replaceAll(' ', '/**/'), text.replaceAll(' ', '+'), text.replace(/./, (c) => `%${c.charCodeAt(0).toString(16).padStart(2, '0')}`),
    text.normalize('NFKD'), [...text].map((c) => (/[<>'"]/.test(c) ? String.fromCharCode(c.charCodeAt(0) + 0xfee0) : c)).join(''),
  ])]; // prettier-ignore
}

export function createShield(brain, settings = {}) {
  const profiles = new Map(); // "METHOD template|field" -> profile
  const samples = { normal: [], attack: [] };
  const proposals = new Map(); // id -> rule
  const active = new Map(); // id -> rule
  const counts = new Map(); // rate rule id|visitor -> times refused
  const refusals = new Map(); // route|visitor -> when they were refused, to notice guessing
  const rate = { ...RATE, ...settings.rate };
  const route = (method, template) => `${method} ${template}`;

  let numbered = 0;
  const keep = (list, item, size) => {
    list.push(item);
    if (list.length > size) list.shift();
  };

  /**
   * Learns from one request after the application answered, and returns it as a sample. Ordinary
   * requests teach what is normal. Refused requests are counted, because the brain leaves the
   * sign-in address out of its own count, and guessing passwords happens exactly there.
   */
  function learn(request, indicators = []) {
    const { template } = brain.templateOf(request.pathname);
    numbered += 1;
    const sample = { ...request, id: `s${numbered}`, template, at: request.at ?? Date.now(), indicators: indicators.map((i) => i.template) };
    if ([401, 403, 429].includes(request.status)) {
      const key = `${route(request.method, template)}|${request.visitor ?? request.ip}`;
      const tries = [...(refusals.get(key) ?? []), sample.at].filter((t) => sample.at - t < rate.window);
      refusals.set(key, tries);
      if (tries.length >= rate.limit) sample.indicators.push('REPEATED_DENIAL');
    }
    if (sample.indicators.length) {
      keep(samples.attack, sample, SAMPLES.attack);
      return sample;
    }
    keep(samples.normal, sample, SAMPLES.normal);
    for (const { field, value, shape } of fieldsOf(request, template)) {
      const key = `${route(request.method, template)}|${field}`;
      const p = profiles.get(key) ?? profile();
      const text = plain(value);
      p.seen += 1;
      p.longest = Math.max(p.longest, text.length);
      if (shape === 'object') p.objects += 1;
      for (const c of text) if (!ALWAYS.test(c)) p.extra.add(c);
      profiles.set(key, p);
    }
    return sample;
  }

  /** A rule for one field, from what its ordinary visitors send, or a narrow default when none has used it yet. */
  function fieldRule(method, template, field) {
    const p = profiles.get(`${route(method, template)}|${field}`);
    const learned = Boolean(p && p.seen >= 3);
    const allowed = learned ? [...p.extra].sort().join('') : '-_.@,:/';
    const longest = learned ? p.longest : 0;
    return { field, allowed, longest, limit: learned ? Math.max(32, longest * 2) : DEFAULT_LIMIT, objects: learned && p.objects > 0, learned, seen: p?.seen ?? 0 };
  }

  function blocks(rule, request) {
    const { template, id } = brain.templateOf(request.pathname);
    if (template !== rule.template) return null;
    if (rule.methods && !rule.methods.includes(request.method)) return null;
    if (rule.kind === 'input') {
      const fields = fieldsOf(request, template);
      for (const f of rule.fields) {
        for (const sent of fields.filter((x) => x.field === f.field)) {
          const why = violates(f, sent.value, sent.shape);
          if (why) return `${f.field} carried ${why}`;
        }
      }
      return null;
    }
    if (rule.kind === 'owner') {
      if (id === null) return null;
      const owner = brain.state.ownerOf.get(`${template}|${id}`) ?? null;
      return owner && owner !== request.visitor ? `record ${id} belongs to another account` : null;
    }
    if (rule.kind === 'role') return brain.state.roles.get(request.visitor) === 'admin' ? null : 'only administrators may use this address';
    return null;
  }

  /** Whether an active rule stops this request. Called before the request reaches the application. */
  function check(request) {
    for (const rule of active.values()) {
      if (rule.kind === 'rate') {
        const { template } = brain.templateOf(request.pathname);
        const key = `${rule.id}|${request.visitor ?? request.ip}`;
        const tries = (counts.get(key) ?? []).filter((t) => (request.at ?? Date.now()) - t < rule.window);
        counts.set(key, tries);
        if (template === rule.template && rule.methods.includes(request.method) && tries.length >= rule.limit) return { rule, reason: `refused ${tries.length} times in ${rule.window / 60_000} minutes` };
        continue;
      }
      const reason = blocks(rule, request);
      if (reason) return { rule, reason };
    }
    return null;
  }

  /** Counts a refusal for the rate rules. Called after the application answered. */
  function answered(request, status) {
    if (status !== 401 && status !== 403 && status !== 429) return;
    const { template } = brain.templateOf(request.pathname);
    for (const rule of active.values()) {
      if (rule.kind !== 'rate' || rule.template !== template || !rule.methods.includes(request.method)) continue;
      const key = `${rule.id}|${request.visitor ?? request.ip}`;
      counts.set(key, [...(counts.get(key) ?? []), request.at ?? Date.now()]);
    }
  }

  /**
   * The proof a rule must pass before anyone is asked to switch it on: it stops the requests
   * that motivated it and other spellings of them, and lets every recorded ordinary request through.
   */
  function verify(rule) {
    const ordinary = samples.normal.filter((s) => !s.validation);
    const attacks = samples.attack.filter((s) => rule.evidence.includes(s.id));
    if (rule.kind === 'rate') {
      // Replayed in time order: an ordinary visitor's refusals never reach the limit, the attacker's do.
      const replay = (list) => {
        const per = new Map();
        let stopped = 0;
        for (const s of [...list].sort((a, b) => a.at - b.at)) {
          if (s.template !== rule.template || !rule.methods.includes(s.method)) continue;
          const who = s.visitor ?? s.ip;
          const tries = (per.get(who) ?? []).filter((t) => s.at - t < rule.window);
          if (tries.length >= rule.limit) stopped += 1;
          if ([401, 403, 429].includes(s.status)) tries.push(s.at);
          per.set(who, tries);
        }
        return stopped;
      };
      const customersStopped = replay(ordinary.filter((s) => (s.visitor ?? s.ip) !== rule.who));
      const attackerStopped = replay([...samples.normal, ...samples.attack].filter((s) => (s.visitor ?? s.ip) === rule.who));
      return { attacks: attackerStopped, attacksStopped: attackerStopped, variants: 0, variantsStopped: 0, ordinary: ordinary.length, ordinaryStopped: customersStopped, wronged: [], passed: attackerStopped > 0 && customersStopped === 0 };
    }
    let variants = 0;
    let variantsStopped = 0;
    if (rule.kind === 'input') {
      for (const a of attacks) {
        for (const f of rule.fields) {
          const sent = fieldsOf(a, a.template).find((x) => x.field === f.field);
          if (!sent || sent.shape === 'object') continue;
          for (const other of spellings(sent.value)) {
            variants += 1;
            if (violates(f, other)) variantsStopped += 1;
          }
        }
      }
    }
    const attacksStopped = attacks.filter((a) => blocks(rule, a)).length;
    const wronged = ordinary.filter((s) => blocks(rule, s));
    return {
      attacks: attacks.length, attacksStopped, variants, variantsStopped, ordinary: ordinary.length, ordinaryStopped: wronged.length,
      wronged: wronged.slice(0, 3).map((s) => `${s.method} ${s.pathname}`),
      passed: attacks.length > 0 && attacksStopped === attacks.length && variantsStopped === variants && wronged.length === 0,
    }; // prettier-ignore
  }

  /** Works out a rule from an attack that the decoy saw, checks it, and keeps it for a person to decide. */
  function propose(sample) {
    const signs = new Set(sample.indicators);
    const { template } = sample;
    const request = sample;
    if (!template || !signs.size) return null;
    let rule = null;
    if ([...signs].some((s) => INPUT_SIGNS.has(s))) {
      const fields = fieldsOf(request, template)
        .map((f) => ({ ...fieldRule(request.method, template, f.field), sent: f }))
        .filter((r) => violates(r, r.sent.value, r.sent.shape))
        .map(({ sent, ...r }) => r);
      if (fields.length)
        rule = { kind: 'input', methods: [request.method], template, fields, why: `What was sent in ${fields.map((f) => f.field).join(', ')} is unlike anything ordinary visitors send there` };
    } else if ([...signs].some((s) => OWNER_SIGNS.has(s))) {
      rule = { kind: 'owner', methods: [request.method], template, why: 'A record was answered for an account it does not belong to' };
    } else if (signs.has('ADMIN_PROBE') && request.status < 300) {
      rule = { kind: 'role', methods: null, template, why: 'An administrative address answered an account that is not an administrator' };
    } else if (signs.has('REPEATED_DENIAL')) {
      rule = { kind: 'rate', methods: [request.method], template, limit: rate.limit, window: rate.window, who: request.visitor ?? request.ip, why: `One visitor kept being refused at ${template}` };
    }
    if (!rule) return null;
    const id = `shield_${rule.kind}_${route(rule.methods?.join(',') ?? 'ANY', template).replace(/[^\w]+/g, '_')}${rule.kind === 'input' ? `_${rule.fields.map((f) => f.field).join('_')}` : ''}`.slice(0, 120);
    const earlier = proposals.get(id) ?? active.get(id);
    rule = { ...rule, id, evidence: [...new Set([...(earlier?.evidence ?? []), sample.id])].slice(-20), signs: [...signs] };
    rule.proof = verify(rule);
    rule.exports = exportsOf(rule);
    if (active.has(id)) active.set(id, { ...rule, approved: true });
    else proposals.set(id, rule);
    return rule;
  }

  function approve(id) {
    const rule = proposals.get(id);
    if (!rule || !rule.proof.passed) return false;
    proposals.delete(id);
    active.set(id, { ...rule, approved: true });
    return true;
  }

  function withdraw(id) {
    return active.delete(id) || proposals.delete(id);
  }

  function summary() {
    const shown = (r) => ({ ...r, evidence: r.evidence.length });
    return { proposed: [...proposals.values()].map(shown), active: [...active.values()].map(shown), learnedFields: profiles.size, samples: { normal: samples.normal.length, attack: samples.attack.length } };
  }

  for (const rule of settings.active ?? []) active.set(rule.id, { ...rule, approved: true });
  return { learn, propose, check, answered, verify, approve, withdraw, summary, state: { profiles, samples, proposals, active } };
}

const escape = (text) => text.replace(/[\\^$.*+?()[\]{}|/-]/g, '\\$&');

/**
 * The same rule for AWS WAF, where WAF can express it. Rules about accounts need to know who
 * owns what, which only the shield in front of the application knows, so they have no WAF form.
 */
export function exportsOf(rule) {
  const exact = !rule.template.includes(':id');
  const path = exact
    ? { ByteMatchStatement: { FieldToMatch: { UriPath: {} }, PositionalConstraint: 'EXACTLY', SearchString: rule.template, TextTransformations: [{ Priority: 0, Type: 'NONE' }] } }
    : { RegexMatchStatement: { FieldToMatch: { UriPath: {} }, RegexString: `^${rule.template.split(':id').map(escape).join('[^/]+')}$`, TextTransformations: [{ Priority: 0, Type: 'NONE' }] } };
  const name = rule.id.replace(/[^\w-]/g, '-').slice(0, 128);
  if (rule.kind === 'rate')
    return { awsWaf: { Name: name, Priority: 0, Action: { Block: {} }, VisibilityConfig: { SampledRequestsEnabled: true, CloudWatchMetricsEnabled: true, MetricName: name }, Statement: { RateBasedStatement: { Limit: 10, EvaluationWindowSec: 300, AggregateKeyType: 'IP', ScopeDownStatement: path } } }, note: 'WAF counts every request to the address, not only refused ones, and allows no fewer than 10 in five minutes' };
  if (rule.kind !== 'input') return { awsWaf: null, note: 'Needs to know which account owns which record or has which role, so it runs in the shield in front of the application' };
  const statements = [];
  for (const f of rule.fields) {
    const [where, ...rest] = f.field.split('.');
    const name2 = rest.join('.');
    const field = where === 'query' ? { SingleQueryArgument: { Name: name2 } } : where === 'body' ? { JsonBody: { MatchPattern: { IncludedPaths: [`/${name2.replaceAll('.', '/')}`] }, MatchScope: 'VALUE', InvalidFallbackBehavior: 'EVALUATE_AS_STRING' } } : null;
    if (!field) continue;
    const decode = [{ Priority: 0, Type: 'URL_DECODE' }, { Priority: 1, Type: 'URL_DECODE' }, { Priority: 2, Type: 'HTML_ENTITY_DECODE' }];
    statements.push({ RegexMatchStatement: { FieldToMatch: field, RegexString: `[^\\p{L}\\p{N} ${escape(f.allowed)}]`, TextTransformations: decode } });
    statements.push({ SizeConstraintStatement: { FieldToMatch: field, ComparisonOperator: 'GT', Size: f.limit, TextTransformations: [{ Priority: 0, Type: 'NONE' }] } });
  }
  if (!statements.length) return { awsWaf: null, note: 'The input is part of the address or a form, which the shield in front of the application checks' };
  return {
    awsWaf: { Name: name, Priority: 0, Action: { Block: {} }, VisibilityConfig: { SampledRequestsEnabled: true, CloudWatchMetricsEnabled: true, MetricName: name }, Statement: { AndStatement: { Statements: [path, statements.length > 1 ? { OrStatement: { Statements: statements } } : statements[0]] } } },
    note: 'Check that this WAF accepts \\p{L}; some regex engines need the letters spelled out',
  };
}
