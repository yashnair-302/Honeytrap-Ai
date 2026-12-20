import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { extname, join, relative, sep } from 'node:path';

/**
 * Finds where an endpoint is declared in any language, by its address and the way
 * frameworks declare routes: app.get('/x'), @app.route('/x'), @GetMapping("/x"),
 * HandleFunc("/x"), Route::get('/x'), get '/x'. It reads text and runs nothing. It is
 * not the code reader: it says where to look, never whether the code is safe.
 */
const CODE = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.py', '.rb', '.php', '.java', '.kt', '.kts', '.scala', '.groovy', '.go', '.cs', '.rs', '.ex', '.exs', '.clj']);
const READ_BY_CODE_READER = new Set(['.js', '.jsx', '.mjs', '.ts', '.tsx']);
// Code that never serves requests: tests, examples and copies kept as data.
const SKIP = new Set(['node_modules', 'vendor', 'dist', 'build', 'target', 'bin', 'obj', 'venv', '__pycache__', 'coverage', 'test', 'tests', '__tests__', 'spec', 'specs', 'fixtures', 'examples', 'docs', 'static', 'e2e', 'cypress', 'migrations']);
const ROUTE_WORDS = /\b(get|post|put|patch|delete|route|routes|Route|Mapping|HandleFunc|Handle|HandlerFunc|path|re_path|url|match|add_url_rule|api_view|endpoint|Map(Get|Post|Put|Delete)|scope|resources?)\b|\w+Mapping\b|\[Http(Get|Post|Put|Patch|Delete)|@\w+\.(get|post|put|patch|delete|route)/i;
const DEFINITION = /^\s*(?:export\s+)?(?:(?:public|private|protected|internal|static|async|override|suspend|final)\s+)*(?:def|function|func|fun|fn|sub)\s+(?:\([^)]*\)\s*)?(\w+)|^\s*(?:(?:public|private|protected|internal|static|async|override|final|virtual)\s+)+[\w<>[\],\s]+?\s(\w+)\s*\(|^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:\(|function|\w+\s*=>)/;
const CLIENT_CALL = /\b(fetch|axios|ajax|XMLHttpRequest|\$http|this\.http|HttpClient|http\.(get|post|put|patch|delete)\(\s*[^'"`]|request\(|navigate|href|routerLink|redirect|window\.location)\b|\bhttp\.(get|post|put|patch|delete)\b/;
const CLIENT_FOLDER = /(^|\/)(frontend|client|web|ui|public|www|assets|src\/app|pages|components)\//i;
const MAX_FILES = 6000;
const MAX_BYTES = 400_000;
const escape = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const isParameter = (segment) => /^[:{<[*]|^\(|^\$/.test(segment);

function codeFiles(root) {
  const found = [];
  const visit = (directory) => {
    for (const name of readdirSync(directory)) {
      if (found.length >= MAX_FILES) return;
      const full = join(directory, name);
      const stat = lstatSync(full);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        if (!SKIP.has(name.toLowerCase()) && !name.startsWith('.')) visit(full);
      } else if (CODE.has(extname(name).toLowerCase()) && stat.size <= MAX_BYTES && !/\.(test|spec)\.|_test\.|Test\.|\.min\./.test(name)) {
        found.push(relative(root, full).split(sep).join('/'));
      }
    }
  };
  visit(root);
  return found;
}

/** The function that handles the route: declared just below it (decorators, annotations), or named on its line. */
function handlerOf(files, read, route) {
  const lines = read(route.file);
  for (let i = route.line; i < Math.min(lines.length, route.line + 6); i++) {
    const match = lines[i].match(DEFINITION);
    if (match) return { file: route.file, line: i + 1, name: match[1] ?? match[2] ?? match[3] };
    if (/[;{}]\s*$/.test(lines[i]) && !/^\s*@/.test(lines[i])) break;
  }
  const after = route.code.slice(route.code.search(/['"`]/));
  const names = [...new Set(after.match(/\b[A-Za-z_]\w{3,}\b/g) ?? [])].filter((n) => !ROUTE_WORDS.test(n) && !/^(async|await|function|return|this|self|require|import|const|true|false|null|None|throw|catch|new|then|asyncHandler|express|router|app)$/.test(n));
  for (const name of names.reverse()) {
    const pattern = new RegExp(`^\\s*(?:export\\s+)?(?:(?:public|private|protected|static|async)\\s+)*(?:(?:def|function|func|fun|fn)\\s+(?:\\([^)]*\\)\\s*)?${name}\\b|(?:const|let|var)\\s+${name}\\s*=|[\\w<>\\[\\],\\s]+\\s${name}\\s*\\()`);
    const others = files.filter((f) => f !== route.file);
    for (const file of [route.file, ...others.filter((f) => !CLIENT_FOLDER.test(f)), ...others.filter((f) => CLIENT_FOLDER.test(f))]) {
      const index = read(file).findIndex((l) => pattern.test(l));
      if (index >= 0) return { file, line: index + 1, name };
    }
  }
  return null;
}

export function locateAnywhere(root, endpointId) {
  const [method = '', path = ''] = String(endpointId ?? '').split(' ');
  const segments = path.split('/').filter(Boolean);
  const fixed = segments.filter((x) => !isParameter(x));
  const files = codeFiles(root);
  const unreadLanguages = [...new Set(files.map((f) => extname(f).toLowerCase()).filter((e) => !READ_BY_CODE_READER.has(e)))];
  if (!fixed.length) return { route: null, handler: null, unreadLanguages, files: files.length };
  // Any parameter style: :id, {id}, <int:id>, (\\d+), *, [id].
  const piece = (segment) => (isParameter(segment) ? `(?:[:{<*$\\[(][^/'"\`\\s]*)` : escape(segment));
  // Prefixes are often declared elsewhere (blueprints, controller classes, route groups), so the end of the address also counts.
  const endings = segments.map((_, i) => {
    const suffix = segments.slice(i);
    const before = segments.slice(0, i).filter((x) => !isParameter(x)).at(-1);
    return { length: suffix.length, before, fixed: suffix.some((x) => !isParameter(x)), // Only the whole address may have more in front of it; a part of it has to be all that is written there, starting
    // with a slash, or /:id would match /api/Recycles/:id (or any template string) when the address is /api/BasketItems/:id.
    pattern: new RegExp(`['"\`]${i === 0 ? `(?:[^'"\`\\s]*/)?\\^?/?` : '\\^?/'}${suffix.map(piece).join('/')}/?\\$?['"\`]`, 'i') };
  });
  const verb = new RegExp(`\\b${method}\\b|Get|Post|Put|Patch|Delete|route|Request`, 'i');
  // The methods a line names: app.put(, @PutMapping, [HttpPut], Route::put(, r.PUT(, methods=["PUT"].
  const named = (code) =>
    new Set([...code.matchAll(/(?<![A-Za-z])(get|post|put|patch|delete)(?![a-z])|(Get|Post|Put|Patch|Delete)(?=Mapping)|Http(Get|Post|Put|Patch|Delete)/gi)].map((m) => (m[1] ?? m[2] ?? m[3]).toUpperCase()));
  const cache = new Map();
  const read = (file) => {
    if (!cache.has(file)) cache.set(file, readFileSync(join(root, file), 'utf8').split(/\r?\n/));
    return cache.get(file);
  };
  const candidates = [];
  for (const file of files) {
    const lines = read(file);
    let text = null;
    lines.forEach((code, index) => {
      if (code.length > 600 || !ROUTE_WORDS.test(code)) return;
      const ending = endings.find((e) => e.pattern.test(code));
      if (!ending) return;
      // Only the end of the address is here: the rest has to be declared in the same file, or the file has to be named for it.
      if (ending.before && ending.length < segments.length) {
        text ??= lines.join('\n');
        const prefix = new RegExp(`['"\`/]${escape(ending.before)}\\b|\\b${escape(ending.before)}\\b[^/]*$`, 'i');
        if (!ending.fixed && !prefix.test(text) && !prefix.test(file)) return;
        if (ending.fixed && ending.length === 1 && !prefix.test(text) && !prefix.test(file)) return;
      }
      // A browser calling the address is not the server declaring it.
      const client = (CLIENT_CALL.test(code) ? 2 : 0) + (CLIENT_FOLDER.test(file) ? 1 : 0);
      const exact = ending.length === segments.length;
      // The same address with another method is another endpoint, with another handler.
      const methods = named(code);
      const otherMethod = Boolean(method) && methods.size > 0 && !methods.has(method.toUpperCase());
      const score = ending.length + (exact ? 2 : 0) + (verb.test(code) ? 1 : 0) + (methods.has(method.toUpperCase()) ? 2 : 0) - client;
      candidates.push({ file, line: index + 1, code: code.trim().slice(0, 300), exact, score, otherMethod });
    });
    if (cache.size > 200) cache.clear();
  }
  candidates.sort((a, b) => b.score - a.score);
  const usable = candidates.filter((c) => !c.otherMethod);
  const route = usable[0] ?? null;
  // Only lines for other methods: the address is there, but not the code that answers this request.
  const sameAddress = candidates.filter((c) => c.otherMethod).slice(0, 3).map(({ otherMethod, ...c }) => c);
  const strip = ({ otherMethod, ...c }) => c;
  return { route: route && strip(route), exact: Boolean(route?.exact), handler: route && handlerOf(files, read, route), unreadLanguages, files: files.length, others: usable.slice(1, 4).map(strip), otherMethods: sameAddress };
}
