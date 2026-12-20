import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { extname, join, posix, relative, sep } from 'node:path';
import { parse } from '@babel/parser';

// Babel nodes are walked structurally, so a loose node type keeps this readable.

const SKIP_DIRECTORIES = new Set(['node_modules', 'dist', 'build', 'coverage', 'tests', 'test', '__tests__']);
const SKIP_FILES = /(^\.env)|\.(pem|key|p12|pfx|db|sqlite)$|(\.test\.|\.spec\.|\.config\.)/i;
const CODE = new Set(['.js', '.jsx', '.mjs', '.ts', '.tsx']);
const MAX_FILE_BYTES = 400_000;

export function walk(node, visit, parent = null) {
  if (!node || typeof node.type !== 'string') return;
  if (visit(node, parent) === false) return;
  for (const key of Object.keys(node)) {
    if (key === 'loc' || key.endsWith('Comments')) continue;
    const value = node[key];
    if (Array.isArray(value)) for (const child of value) walk(child, visit, node);
    else if (value && typeof value.type === 'string') walk(value, visit, node);
  }
}

export const isFunction = (node) => ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod', 'ClassMethod'].includes(node?.type);

/** The module a require call names, or null. */
const required = (node) =>
  node?.type === 'CallExpression' && node.callee.name === 'require' && node.arguments[0]?.type === 'StringLiteral' ? node.arguments[0].value : null;

/** Read-only view of an application's source tree. Nothing here executes code. */
export class Project {
  root;
  files = new Map();
  assets = new Map();
  parseErrors = [];
  bytes = 0;
  sha256;

  constructor(root) {
    this.root = root;
    const hash = createHash('sha256');
    for (const path of this.list(root).sort()) {
      const code = readFileSync(join(root, path), 'utf8').replaceAll('\r\n', '\n');
      this.bytes += Buffer.byteLength(code);
      hash.update(path).update('\0').update(code).update('\0');
      if (CODE.has(extname(path))) this.load(path, code);
      else this.assets.set(path, code);
    }
    this.sha256 = hash.digest('hex');
    for (const file of this.files.values()) {
      for (const entry of file.imports.values()) entry.file = this.resolvePath(file.path, entry.source);
    }
  }

  list(directory) {
    const found = [];
    for (const name of readdirSync(directory)) {
      const full = join(directory, name);
      const stat = lstatSync(full);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        if (!SKIP_DIRECTORIES.has(name) && !name.startsWith('.')) found.push(...this.list(full));
      } else if (
        !SKIP_FILES.test(name) &&
        stat.size <= MAX_FILE_BYTES &&
        (CODE.has(extname(name)) || ['.sql', '.css', '.html'].includes(extname(name)) || name === 'package.json')
      ) {
        found.push(relative(this.root, full).split(sep).join('/'));
      }
    }
    return found;
  }

  load(path, code) {
    let ast;
    try {
      // JSX only where it can be: in a .ts file, <Type>value is a type assertion, not an element.
      const plugins = /\.ts$/.test(path) ? ['typescript', 'decorators-legacy'] : /\.tsx$/.test(path) ? ['typescript', 'jsx', 'decorators-legacy'] : ['jsx', 'decorators-legacy'];
      ast = parse(code, { sourceType: 'module', plugins }).program;
    } catch (error) {
      this.parseErrors.push({ file: path, line: error.loc?.line ?? 0, detail: error.message });
      return;
    }
    const file = { path, code, ast, imports: new Map(), declarations: new Map(), exports: new Map() };
    /** const x = require('y'), const { a } = require('y') and const a = require('y').a are imports too. */
    const importing = ({ id, init }) => {
      const member = init?.type === 'MemberExpression' && !init.computed ? init.property.name : null;
      const source = required(init) ?? (member && required(init.object));
      if (!source) return false;
      const add = (local, imported) => file.imports.set(local, { source, imported, file: null });
      if (id.type === 'Identifier') add(id.name, member ?? 'default');
      else if (id.type === 'ObjectPattern' && !member)
        for (const p of id.properties) if (p.type === 'ObjectProperty' && p.value.type === 'Identifier') add(p.value.name, p.key.name);
      return true;
    };
    /** module.exports = ... and exports.name = ... */
    const exporting = (expression) => {
      if (expression.type !== 'AssignmentExpression') return;
      exporting(expression.right);
      let { right } = expression;
      while (right.type === 'AssignmentExpression') right = right.right;
      const target = this.text(file, expression.left);
      const [, name] = target.match(/^(?:module\.)?exports\.(\w+)$/) ?? [];
      if (name) file.exports.set(name, right);
      if (target !== 'module.exports') return;
      file.exports.set('default', right);
      if (right.type !== 'ObjectExpression') return;
      for (const p of right.properties) if (p.type !== 'SpreadElement') file.exports.set(p.key.name ?? p.key.value, p.type === 'ObjectMethod' ? p : p.value);
    };
    const declare = (statement) => {
      if (statement?.type === 'FunctionDeclaration' && statement.id) {
        file.declarations.set(statement.id.name, statement);
        return [statement.id.name];
      }
      if (statement?.type === 'ClassDeclaration' && statement.id) {
        file.declarations.set(statement.id.name, statement);
        return [statement.id.name];
      }
      if (statement?.type === 'VariableDeclaration') {
        return statement.declarations
          .filter((d) => !importing(d) && d.id.type === 'Identifier')
          .map((d) => {
            file.declarations.set(d.id.name, d.init);
            return d.id.name;
          });
      }
      return [];
    };
    for (const statement of ast.body) {
      if (statement.type === 'ImportDeclaration') {
        for (const s of statement.specifiers) {
          const imported =
            s.type === 'ImportDefaultSpecifier' ? 'default' : s.type === 'ImportNamespaceSpecifier' ? '*' : (s.imported.name ?? s.imported.value);
          file.imports.set(s.local.name, { source: statement.source.value, imported, file: null });
        }
      } else if (statement.type === 'ExportNamedDeclaration') {
        for (const name of declare(statement.declaration)) file.exports.set(name, file.declarations.get(name));
        for (const s of statement.specifiers ?? []) file.exports.set(s.exported.name, { type: 'Identifier', name: s.local.name });
      } else if (statement.type === 'ExportDefaultDeclaration') {
        declare(statement.declaration);
        file.exports.set('default', statement.declaration);
      } else {
        declare(statement);
        if (statement.type === 'ExpressionStatement') exporting(statement.expression);
      }
    }
    this.files.set(path, file);
  }

  resolvePath(from, source) {
    if (!source.startsWith('.')) return null;
    const base = posix.normalize(posix.join(posix.dirname(from), source));
    const candidates = [base, ...[...CODE].flatMap((ext) => [base + ext, `${base}/index${ext}`])];
    return candidates.find((c) => this.files.has(c)) ?? null;
  }

  /** Follow an identifier to the declaration behind it, across imports. */
  resolve(file, name, depth = 0) {
    if (depth > 8) return null;
    if (file.declarations.has(name)) {
      const node = file.declarations.get(name);
      if (node?.type === 'Identifier') return this.resolve(file, node.name, depth + 1);
      return { file, node, name };
    }
    const entry = file.imports.get(name);
    const target = entry?.file ? this.files.get(entry.file) : undefined;
    if (!entry || !target) return null;
    const exported = target.exports.get(entry.imported);
    if (!exported) return null;
    if (exported.type === 'Identifier') return this.resolve(target, exported.name, depth + 1);
    return { file: target, node: exported, name: entry.imported === 'default' ? (exported.id?.name ?? name) : entry.imported };
  }

  /** Follow any expression that names something: a variable, a module's member, an object's property or a class's method. */
  locate(file, node, depth = 0) {
    if (!node || depth > 8) return null;
    const next = (f, n) => this.locate(f, n, depth + 1);
    if (node.type === 'Identifier') {
      const found = this.resolve(file, node.name);
      if (!found?.node) return null;
      return ['MemberExpression', 'CallExpression'].includes(found.node.type) ? (next(found.file, found.node) ?? found) : found;
    }
    const source = required(node);
    if (source) {
      const target = this.files.get(this.resolvePath(file.path, source));
      return target?.exports.has('default') ? next(target, target.exports.get('default')) : null;
    }
    if (node.type === 'CallExpression')
      return node.callee.type === 'MemberExpression' && node.callee.property.name === 'bind' ? next(file, node.callee.object) : null;
    if (node.type !== 'MemberExpression') return { file, node, name: node.id?.name ?? node.key?.name ?? null };
    const key = node.computed ? null : node.property.name;
    if (!key) return null;
    const entry = node.object.type === 'Identifier' && !file.declarations.has(node.object.name) ? file.imports.get(node.object.name) : null;
    const module = entry?.file && ['*', 'default'].includes(entry.imported) ? this.files.get(entry.file) : null;
    if (module?.exports.has(key)) {
      const found = next(module, module.exports.get(key));
      return found && { ...found, name: key };
    }
    let holder = next(file, node.object);
    if (holder?.node.type === 'NewExpression') holder = next(holder.file, holder.node.callee);
    const kind = holder?.node.type ?? '';
    const members = kind === 'ObjectExpression' ? holder.node.properties : kind.startsWith('Class') ? holder.node.body.body : [];
    const member = members.find((m) => (m.key?.name ?? m.key?.value) === key);
    if (!member) return null;
    const found = isFunction(member) ? { file: holder.file, node: member } : next(holder.file, member.value);
    return found && { ...found, name: key };
  }

  /** Evaluate string constants, templates and concatenation without running code. */
  staticString(file, node) {
    if (!node) return null;
    if (node.type === 'StringLiteral') return node.value;
    if (node.type === 'TemplateLiteral') {
      let text = '';
      for (let i = 0; i < node.quasis.length; i++) {
        text += node.quasis[i].value.cooked;
        if (node.expressions[i]) {
          const part = this.staticString(file, node.expressions[i]);
          if (part === null) return null;
          text += part;
        }
      }
      return text;
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      const [a, b] = [this.staticString(file, node.left), this.staticString(file, node.right)];
      return a === null || b === null ? null : a + b;
    }
    if (node.type === 'Identifier') {
      const found = this.resolve(file, node.name);
      return found && !isFunction(found.node) ? this.staticString(found.file, found.node) : null;
    }
    if (node.type === 'MemberExpression') {
      const found = this.locate(file, node);
      return ['StringLiteral', 'TemplateLiteral', 'BinaryExpression'].includes(found?.node.type) ? this.staticString(found.file, found.node) : null;
    }
    return null;
  }

  text(file, node) {
    return file.code.slice(node.start, node.end);
  }
}
