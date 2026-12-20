import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { extname, join } from 'node:path';
import { walk } from './project.js';

const LANGUAGES = { '.js': 'JavaScript', '.jsx': 'JavaScript', '.mjs': 'JavaScript', '.ts': 'TypeScript', '.tsx': 'TypeScript', '.css': 'CSS', '.html': 'HTML', '.sql': 'SQL' };
const SERVICES = { stripe: 'Stripe', '@aws-sdk': 'AWS', aws: 'AWS', firebase: 'Firebase', '@sendgrid': 'SendGrid', nodemailer: 'Email', twilio: 'Twilio', openai: 'OpenAI', redis: 'Redis', ioredis: 'Redis', mongoose: 'MongoDB', mongodb: 'MongoDB', pg: 'PostgreSQL', mysql2: 'MySQL' };

/** Languages, packages, configuration files and outside services, all read from the source. */
export function inventory(root, project) {
  const languages = {};
  for (const [path, size] of [...[...project.files].map(([p, f]) => [p, f.code.length]), ...[...project.assets].map(([p, t]) => [p, t.length])]) {
    const language = LANGUAGES[extname(path)];
    if (language) languages[language] = (languages[language] ?? 0) + size;
  }
  const packages = [];
  for (const [path, text] of project.assets) {
    if (!path.endsWith('package.json')) continue;
    try {
      const { dependencies = {}, devDependencies = {} } = JSON.parse(text);
      for (const [list, development] of [[dependencies, false], [devDependencies, true]])
        for (const [name, version] of Object.entries(list)) packages.push({ name, version: String(version).slice(0, 60), development, file: path });
    } catch {
      project.parseErrors.push({ file: path, line: 0, detail: 'Not valid JSON' });
    }
  }
  const integrations = new Map();
  for (const { name, file } of packages) {
    const service = SERVICES[name] ?? SERVICES[name.split('/')[0]];
    if (service) integrations.set(service, { service, source: `${file} (${name})` });
  }
  for (const file of project.files.values())
    walk(file.ast, (node) => {
      const url = node.type === 'StringLiteral' && node.value.match(/^https:\/\/([\w.-]+\.[a-z]{2,})(\/|$)/i);
      if (url && !integrations.has(url[1])) integrations.set(url[1], { service: url[1], source: `${file.path}:${node.loc.start.line}` });
    });
  const configuration = readdirSync(root).filter((f) => /^(package\.json|tsconfig.*\.json|.*\.config\.\w+|docker-compose.*|Dockerfile|\.env\.example|honeytrap\.json)$/.test(f));
  return { languages, packages, integrations: [...integrations.values()], configuration, lockfile: existsSync(join(root, 'package-lock.json')) };
}
