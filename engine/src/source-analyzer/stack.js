import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Works out what an application is built with and how to start it, from the
 * files any project has: package manifests, a Dockerfile, start scripts. It
 * does not need to understand the code, so it works for any technology. When
 * the code reader cannot copy an application, a decoy is made from the
 * application itself, started in isolation (see ../twin-generator/live.js).
 */

const read = (root, name) => {
  try {
    return readFileSync(join(root, name), 'utf8');
  } catch {
    return null;
  }
};
const json = (root, name) => {
  try {
    return JSON.parse(read(root, name) ?? 'null');
  } catch {
    return null;
  }
};

const NODE_BACKENDS = [
  ['@nestjs/core', 'NestJS'],
  ['next', 'Next.js'],
  ['express', 'Express'],
  ['fastify', 'Fastify'],
  ['koa', 'Koa'],
  ['@hapi/hapi', 'hapi'],
  ['restify', 'Restify'],
];
const NODE_FRONTENDS = [
  ['@angular/core', 'Angular'],
  ['next', 'Next.js'],
  ['react', 'React'],
  ['vue', 'Vue'],
  ['svelte', 'Svelte'],
];
const NODE_DATABASES = [
  ['sequelize', 'Sequelize'],
  ['@prisma/client', 'Prisma'],
  ['mongoose', 'MongoDB (Mongoose)'],
  ['typeorm', 'TypeORM'],
  ['knex', 'Knex'],
  ['pg', 'PostgreSQL'],
  ['mysql2', 'MySQL'],
  ['better-sqlite3', 'SQLite'],
  ['sqlite3', 'SQLite'],
  ['mongodb', 'MongoDB'],
];
const PYTHON = [
  ['django', 'Django'],
  ['fastapi', 'FastAPI'],
  ['flask', 'Flask'],
];

/** The port a Dockerfile says the application listens on, and how it starts. */
function dockerfileFacts(text) {
  const exposed = text.match(/^\s*EXPOSE\s+(\d+)/im)?.[1];
  const stages = (text.match(/^\s*FROM\s/gim) ?? []).length;
  return { port: exposed ? Number(exposed) : null, stages };
}

/** A Dockerfile for a project that has none, when the way to start it is clear. */
function writtenDockerfile(kind, start, port) {
  if (kind === 'node')
    return [
      'FROM node:24-alpine',
      'WORKDIR /app',
      'COPY . .',
      'RUN if [ -f package-lock.json ]; then npm ci --omit=dev || npm install --omit=dev; else npm install --omit=dev; fi',
      `ENV PORT=${port} NODE_ENV=production`,
      `EXPOSE ${port}`,
      'USER node',
      `CMD ${JSON.stringify(start)}`,
    ].join('\n');
  return [
    'FROM python:3.13-slim',
    'WORKDIR /app',
    'COPY . .',
    'RUN pip install --no-cache-dir -r requirements.txt',
    `ENV PORT=${port}`,
    `EXPOSE ${port}`,
    `CMD ${JSON.stringify(start)}`,
  ].join('\n');
}

const GUESSED_PORT = { Express: 3000, NestJS: 3000, 'Next.js': 3000, Fastify: 3000, Koa: 3000, Flask: 5000, Django: 8000, FastAPI: 8000 };

export function detectStack(root) {
  const languages = new Set();
  const found = { backend: null, frontend: null, database: null };
  const pkg = json(root, 'package.json');
  const deps = { ...(pkg?.dependencies ?? {}), ...(pkg?.devDependencies ?? {}) };
  const frontendPkg = ['frontend', 'client', 'web', 'app'].map((d) => json(root, `${d}/package.json`)).find(Boolean);
  const frontDeps = { ...(frontendPkg?.dependencies ?? {}), ...(frontendPkg?.devDependencies ?? {}) };
  if (pkg) languages.add(existsSync(join(root, 'tsconfig.json')) ? 'TypeScript' : 'JavaScript');
  found.backend = NODE_BACKENDS.find(([name]) => deps[name])?.[1] ?? null;
  found.frontend = NODE_FRONTENDS.find(([name]) => frontDeps[name] || deps[name])?.[1] ?? null;
  found.database = NODE_DATABASES.find(([name]) => deps[name])?.[1] ?? null;
  const requirements = (read(root, 'requirements.txt') ?? '') + (read(root, 'pyproject.toml') ?? '');
  if (requirements) {
    languages.add('Python');
    found.backend ??= PYTHON.find(([name]) => new RegExp(`^\\s*"?${name}\\b`, 'im').test(requirements))?.[1] ?? null;
  }
  for (const [file, language] of [
    ['go.mod', 'Go'],
    ['pom.xml', 'Java'],
    ['build.gradle', 'Java'],
    ['Gemfile', 'Ruby'],
    ['composer.json', 'PHP'],
    ['Cargo.toml', 'Rust'],
  ])
    if (existsSync(join(root, file))) languages.add(language);

  const dockerfile = read(root, 'Dockerfile');
  const compose = readdirSync(root).find((f) => /^(docker-)?compose(\.\w+)?\.ya?ml$/.test(f)) ?? null;
  const runnable = { possible: false, how: null, port: null, dockerfile: null, reason: null };
  if (dockerfile) {
    const facts = dockerfileFacts(dockerfile);
    Object.assign(runnable, { possible: true, how: 'The project’s own Dockerfile', port: facts.port ?? GUESSED_PORT[found.backend] ?? 3000, dockerfile: null });
  } else if (pkg?.scripts?.start) {
    const port = GUESSED_PORT[found.backend] ?? 3000;
    Object.assign(runnable, { possible: true, how: 'npm start, in a container written for it', port, dockerfile: writtenDockerfile('node', ['npm', 'start'], port) });
  } else if (requirements && existsSync(join(root, 'requirements.txt'))) {
    const entry = ['app.py', 'main.py', 'wsgi.py', 'manage.py'].find((f) => existsSync(join(root, f)));
    const port = GUESSED_PORT[found.backend] ?? 8000;
    const start =
      found.backend === 'Django' && entry === 'manage.py'
        ? ['python', 'manage.py', 'runserver', `0.0.0.0:${port}`]
        : found.backend === 'FastAPI' && entry
          ? ['python', '-m', 'uvicorn', `${entry.replace(/\.py$/, '')}:app`, '--host', '0.0.0.0', '--port', String(port)]
          : entry
            ? ['python', entry]
            : null;
    if (start) Object.assign(runnable, { possible: true, how: `${start.join(' ')}, in a container written for it`, port, dockerfile: writtenDockerfile('python', start, port) });
  }
  if (!runnable.possible) runnable.reason = 'There is no Dockerfile and no clear way to start the application, so it cannot be run in isolation';
  return { languages: [...languages], ...found, compose, ...{ runnable } };
}
