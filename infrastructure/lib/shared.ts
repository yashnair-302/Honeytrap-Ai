import { resolve } from 'node:path';

export const ROOT = resolve(import.meta.dirname, '../..');

/** Never part of an image or an upload: secrets, installed packages, builds, local data and this folder's own output. */
export const LEFT_OUT = ['.env', '.git', '.honeytrap', '.venv', '**/node_modules', '**/dist', '**/__pycache__', '**/.next', '**/*.db', '**/cdk.out', 'infrastructure/cdk.out', 'generated-twins/twin_*'];
