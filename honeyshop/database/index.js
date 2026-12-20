import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { seed } from './seed.js';

const here = dirname(fileURLToPath(import.meta.url));

export const db = new DatabaseSync(process.env.DATABASE_PATH || join(here, 'honeyshop.db'));
db.exec(readFileSync(join(here, 'schema.sql'), 'utf8'));

if (process.env.RESET_DATABASE === '1') {
  db.exec('DELETE FROM order_items; DELETE FROM orders; DELETE FROM products; DELETE FROM users;');
}
if (db.prepare('SELECT COUNT(*) AS count FROM users').get().count === 0) {
  seed(db);
}
