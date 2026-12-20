import { db } from './index.js';

const USER_COLUMNS = 'id, name, email, role, phone, address, marketing_opt_in AS marketingOptIn, created_at AS createdAt';

export function findUserByEmail(email) {
  return db.prepare('SELECT id, password_hash AS passwordHash FROM users WHERE email = ?').get(email);
}

export function findUserById(id) {
  return db.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE id = ?`).get(id);
}

export function createUser(id, name, email, passwordHash) {
  db.prepare('INSERT INTO users (id, name, email, role, phone, address, marketing_opt_in, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(id, name, email, 'customer', '', '', 0, passwordHash, new Date().toISOString());
}

export function updateUserSettings(id, { phone, address, marketingOptIn }) {
  db.prepare('UPDATE users SET phone = ?, address = ?, marketing_opt_in = ? WHERE id = ?').run(phone, address, marketingOptIn ? 1 : 0, id);
}

export function listProducts() {
  return db.prepare('SELECT id, name, category, description, origin, weight_grams AS weightGrams, price, stock, tone FROM products ORDER BY id').all();
}

export function searchProducts(text) {
  return db.prepare(`SELECT id, name, category, description, origin, weight_grams AS weightGrams, price, stock, tone FROM products WHERE name LIKE '%${text}%' ORDER BY id`).all();
}

export function findProductById(id) {
  return db.prepare('SELECT id, name, category, description, origin, weight_grams AS weightGrams, price, stock, tone FROM products WHERE id = ?').get(id);
}

export function listOrdersForUser(userId) {
  return db.prepare('SELECT id, user_id AS userId, status, total, created_at AS createdAt FROM orders WHERE user_id = ? ORDER BY created_at DESC').all(userId);
}

export function findOrderById(id) {
  return db.prepare('SELECT id, user_id AS userId, status, total, shipping_address AS shippingAddress, created_at AS createdAt FROM orders WHERE id = ?').get(id);
}

export function updateDeliveryAddress(id, address) {
  db.prepare('UPDATE orders SET shipping_address = ? WHERE id = ?').run(address, id);
}

export function listOrderItems(orderId) {
  return db.prepare('SELECT i.product_id AS productId, p.name AS name, p.tone AS tone, i.quantity AS quantity, i.unit_price AS unitPrice FROM order_items i JOIN products p ON p.id = i.product_id WHERE i.order_id = ?').all(orderId);
}

export function listCustomers() {
  return db.prepare('SELECT id, name, email, phone, address, created_at AS createdAt FROM users ORDER BY created_at').all();
}

export function countOrders() {
  return db.prepare('SELECT COUNT(*) AS orders, SUM(total) AS revenue FROM orders').get();
}
