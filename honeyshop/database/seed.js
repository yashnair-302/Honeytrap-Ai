import { hashPassword } from './passwords.js';

// Synthetic demonstration data only.
const users = [
  ['user_001', 'Alice Mathew', 'alice@honeyshop.demo', 'customer', '+91 90000 00101', '14 Lake View Road, Kochi', 1],
  ['user_002', 'Bob Fernandes', 'bob@honeyshop.demo', 'customer', '+91 90000 00202', '7 Hill Street, Panaji', 0],
  ['user_003', 'Meera Iyer', 'meera@honeyshop.demo', 'customer', '+91 90000 00303', '22 Temple Lane, Madurai', 1],
  ['user_900', 'Shop Admin', 'admin@honeyshop.demo', 'admin', '+91 90000 00900', 'HoneyShop HQ, Pune', 0],
];

const products = [
  ['prod_001', 'Nilgiri Wildflower', 'Raw', 'Unheated and unfiltered, gathered from mixed forest bloom. Floral first, then a long caramel finish.', 'Nilgiris, Tamil Nadu', 500, 649, 42, '#E8A317'],
  ['prod_002', 'Coorg Coffee Blossom', 'Single origin', 'From bees working coffee estates for the ten days a year the plants flower. Light, citrusy and rare.', 'Coorg, Karnataka', 350, 899, 18, '#F3C54B'],
  ['prod_003', 'Sundarbans Mangrove', 'Single origin', 'Thin, dark and faintly salty, from khalsi flowers at the edge of the delta.', 'Sundarbans, West Bengal', 500, 1099, 9, '#8A4B14'],
  ['prod_004', 'Kashmir White Acacia', 'Raw', 'Pale, slow to crystallise and very mild. The one to put in tea.', 'Pulwama, Kashmir', 350, 1249, 14, '#F6E3A1'],
  ['prod_005', 'Himalayan Multiflora', 'Everyday', 'A balanced table honey for toast, dressings and marinades.', 'Kullu, Himachal Pradesh', 1000, 799, 60, '#D98A10'],
  ['prod_006', 'Ginger Infused', 'Infused', 'Everyday honey steeped with fresh ginger for three weeks. Good for sore throats.', 'Wayanad, Kerala', 350, 549, 33, '#C9741A'],
  ['prod_007', 'Comb in a Jar', 'Raw', 'A whole piece of natural comb set in wildflower honey.', 'Nilgiris, Tamil Nadu', 400, 1399, 7, '#EFB02E'],
  ['prod_008', 'Chilli Honey', 'Infused', 'Byadgi chilli warmed into mustard-flower honey. Made for pizza.', 'Haveri, Karnataka', 350, 599, 27, '#B5450F'],
];

const orders = [
  ['order_101', 'user_001', 'delivered', 1298, '14 Lake View Road, Kochi', '2026-11-04T09:20:00Z', [['prod_001', 2, 649]]],
  ['order_102', 'user_001', 'shipped', 1448, '14 Lake View Road, Kochi', '2026-12-10T13:05:00Z', [['prod_002', 1, 899], ['prod_006', 1, 549]]],
  ['order_201', 'user_002', 'delivered', 1249, '7 Hill Street, Panaji', '2026-10-21T07:45:00Z', [['prod_004', 1, 1249]]],
  ['order_202', 'user_002', 'processing', 2498, '7 Hill Street, Panaji', '2026-12-14T17:32:00Z', [['prod_003', 1, 1099], ['prod_007', 1, 1399]]],
  ['order_301', 'user_003', 'delivered', 1398, '22 Temple Lane, Madurai', '2026-11-29T11:10:00Z', [['prod_005', 1, 799], ['prod_008', 1, 599]]],
];

export function seed(db) {
  const passwordHash = hashPassword('Demo123!');
  const insertUser = db.prepare('INSERT INTO users (id, name, email, role, phone, address, marketing_opt_in, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
  for (const user of users) insertUser.run(...user, passwordHash, '2026-01-15T00:00:00Z');

  const insertProduct = db.prepare('INSERT INTO products (id, name, category, description, origin, weight_grams, price, stock, tone) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
  for (const product of products) insertProduct.run(...product);

  const insertOrder = db.prepare('INSERT INTO orders (id, user_id, status, total, shipping_address, created_at) VALUES (?, ?, ?, ?, ?, ?)');
  const insertItem = db.prepare('INSERT INTO order_items (order_id, product_id, quantity, unit_price) VALUES (?, ?, ?, ?)');
  for (const [id, userId, status, total, address, createdAt, items] of orders) {
    insertOrder.run(id, userId, status, total, address, createdAt);
    for (const [productId, quantity, unitPrice] of items) insertItem.run(id, productId, quantity, unitPrice);
  }
}
