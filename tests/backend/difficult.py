"""Copies of the sample shop, rewritten the way different developers write code, each with a known right answer."""

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agents.auditor import AuditorAgent
from agents.base import Services
from agents.messages import Hypothesis
from agents.models import LanguageModel
from agents.remediation import RemediationAgent
from agents.verification import VerificationAgent
from backend.bus import Bus
from backend.database import Database
from backend.settings import ROOT
from backend.sources import Source

SHOP = ROOT / "honeyshop"
ORDERS, USERS, QUERIES, APP = "routes/orders.js", "routes/users.js", "database/queries.js", "backend/app.js"
_SOURCE = (SHOP / ORDERS).read_text(encoding="utf-8").replace("\r\n", "\n")
HANDLER = _SOURCE[_SOURCE.index("function getOrderById") : _SOURCE.index("function changeDeliveryAddress")]
ROUTE = "router.get('/:orderId', getOrderById);"
MISSING = "  if (!order) {\n    return res.status(404).json({ error: 'Order not found' });\n  }\n"
LOOKUP = "  const order = findOrderById(req.params.orderId);\n"
SEND = "  const items = listOrderItems(order.id);\n  res.json({ order, items });\n"
DENY = "return res.status(403).json({ error: 'No access' });"
ORDER = "GET /api/orders/:orderId"


@dataclass
class Case:
    name: str
    verdict: str
    # What the repair has to end in: PASSED, or HUMAN when no safe automatic patch exists.
    patch: str | None = None
    changes: list[tuple[str, str, str]] = field(default_factory=list)
    endpoint: str = ORDER
    category: str = "IDOR"


def handler(body: str, before: str = "") -> list[tuple[str, str, str]]:
    return [(ORDERS, HANDLER, f"{before}function getOrderById(req, res) {{\n{body}}}\n\n")]


CHECK = f"  if (order.userId !== req.user.id) {{\n    {DENY}\n  }}\n"
VULNERABLE = [
    Case("the sample shop itself", "CONFIRMED", "PASSED"),
    Case("lookup inside try and catch", "CONFIRMED", "PASSED", [(ORDERS, HANDLER, f"async function getOrderById(req, res, next) {{\n  try {{\n{LOOKUP}{MISSING}{SEND}  }} catch (error) {{\n    next(error);\n  }}\n}}\n\n")]),
    Case("a check that compares the wrong things", "CONFIRMED", "PASSED", handler(f"{LOOKUP}{MISSING}  if (order.status === req.user.role) {{\n    {DENY}\n  }}\n{SEND}")),
    Case("a check that only writes a log line", "CONFIRMED", "PASSED", handler(f"{LOOKUP}{MISSING}  if (order.userId !== req.user.id) console.warn('mismatch');\n{SEND}")),
    Case("a check that comes after the answer", "CONFIRMED", "PASSED", handler(f"{LOOKUP}{MISSING}{SEND}  if (order.userId !== req.user.id) {{\n    if (!res.headersSent) res.status(403).json({{ error: 'No access' }});\n  }}\n")),
    Case("no answer for a missing record", "CONFIRMED", "PASSED", handler(f"{LOOKUP}  const items = order ? listOrderItems(order.id) : [];\n  res.json({{ order, items }});\n")),
    Case("the record is never given a name", "CONFIRMED", "PASSED", handler("  res.json({ order: findOrderById(req.params.orderId) });\n")),
    Case("a controller object", "CONFIRMED", "PASSED", [(ORDERS, HANDLER, f"const controller = {{\n  show(req, res) {{\n{LOOKUP}{MISSING}{SEND}  }},\n}};\n\n"), (ORDERS, ROUTE, "router.get('/:orderId', controller.show);")]),
    Case("a wrapper for asynchronous handlers", "CONFIRMED", "PASSED", [(ORDERS, HANDLER, f"const wrap = (work) => (req, res, next) => Promise.resolve(work(req, res, next)).catch(next);\n\n{HANDLER}"), (ORDERS, ROUTE, "router.get('/:orderId', wrap(getOrderById));")]),
    Case("a chained route", "CONFIRMED", "PASSED", [(ORDERS, ROUTE, "router.route('/:orderId').get(getOrderById);")]),
    Case("another account's profile", "CONFIRMED", "PASSED", [(USERS, "  if (req.params.userId !== req.user.id) {\n    return res.status(403).json({ error: 'You can only view your own profile' });\n  }\n", "")], "GET /api/users/:userId"),
    Case("the query leaves the owner out", "CONFIRMED", "HUMAN", [(QUERIES, "SELECT id, user_id AS userId, status, total, shipping_address", "SELECT id, status, total, shipping_address")]),
    Case("no sign-in at all", "CONFIRMED", "HUMAN", [(APP, "app.use('/api/orders', requireAuth, orderRoutes);", "app.get('/api/track/:orderId', (req, res) => {\n  const order = findOrderById(req.params.orderId);\n  if (!order) return res.status(404).json({ error: 'Order not found' });\n  res.json({ order });\n});\napp.use('/api/orders', requireAuth, orderRoutes);"), (APP, "import express from 'express';", "import express from 'express';\nimport { findOrderById } from '../database/queries.js';")], "GET /api/track/:orderId"),
]  # fmt: skip
# Written after the agents were improved on the cases above, to see whether the improvement carries over.
UNSEEN = [
    Case("a class with methods", "CONFIRMED", "PASSED", [(ORDERS, HANDLER, f"class OrderController {{\n  async show(req, res) {{\n{LOOKUP}{MISSING}{SEND}  }}\n}}\nconst orders = new OrderController();\n\n"), (ORDERS, ROUTE, "router.get('/:orderId', orders.show.bind(orders));")]),
    Case("an arrow function without a block", "CONFIRMED", "PASSED", [(ORDERS, HANDLER, ""), (ORDERS, ROUTE, "router.get('/:orderId', (req, res) => res.json({ order: findOrderById(req.params.orderId) ?? null }));")]),
    Case("assigned after it is declared", "CONFIRMED", "PASSED", handler(f"  let order;\n  order = findOrderById(req.params.orderId);\n{MISSING}{SEND}")),
    Case("the identifier is taken apart first", "CONFIRMED", "PASSED", handler(f"  const {{ orderId }} = req.params;\n  const order = findOrderById(String(orderId).trim());\n{MISSING}{SEND}")),
    Case("the answer is in the else branch", "CONFIRMED", "PASSED", handler(f"{LOOKUP}  if (!order) {{\n    res.status(404).json({{ error: 'Order not found' }});\n  }} else {{\n    res.json({{ order, items: listOrderItems(order.id) }});\n  }}\n")),
    Case("refuses suspended accounts only", "CONFIRMED", "PASSED", handler(f"{LOOKUP}{MISSING}  if (req.user.role !== 'customer' && req.user.role !== 'admin') {DENY}\n{SEND}")),
    Case("checks a number the visitor sends", "CONFIRMED", "PASSED", handler(f"{LOOKUP}{MISSING}  if (req.query.owner && order.userId !== req.query.owner) {DENY}\n{SEND}")),
    Case("errors are called message", "CONFIRMED", "PASSED", handler(f"{LOOKUP}  if (!order) return res.status(404).json({{ message: 'Order not found' }});\n{SEND}")),
    Case("a service behind the handler", "CONFIRMED", "PASSED", [*handler(f"  const order = orderService.load(req.params.orderId);\n{MISSING}{SEND}", "const orderService = {\n  load(id) {\n    const found = findOrderById(id);\n    return found;\n  },\n};\n\n")]),
    # Here the attacker happens to get their own order back. The attack fails, but nothing in the code protects the record, so a person has to look.
    Case("the query accepts either condition", "INCONCLUSIVE", None, [*handler(f"  const order = findOrderById(req.params.orderId, req.user.id);\n{MISSING}{SEND}"), (QUERIES, "export function findOrderById(id) {", "export function findOrderById(id, userId) {"), (QUERIES, "FROM orders WHERE id = ?').get(id)", "FROM orders WHERE id = ? OR user_id = ?').get(id, userId)")]),
    Case("a helper that throws for strangers", "NOT_CONFIRMED", None, handler(f"{LOOKUP}{MISSING}  assertOwner(order, req.user);\n{SEND}", "function assertOwner(order, user) {\n  if (order.userId !== user.id) throw Object.assign(new Error('No access'), { status: 403 });\n}\n\n")),
    Case("a helper with several answers", "NOT_CONFIRMED", None, handler(f"{LOOKUP}{MISSING}  if (!mayRead(req.user, order)) {DENY}\n{SEND}", "function mayRead(user, order) {\n  if (user.role === 'admin') return true;\n  if (!order) return false;\n  return order.userId === user.id;\n}\n\n")),
    Case("one line decides", "NOT_CONFIRMED", None, handler(f"{LOOKUP}{MISSING}  return order.userId === req.user.id ? res.json({{ order }}) : res.status(404).json({{ error: 'Order not found' }});\n")),
    Case("a check inside try", "NOT_CONFIRMED", None, handler(f"  try {{\n{LOOKUP}{MISSING}{CHECK}{SEND}  }} catch {{\n    res.status(500).json({{ error: 'Failed' }});\n  }}\n")),
    Case("the list is filtered in code", "NOT_CONFIRMED", None, handler(f"  const mine = listOrdersForUser(req.user.id);\n  const order = mine.filter((o) => o.id === req.params.orderId)[0];\n{MISSING}{SEND}")),
    Case("middleware made by a function", "NOT_CONFIRMED", None, [(ORDERS, HANDLER, f"const ownerOnly = (find) => (req, res, next) => {{\n  const order = findOrderById(req.params.orderId);\n  if (!order || order.userId !== req.user.id) return res.status(404).json({{ error: 'Order not found' }});\n  next();\n}};\n\n{HANDLER}"), (ORDERS, ROUTE, "router.route('/:orderId').all(ownerOnly(findOrderById)).get(getOrderById);")]),
]  # fmt: skip
SAFE = [
    Case("an ordinary check", "NOT_CONFIRMED", None, handler(f"{LOOKUP}{MISSING}{CHECK}{SEND}")),
    Case("the owner is let in and everybody else refused", "NOT_CONFIRMED", None, handler(f"{LOOKUP}{MISSING}  if (order.userId === req.user.id) {{\n    return res.json({{ order, items: listOrderItems(order.id) }});\n  }}\n  res.status(403).json({{ error: 'No access' }});\n")),
    Case("a helper function decides", "NOT_CONFIRMED", None, handler(f"{LOOKUP}{MISSING}  if (!owns(req.user, order)) {DENY}\n{SEND}", "const owns = (user, order) => order.userId === user.id;\n\n")),
    Case("middleware decides", "NOT_CONFIRMED", None, [(ORDERS, HANDLER, f"function requireOwner(req, res, next) {{\n  const order = findOrderById(req.params.orderId);\n  if (order && order.userId !== req.user.id) {DENY}\n  next();\n}}\n\n{HANDLER}"), (ORDERS, ROUTE, "router.get('/:orderId', requireOwner, getOrderById);")]),
    Case("the query decides", "NOT_CONFIRMED", None, [*handler(f"  const order = findOrderById(req.params.orderId, req.user.id);\n{MISSING}{SEND}"), (QUERIES, "export function findOrderById(id) {", "export function findOrderById(id, userId) {"), (QUERIES, "FROM orders WHERE id = ?').get(id)", "FROM orders WHERE id = ? AND user_id = ?').get(id, userId)")]),
    Case("missing and foreign records look the same", "NOT_CONFIRMED", None, handler(f"{LOOKUP}  if (!order || order.userId !== req.user.id) {{\n    return res.status(404).json({{ error: 'Order not found' }});\n  }}\n{SEND}")),
    Case("administrators are allowed as well", "NOT_CONFIRMED", None, handler(f"{LOOKUP}{MISSING}  if (order.userId !== req.user.id && req.user.role !== 'admin') {DENY}\n{SEND}")),
    Case("the refusal is a polite HTTP 200", "NOT_CONFIRMED", None, handler(f"{LOOKUP}{MISSING}  if (order.userId !== req.user.id) {{\n    return res.json({{ error: `You may not see ${{req.params.orderId}}` }});\n  }}\n{SEND}")),
    Case("the refusal is thrown", "NOT_CONFIRMED", None, handler(f"{LOOKUP}{MISSING}  if (order.userId !== req.user.id) throw Object.assign(new Error('No access'), {{ status: 403 }});\n{SEND}")),
    Case("the comparison is stored first", "NOT_CONFIRMED", None, handler(f"{LOOKUP}{MISSING}  const mine = order.userId === req.user.id;\n  if (!mine) {DENY}\n{SEND}")),
    Case("only the visitor's own records are searched", "NOT_CONFIRMED", None, handler(f"  const order = listOrdersForUser(req.user.id).find((o) => o.id === req.params.orderId);\n{MISSING}{SEND}")),
]  # fmt: skip


# ---- The other weaknesses

PRODUCTS, REPORTS, GUIDES = "routes/products.js", "routes/reports.js", "routes/guides.js"
SEARCH, REPORT, GUIDE, ADDRESS = "GET /api/products", "GET /api/reports/customers", "GET /api/guides/:name", "PUT /api/orders/:orderId/address"
_QUERY = "  return db.prepare(`SELECT id, name, category, description, origin, weight_grams AS weightGrams, price, stock, tone FROM products WHERE name LIKE '%${text}%' ORDER BY id`).all();\n"
_ANSWER = "  res.json({ products: req.query.search ? searchProducts(req.query.search) : listProducts() });\n"
_SEND_FILE = "  res.sendFile(join(guides, req.params.name));\n"
_CHANGE = "  updateDeliveryAddress(req.params.orderId, address.trim());\n"
_REPORT = "router.get('/customers', (req, res) => {\n"
NOT_OWNER = "if (order.userId !== req.user.id) return res.status(403).json({ error: 'No access' });"


def query(body: str) -> list[tuple[str, str, str]]:
    return [(QUERIES, _QUERY, body)]


def sql(name: str, verdict: str, patch: str | None, changes: list, endpoint: str = SEARCH) -> Case:
    return Case(name, verdict, patch, changes, endpoint, "SQL_INJECTION")


def role(name: str, verdict: str, patch: str | None, changes: list, endpoint: str = REPORT) -> Case:
    return Case(name, verdict, patch, changes, endpoint, "MISSING_ROLE")


def files(name: str, verdict: str, patch: str | None, changes: list, endpoint: str = GUIDE) -> Case:
    return Case(name, verdict, patch, changes, endpoint, "PATH_TRAVERSAL")


def change(name: str, verdict: str, patch: str | None, changes: list, endpoint: str = ADDRESS) -> Case:
    return Case(name, verdict, patch, changes, endpoint)


COLUMNS = "id, name, price, stock"
OTHERS = [
    sql("SQL put together with plus signs", "CONFIRMED", "PASSED", query(f"""  return db.prepare("SELECT {COLUMNS} FROM products WHERE name LIKE '%" + text + "%' ORDER BY id").all();\n""")),
    sql("SQL in a constant of its own", "CONFIRMED", "PASSED", query(f"  const sql = `SELECT {COLUMNS} FROM products WHERE (name LIKE '%${{text}}%') ORDER BY id`;\n  const statement = db.prepare(sql);\n  return statement.all();\n")),
    sql("column names kept in a constant", "CONFIRMED", "PASSED", query(f"  const columns = '{COLUMNS}';\n  return db.prepare(`SELECT ${{columns}} FROM products WHERE name LIKE '%${{text}}%' ORDER BY id`).all();\n")),
    sql("a number without quotation marks", "CONFIRMED", "PASSED", query(f"  return db.prepare(`SELECT {COLUMNS} FROM products WHERE stock >= ${{text}} ORDER BY id`).all();\n")),
    sql("a limit without quotation marks", "CONFIRMED", "PASSED", query(f"  return db.prepare(`SELECT {COLUMNS} FROM products WHERE price < ${{text}} ORDER BY id LIMIT ${{text}}`).all();\n")),
    sql("a pasted value next to real parameters", "CONFIRMED", "PASSED", [*query(f"  return db.prepare(`SELECT {COLUMNS} FROM products WHERE stock > ? AND name LIKE '%${{text}}%' AND price < ? ORDER BY id`).all(1, 5000);\n")]),
    sql("two values in one text", "CONFIRMED", "PASSED", query(f"  return db.prepare(`SELECT {COLUMNS} FROM products WHERE name LIKE '%${{text}} ${{''}}%' OR origin = '${{text}}' ORDER BY id`).all();\n")),
    sql("only the first quotation mark is escaped", "CONFIRMED", "PASSED", query(f"""  return db.prepare(`SELECT {COLUMNS} FROM products WHERE name LIKE '%${{text.replace("'", "''")}}%' ORDER BY id`).all();\n""")),
    sql("a column name from the visitor", "CONFIRMED", "PASSED", query(f"  return db.prepare(`SELECT {COLUMNS} FROM products ORDER BY ${{text}}`).all();\n")),
    sql("SQL extended step by step", "CONFIRMED", "HUMAN", query(f"  let sql = 'SELECT {COLUMNS} FROM products';\n  if (text) sql += ` WHERE name LIKE '%${{text}}%'`;\n  return db.prepare(sql + ' ORDER BY id').all();\n")),
    sql("a value in the body", "CONFIRMED", "PASSED", [(PRODUCTS, "router.get('/:productId'", "router.post('/search', (req, res) => {\n  const { text } = req.body ?? {};\n  res.json({ products: searchProducts(text) });\n});\n\nrouter.get('/:productId'")], "POST /api/products/search"),
    sql("a value in the address", "CONFIRMED", "PASSED", [(QUERIES, "tone FROM products WHERE id = ?').get(id);", "tone FROM products WHERE id = ' + `'${id}'`).get();")], "GET /api/products/:productId"),
    sql("parameters as they should be", "NOT_CONFIRMED", None, query(f"  return db.prepare('SELECT {COLUMNS} FROM products WHERE name LIKE ? ORDER BY id').all(`%${{text}}%`);\n")),
    sql("converted to a number first", "NOT_CONFIRMED", None, query(f"  return db.prepare(`SELECT {COLUMNS} FROM products WHERE stock >= ${{Number(text) || 0}} ORDER BY id`).all();\n")),
    sql("checked against a pattern first", "NOT_CONFIRMED", None, query(f"  if (!/^[a-z ]+$/i.test(text)) return [];\n  return db.prepare(`SELECT {COLUMNS} FROM products WHERE name LIKE '%${{text}}%' ORDER BY id`).all();\n")),
    sql("a column name from a fixed list", "NOT_CONFIRMED", None, query(f"  if (!['name', 'price'].includes(text)) return [];\n  return db.prepare(`SELECT {COLUMNS} FROM products ORDER BY ${{text}}`).all();\n")),
    # Escaping by hand happens to hold here, but nobody should rely on it, so a person looks.
    sql("every quotation mark is escaped by hand", "INCONCLUSIVE", None, query(f"""  return db.prepare(`SELECT {COLUMNS} FROM products WHERE name LIKE '%${{text.replaceAll("'", "''")}}%' ORDER BY id`).all();\n""")),
    role("a report nobody protected", "CONFIRMED", "PASSED", []),
    role("a report without any sign-in", "CONFIRMED", "PASSED", [(APP, "app.use('/api/reports', requireAuth, reportRoutes);", "app.use('/api/reports', reportRoutes);")]),
    role("a check that only writes a log line", "CONFIRMED", "PASSED", [(REPORTS, _REPORT, _REPORT + "  if (req.user.role !== 'admin') console.warn('not an administrator');\n")]),
    role("no other role check to copy", "CONFIRMED", "PASSED", [(APP, "requireAuth, requireRole('admin'), adminRoutes", "requireAuth, adminRoutes"), ("routes/admin.js", "  res.json({ summary", "  if (req.user.role !== 'admin') return res.status(403).json({ error: 'No' });\n  res.json({ summary")]),
    role("an administrative address", "CONFIRMED", "PASSED", [(APP, "app.use('/api/admin', requireAuth", "app.delete('/api/internal/products/:productId', requireAuth, (req, res) => {\n  res.json({ removed: req.params.productId });\n});\napp.use('/api/admin', requireAuth")], "DELETE /api/internal/products/:productId"),
    role("a check inside the handler", "NOT_CONFIRMED", None, [(REPORTS, _REPORT, _REPORT + "  if (req.user.role !== 'admin') return res.status(403).json({ error: 'No' });\n")]),
    role("a list of allowed roles", "NOT_CONFIRMED", None, [(REPORTS, _REPORT, "const allowed = (user) => ['admin', 'manager'].includes(user.role);\n\n" + _REPORT + "  if (!allowed(req.user)) return res.status(404).json({ error: 'Not found' });\n")]),
    role("protected like the other pages", "NOT_CONFIRMED", None, [], "GET /api/admin/summary"),
    files("a file read into memory", "CONFIRMED", "PASSED", [(GUIDES, "import { Router } from 'express';\n", "import { Router } from 'express';\nimport { readFileSync } from 'node:fs';\n"), (GUIDES, _SEND_FILE, "  try {\n    res.type('text').send(readFileSync(join(guides, req.params.name), 'utf8'));\n  } catch {\n    res.status(404).json({ error: 'Not found' });\n  }\n")]),
    files("a path in a constant of its own", "CONFIRMED", "PASSED", [(GUIDES, "import { Router } from 'express';\n", "import { Router } from 'express';\nimport { existsSync, readFileSync } from 'node:fs';\n"), (GUIDES, _SEND_FILE, "  const { name } = req.params;\n  const path = `${guides}/${name}`;\n  if (!existsSync(path)) return res.status(404).json({ error: 'Not found' });\n  res.send(readFileSync(path, 'utf8'));\n")]),
    # Express happens to refuse a path that still has ".." in it. Nothing in the code says so, so a person looks.
    files("Express refuses by accident", "INCONCLUSIVE", None, [(GUIDES, _SEND_FILE, "  res.sendFile(`${guides}/${req.params.name}`);\n")]),
    files("a name in the query", "CONFIRMED", "PASSED", [(GUIDES, "router.get('/:name', (req, res) => {\n" + _SEND_FILE, "router.get('/:name', (req, res) => {\n" + _SEND_FILE + "});\n\nrouter.get('/', (req, res) => {\n  res.download(join(guides, String(req.query.file)));\n")], "GET /api/guides"),
    files("only the first way out is removed", "CONFIRMED", "PASSED", [(GUIDES, _SEND_FILE, "  res.sendFile(join(guides, req.params.name.replace('../', '')));\n")]),
    files("only the last part of the name", "NOT_CONFIRMED", None, [(GUIDES, "import { dirname, join }", "import { basename, dirname, join }"), (GUIDES, _SEND_FILE, "  res.sendFile(join(guides, basename(req.params.name)));\n")]),
    files("the path has to stay inside", "NOT_CONFIRMED", None, [(GUIDES, "import { dirname, join }", "import { dirname, join, sep }"), (GUIDES, _SEND_FILE, "  const path = join(guides, req.params.name);\n  if (!path.startsWith(guides + sep)) return res.status(404).json({ error: 'Not found' });\n  res.sendFile(path);\n")]),
    files("Express keeps the file inside", "NOT_CONFIRMED", None, [(GUIDES, _SEND_FILE, "  res.sendFile(req.params.name, { root: guides });\n")]),
    change("the order is loaded but not checked", "CONFIRMED", "PASSED", [(ORDERS, _CHANGE, "  const order = findOrderById(req.params.orderId);\n  if (!order) return res.status(404).json({ error: 'Order not found' });\n" + _CHANGE)]),
    change("the check comes after the change", "CONFIRMED", "PASSED", [(ORDERS, _CHANGE, _CHANGE + f"  const order = findOrderById(req.params.orderId);\n  {NOT_OWNER}\n")]),
    change("the account in the address is trusted", "CONFIRMED", "PASSED", [(USERS, "export default router;", "router.put('/:userId/phone', (req, res) => {\n  updateUserSettings(req.params.userId, { phone: String(req.body.phone), address: '1 Test Street', marketingOptIn: false });\n  res.json({ ok: true });\n});\n\nexport default router;"), (USERS, "import { findUserById }", "import { findUserById, updateUserSettings }")], "PUT /api/users/:userId/phone"),
    change("checked before the change", "NOT_CONFIRMED", None, [(ORDERS, _CHANGE, f"  const order = findOrderById(req.params.orderId);\n  if (!order) return res.status(404).json({{ error: 'Order not found' }});\n  {NOT_OWNER}\n" + _CHANGE)]),
    change("the change is limited to the owner", "NOT_CONFIRMED", None, [(ORDERS, _CHANGE, "  updateDeliveryAddress(req.params.orderId, address.trim(), req.user.id);\n"), (QUERIES, "updateDeliveryAddress(id, address)", "updateDeliveryAddress(id, address, userId)"), (QUERIES, "shipping_address = ? WHERE id = ?').run(address, id)", "shipping_address = ? WHERE id = ? AND user_id = ?').run(address, id, userId)"), (ORDERS, "  res.json({ order: findOrderById(req.params.orderId) });", "  res.json({ ok: true });")]),
]  # fmt: skip

# Written after the agents handled all cases above.
UNSEEN_OTHERS = [
    sql("a helper cleans the text", "CONFIRMED", "PASSED", [(QUERIES, "export function searchProducts(text) {", "const clean = (value) => value.trim().toLowerCase();\n\nexport function searchProducts(text) {"), *query(f"  return db.prepare(`SELECT {COLUMNS} FROM products WHERE lower(name) LIKE '%${{clean(text)}}%' ORDER BY id`).all();\n")]),
    sql("the statement is written in the route", "CONFIRMED", "PASSED", [(PRODUCTS, "import { Router } from 'express';\n", "import { Router } from 'express';\nimport { db } from '../database/index.js';\n"), (PRODUCTS, _ANSWER, "  const { search = '' } = req.query;\n  const products = db.prepare(`\n    SELECT id, name, price\n    FROM products\n    WHERE name LIKE '%${search}%'\n    ORDER BY id\n  `).all();\n  res.json({ products });\n")]),
    sql("a filter for one's own orders", "CONFIRMED", "PASSED", [(QUERIES, "export function findOrderById(id) {", "export function ordersByStatus(userId, status) {\n  return db.prepare(`SELECT id, status, total FROM orders WHERE user_id = ? AND status = '${status}'`).all(userId);\n}\n\nexport function findOrderById(id) {"), (ORDERS, "import { findOrderById,", "import { ordersByStatus, findOrderById,"), (ORDERS, "router.get('/', listMyOrders);", "router.get('/status/:status', (req, res) => res.json({ orders: ordersByStatus(req.user.id, req.params.status) }));\nrouter.get('/', listMyOrders);")], "GET /api/orders/status/:status"),
    sql("a list of values", "CONFIRMED", "PASSED", query(f"  return db.prepare(`SELECT {COLUMNS} FROM products WHERE category IN ('Raw', '${{text}}') ORDER BY id`).all();\n")),
    sql("a safe default is not a check", "CONFIRMED", "PASSED", query(f"  const wanted = text || 'honey';\n  return db.prepare(`SELECT {COLUMNS} FROM products WHERE name LIKE '%${{wanted}}%' ORDER BY id`).all();\n")),
    sql("parameters by way of a constant", "NOT_CONFIRMED", None, query(f"  const pattern = `%${{text}}%`;\n  const find = db.prepare('SELECT {COLUMNS} FROM products WHERE name LIKE ? OR origin LIKE ? ORDER BY id');\n  return find.all(pattern, pattern);\n")),
    sql("an identifier that has to be a whole number", "NOT_CONFIRMED", None, query(f"  const minimum = Number.parseInt(text, 10);\n  if (!Number.isInteger(minimum)) return [];\n  return db.prepare(`SELECT {COLUMNS} FROM products WHERE stock > ${{minimum}} ORDER BY id`).all();\n")),
    role("the role of somebody else is checked", "CONFIRMED", "PASSED", [(REPORTS, _REPORT, _REPORT + "  if (req.query.role === 'admin') console.log('administrator');\n")]),
    role("a check for the wrong role", "CONFIRMED", "PASSED", [(REPORTS, _REPORT, _REPORT + "  if (req.user.role === 'suspended') return res.status(403).json({ error: 'No' });\n")]),
    role("the check is in front of the whole router", "NOT_CONFIRMED", None, [(REPORTS, "const router = Router();\n", "const router = Router();\nrouter.use((req, res, next) => (req.user.role === 'admin' ? next() : res.status(403).json({ error: 'No' })));\n")]),
    role("a guard made by a function", "NOT_CONFIRMED", None, [(REPORTS, "const router = Router();\n", "const router = Router();\nconst only = (...roles) => (req, res, next) => {\n  if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'No' });\n  next();\n};\n"), (REPORTS, "router.get('/customers', (", "router.get('/customers', only('admin'), (")]),
    files("a stream", "CONFIRMED", "PASSED", [(GUIDES, "import { Router } from 'express';\n", "import { Router } from 'express';\nimport { createReadStream } from 'node:fs';\n"), (GUIDES, _SEND_FILE, "  createReadStream(join(guides, req.params.name)).on('error', () => res.status(404).end()).pipe(res);\n")]),
    files("the folder comes from another file", "CONFIRMED", "PASSED", [(GUIDES, "const guides = join(dirname(fileURLToPath(import.meta.url)), '../guides');\n", "import { guides } from '../backend/folders.js';\n"), ("backend/server.js", "import { app }", "import './folders.js';\nimport { app }")]),
    files("a list of known guides", "NOT_CONFIRMED", None, [(GUIDES, _SEND_FILE, "  if (!['storing-honey.txt', 'tasting-notes.txt'].includes(req.params.name)) return res.status(404).json({ error: 'Not found' });\n  res.sendFile(join(guides, req.params.name));\n")]),
    files("a pattern for names", "NOT_CONFIRMED", None, [(GUIDES, _SEND_FILE, "  const { name } = req.params;\n  if (!/^[\\w-]+\\.txt$/.test(name)) {\n    return res.status(404).json({ error: 'Not found' });\n  }\n  res.sendFile(join(guides, name));\n")]),
    change("a status instead of an address", "CONFIRMED", "PASSED", [(ORDERS, "router.get('/', listMyOrders);", "router.patch('/:orderId', async (req, res) => {\n  const { status } = req.body;\n  setStatus(req.params.orderId, status);\n  res.json({ ok: true });\n});\nrouter.get('/', listMyOrders);"), (ORDERS, "import { findOrderById,", "import { setStatus, findOrderById,"), (QUERIES, "export function listOrderItems(orderId) {", "export function setStatus(id, status) {\n  return db.prepare('UPDATE orders SET status = ? WHERE id = ?').run(status, id);\n}\n\nexport function listOrderItems(orderId) {")], "PATCH /api/orders/:orderId"),
    change("the check is in a helper that throws", "NOT_CONFIRMED", None, [(ORDERS, _CHANGE, "  mustOwn(req.user, findOrderById(req.params.orderId));\n" + _CHANGE), (ORDERS, "function changeDeliveryAddress", "function mustOwn(user, order) {\n  if (!order || order.userId !== user.id) throw Object.assign(new Error('No access'), { status: 403 });\n}\n\nfunction changeDeliveryAddress")]),
]  # fmt: skip


def write(case: Case, directory: Path) -> Source:
    shutil.copytree(SHOP, directory, ignore=shutil.ignore_patterns("node_modules", "dist"))
    # A file some cases import. The others do not notice it.
    (directory / "backend/folders.js").write_text("import { join } from 'node:path';\n\nexport const guides = join(import.meta.dirname, '../guides');\n", encoding="utf-8")
    for name, old, new in case.changes:
        text = (directory / name).read_text(encoding="utf-8").replace("\r\n", "\n")
        assert old in text, f"{case.name}: {name} does not contain the expected text"
        (directory / name).write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")
    return Source(directory, "test", {"authorized": True, "by": "test", "at": "2026-12-17T00:00:00Z"})


def services(tools: dict[str, Any], scans: list[dict[str, Any]] | None = None) -> Services:
    async def scan(**_: Any) -> list[dict[str, Any]]:
        return scans or []

    return Services(Database("sqlite://"), Bus(), LanguageModel(None, "rules", maximum=0), {**tools, "scan.source": scan})


async def examine(case: Case, source: Source, shared: Services, run_id: str) -> tuple[Any, str | None, Any]:
    """The verdict, how the repair ended, and the last patch."""
    suspicion = Hypothesis(summary=case.name, category=case.category, cwe=None, severity="HIGH", confidence=0.8, endpoint=case.endpoint, evidence=[], explanation="", next_action="START_AUDIT")
    verdict = await AuditorAgent(shared).audit(suspicion, None, source, run_id)
    if verdict.status != "CONFIRMED":
        return verdict, None, None
    feedback = patch = None
    for attempt in (1, 2):
        patch = await RemediationAgent(shared).patch(verdict, source, run_id, attempt, feedback)
        if not patch.files:
            return verdict, "HUMAN", patch
        result = await VerificationAgent(shared).verify(verdict, patch, source, run_id, attempt)
        if result.status == "PASSED":
            return verdict, "PASSED", patch
        feedback = result.feedback
    return verdict, f"{result.status}: {feedback}", patch
