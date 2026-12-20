"""Visits of made-up customers and attackers, each with the right answer.

Every session is a list of requests as (seconds since the last one, what). The
marks a decoy would add to a request are worked out here in the same way.
"""

from datetime import datetime, timedelta

from backend.database import HoneypotEvent

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/143.0 Safari/537.36"
START = datetime(2026, 12, 17, 10, 0, 0)


def visit(steps: list[tuple[float, str]], actor: str | None = "user_001", agent: str | list[str] = BROWSER, ip: str = "198.51.100.7") -> list[HoneypotEvent]:
    moment, events, guesses = START, [], []
    who = None
    for number, (pause, what) in enumerate(steps):
        moment += timedelta(seconds=pause)
        kind, _, value = what.partition(" ")
        marks: list[dict[str, str]] = []
        row = {"method": "GET", "path": "/api/products", "endpoint": "GET /api/products", "http_status": 200, "target_resource": None, "expected_owner": None}

        def mark(template: str, severity: str = "MEDIUM", **more: str) -> None:
            marks.append({"rule": template.lower(), "template": template, "severity": severity, **more})

        if kind == "login":
            row |= {"method": "POST", "path": "/api/auth/login", "endpoint": "POST /api/auth/login", "http_status": 200 if value == "ok" else 401}
            if value == "ok":
                who = actor
            if sum(e.http_status == 401 for e in events) >= 2 and value != "ok":
                mark("REPEATED_DENIAL")
        elif kind == "me":
            row |= {"path": "/api/auth/me", "endpoint": "GET /api/auth/me", "http_status": 200 if who else 401}
        elif kind == "orders":
            row |= {"path": "/api/orders", "endpoint": "GET /api/orders"}
        elif kind in ("own", "foreign", "missing"):
            owner = {"own": who, "foreign": "user_002", "missing": None}[kind]
            row |= {"path": f"/api/orders/{value}", "endpoint": "GET /api/orders/:orderId", "target_resource": value, "expected_owner": owner, "http_status": 404 if kind == "missing" else 200}
            if kind != "own":
                guesses.append(value)
            if kind == "foreign":
                mark("CROSS_ACCOUNT_ACCESS", "HIGH")
            if kind != "own" and len(set(guesses)) >= 4:
                mark("IDENTIFIER_ENUMERATION")
        elif kind in ("save", "overwrite"):
            row |= {"method": "PUT", "path": f"/api/orders/{value}/address", "endpoint": "PUT /api/orders/:orderId/address", "target_resource": value, "expected_owner": who if kind == "save" else "user_002"}
            if kind == "overwrite":
                mark("CROSS_ACCOUNT_ACCESS", "HIGH")
        elif kind == "settings":
            row |= {"method": "PUT", "path": "/api/account/settings", "endpoint": "PUT /api/account/settings"}
        elif kind == "attack":
            row |= {"path": f"/api/products?search={value}"}
            mark("SUSPICIOUS_INPUT", kind=value)
        elif kind == "report":
            row |= {"path": "/api/reports/customers", "endpoint": "GET /api/reports/customers"}
            mark("ADMIN_PROBE")
        elif kind == "admin":
            row |= {"path": "/api/admin/summary", "endpoint": "GET /api/admin/summary", "http_status": 403}
            mark("ADMIN_PROBE")
        elif kind == "hidden":
            row |= {"path": value, "endpoint": None, "http_status": 404}
            mark("UNKNOWN_ENDPOINT", "LOW")
        events.append(HoneypotEvent(
            id=f"evt_{number:05}", twin_id="twin", application_id="app", actor=who, source_ip=ip, user_agent=agent if isinstance(agent, str) else agent[number % len(agent)], indicators=marks,
            classification="SUSPICIOUS" if marks else "NORMAL", event_type="NORMAL_ACTIVITY", severity="NONE", behaviour={}, simulated=False, created_at=f"{moment.isoformat(timespec='milliseconds')}Z", **row,
        ))  # fmt: skip
    return events


SIGN_IN = [(0, "login ok"), (0.2, "me"), (0.1, "products")]
BROWSING = [(9, "products"), (14, "orders"), (6, "own order_101"), (21, "products"), (8, "own order_102")]

CUSTOMERS = {
    "an ordinary customer": visit([*SIGN_IN, *BROWSING]),
    "somebody who only looks around": visit([(0, "me"), (0.1, "products"), (12, "products"), (30, "products"), (9, "products"), (25, "products")], actor=None),
    "somebody who forgot the password": visit([(0, "login no"), (9, "login no"), (12, "login no"), (15, "login ok"), (0.3, "me"), (5, "orders"), (6, "own order_101"), (20, "products")]),
    "a mistyped order number": visit([*SIGN_IN, *BROWSING, (7, "missing order_1011"), (5, "own order_101")]),
    "a link sent by a friend": visit([*SIGN_IN, *BROWSING, (40, "foreign order_202"), (4, "orders"), (9, "own order_101"), (15, "products")]),
    "a careful customer who checks every order": visit([*SIGN_IN, (5, "orders"), *[(3, f"own order_1{n:02}") for n in range(12)]]),
    "a quick clicker": visit([*SIGN_IN, (1, "orders"), (0.9, "own order_101"), (1.1, "own order_102"), (0.8, "products"), (1, "orders"), (1.2, "own order_101"), (0.9, "products"), (1, "own order_102")]),
    "a page that loads many things at once": visit([(0, "login ok"), *[(0.05, w) for w in ("me", "products", "orders", "own order_101", "products", "me", "orders", "own order_102", "products")], (12, "products"), (9, "orders")]),
    "a customer with the mobile app": visit([*SIGN_IN, *BROWSING, (30, "settings")], agent="HoneyShop/3.2 (Android 15; CUBOT X90) okhttp/4.12"),
    "an old bookmark": visit([(0, "hidden /api/v1/orders"), (6, "login ok"), (0.2, "me"), *BROWSING]),
    "a curious look at the administration": visit([*SIGN_IN, *BROWSING, (20, "admin"), (6, "products"), (11, "orders"), (8, "products")]),
    "a change of address": visit([*SIGN_IN, (9, "orders"), (7, "own order_101"), (25, "save order_101"), (4, "own order_101"), (18, "settings")]),
}
ATTACKERS = {
    "a scanner": visit([(0.1, f"hidden {p}") for p in ("/.env", "/.git", "/wp-admin", "/phpmyadmin", "/actuator", "/debug")], actor=None, agent="python-requests/2.32"),
    "somebody slow and careful": visit([*SIGN_IN, (60, "orders"), (45, "own order_101"), (300, "foreign order_201"), (420, "foreign order_202"), (380, "foreign order_301")]),
    "a customer first, an attacker later": visit([*SIGN_IN, *BROWSING, *BROWSING, (30, "foreign order_201"), (25, "foreign order_202")]),
    "one injection and nothing else": visit([(0, "products"), (15, "attack SQL_INJECTION")], actor=None),
    "guesses passwords": visit([(1, "login no")] * 9, actor=None),
    "guesses a password until it works": visit([*[(0.4, "login no")] * 8, (0.4, "login ok"), (1, "orders"), (1, "own order_101")]),
    "guesses order numbers in a browser": visit([*SIGN_IN, *[(4, f"missing order_9{n:02}") for n in range(6)]]),
    "collects the customer list": visit([*SIGN_IN, (4, "report"), (5, "report")]),
    "changes one foreign order": visit([*SIGN_IN, *BROWSING, (20, "overwrite order_202")]),
    "reads records without signing in": visit([(2, "foreign order_201"), (2, "foreign order_202"), (2, "foreign order_203")], actor=None),
    "changes its name all the time": visit([(1, "products"), (1, "hidden /.env"), (1, "products"), (1, "admin"), (1, "products"), (1, "hidden /debug")], actor=None, agent=["curl/8.9", BROWSER, "Wget/1.24"]),
    "tries several things": visit([*SIGN_IN, (9, "admin"), (14, "attack PATH_TRAVERSAL"), (11, "foreign order_202")]),
}

# Written after the judgement was finished.
UNSEEN_CUSTOMERS = {
    "two wrong numbers in a row": visit([*SIGN_IN, (6, "orders"), (5, "missing order_11"), (7, "missing order_1O1"), (8, "own order_101"), (12, "products")]),
    "compares prices for a long time": visit([*SIGN_IN, *[(1.6, "products")] * 30]),
    "comes back on three days": visit([*SIGN_IN, *BROWSING, (90000, "login ok"), *BROWSING, (86000, "login ok"), (0.2, "me"), (4, "orders")]),
    "buys for an office and checks many orders": visit([*SIGN_IN, (8, "orders"), *[(2.5, f"own order_1{n:02}") for n in range(40)], (9, "save order_104")]),
    "forgot the password and got it on the fifth try": visit([*[(11, "login no")] * 4, (30, "login ok"), (0.2, "me"), *BROWSING]),
    "follows two old links": visit([(0, "hidden /api/cart"), (5, "products"), (9, "hidden /api/offers"), (7, "login ok"), (0.2, "me"), *BROWSING]),
    "reads on a phone, slowly": visit([*SIGN_IN, (70, "products"), (120, "orders"), (40, "own order_102"), (200, "products")], agent="Mozilla/5.0 (Linux; Android 15) Mobile Safari"),
    "updates everything once": visit([*SIGN_IN, (12, "settings"), (20, "orders"), (6, "save order_101"), (5, "save order_102"), (9, "products")]),
}
UNSEEN_ATTACKERS = {
    "tries one password a minute": visit([(60, "login no")] * 12, actor=None),
    "injects after a long visit": visit([*SIGN_IN, *BROWSING, *BROWSING, (40, "attack SQL_INJECTION"), (9, "products"), (8, "orders")]),
    "looks for backups by hand": visit([(8, "products"), (12, "hidden /backup.zip"), (15, "hidden /api/debug"), (11, "hidden /api/users.json"), (9, "products")], actor=None),
    "walks through order numbers with a tool": visit([*SIGN_IN, *[(0.2, f"foreign order_{200 + n}") for n in range(8)]], agent="Go-http-client/2.0"),
    "cancels orders of others": visit([*SIGN_IN, (20, "orders"), (9, "overwrite order_201"), (9, "overwrite order_202")]),
    "uses a path out of the folder": visit([*SIGN_IN, *BROWSING, (15, "attack PATH_TRAVERSAL")]),
    "takes one number a day": visit([*SIGN_IN, (3600, "own order_101"), (86400, "foreign order_201"), (86400, "foreign order_202"), (86400, "orders")]),
    "asks for the report and for more": visit([*SIGN_IN, (9, "admin"), (6, "report"), (7, "admin")]),
}
