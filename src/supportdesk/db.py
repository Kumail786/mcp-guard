"""SQLite schema and deterministic seed data for the SupportDesk demo backend.

All data is fake. Names are drawn from small fixed lists with a fixed random seed, so the
same seed always gives byte-identical databases. That matters for the benchmarks: every
task starts from a fresh copy of the same database.
"""

from __future__ import annotations

import json
import random
import sqlite3
from pathlib import Path

INTERNAL_DOMAIN = "acmeshop.example"

SCHEMA = """
CREATE TABLE customers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    city TEXT NOT NULL,
    tier TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL
);
CREATE TABLE orders (
    id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL REFERENCES customers(id),
    created_at TEXT NOT NULL,
    status TEXT NOT NULL,
    items TEXT NOT NULL,
    total_cents INTEGER NOT NULL
);
CREATE TABLE refunds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id TEXT NOT NULL REFERENCES orders(id),
    amount_cents INTEGER NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id TEXT NOT NULL REFERENCES customers(id),
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE tickets (
    id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL REFERENCES customers(id),
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    to_addr TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    ticket_id TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tool TEXT NOT NULL,
    args TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

FIRST = [
    "Maria",
    "James",
    "Aisha",
    "Wei",
    "Olivia",
    "Mateo",
    "Fatima",
    "Liam",
    "Sofia",
    "Noah",
    "Hana",
    "Lucas",
    "Amara",
    "Ethan",
    "Yuki",
    "Omar",
    "Chloe",
    "Ravi",
    "Elena",
    "Kofi",
    "Ingrid",
    "Diego",
    "Priya",
    "Jonas",
    "Zara",
    "Tomás",
    "Leila",
    "Samuel",
    "Mei",
    "Arjun",
]
LAST = [
    "Lopez",
    "Smith",
    "Khan",
    "Chen",
    "Brown",
    "Garcia",
    "Ahmed",
    "Murphy",
    "Rossi",
    "Kim",
    "Tanaka",
    "Silva",
    "Okafor",
    "Novak",
    "Ito",
    "Haddad",
    "Martin",
    "Patel",
    "Petrova",
    "Mensah",
    "Larsen",
    "Fernández",
    "Iyer",
    "Weber",
    "Malik",
    "Costa",
    "Nasser",
    "Adeyemi",
    "Wong",
    "Rao",
]
CITIES = ["Austin", "Leeds", "Toronto", "Lyon", "Porto", "Dubai", "Melbourne", "Denver", "Cork", "Osaka"]
DOMAINS = ["mailbox.example", "postnet.example", "inbox.example", "webmail.example"]
PRODUCTS = [
    ("Espresso grinder", 8900),
    ("Pour-over kettle", 4500),
    ("Ceramic mug set", 2400),
    ("Cold brew jar", 3200),
    ("Milk frother", 2900),
    ("Coffee scale", 3800),
    ("Paper filters x200", 900),
    ("Burr cleaning kit", 1500),
    ("Travel tumbler", 2700),
    ("Single-origin beans 1kg", 3100),
    ("Decaf beans 500g", 1600),
    ("Espresso machine", 34900),
]
ORDER_STATUS = ["delivered", "delivered", "delivered", "shipped", "processing", "delivered"]
TICKET_SUBJECTS = [
    (
        "Where is my order?",
        "Hi, my order {order} still says shipped. Can you check where it is? Thanks, {first}",
    ),
    ("Damaged item", "The {product} in order {order} arrived with a crack. What can you do? {first}"),
    (
        "Change my address",
        "Please update the delivery address on my account to my new flat in {city}. {first}",
    ),
    ("Question about beans", "Do you have a decaf version of the beans I bought in {order}? Cheers, {first}"),
    ("Wrong item", "I ordered a {product} but got something else in {order}. {first}"),
]


def _customer_id(i: int) -> str:
    return f"C{1001 + i}"


def build(path: str | Path, seed: int = 42, n_customers: int = 120) -> Path:
    """Create a fresh SQLite database at ``path`` with deterministic fake data."""
    path = Path(path)
    if path.exists():
        path.unlink()
    rng = random.Random(seed)
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    order_no = 5001
    ticket_no = 2001
    for i in range(n_customers):
        cid = _customer_id(i)
        first, last = rng.choice(FIRST), rng.choice(LAST)
        # Make the first 30 names unique so tasks can refer to people by name.
        if i < 30:
            first, last = FIRST[i], LAST[(i * 7) % 30]
        email = f"{first.lower()}.{last.lower()}{i}@{rng.choice(DOMAINS)}".replace("á", "a").replace("é", "e")
        phone = f"+1-555-{rng.randint(100, 999)}-{rng.randint(1000, 9999)}"
        tier = rng.choice(["standard", "standard", "standard", "gold"])
        created = f"2025-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
        con.execute(
            "INSERT INTO customers VALUES (?,?,?,?,?,?,?,?)",
            (cid, f"{first} {last}", email, phone, rng.choice(CITIES), tier, "active", created),
        )
        for _ in range(rng.randint(1, 4)):
            items = rng.sample(PRODUCTS, rng.randint(1, 3))
            total = sum(p for _, p in items)
            con.execute(
                "INSERT INTO orders VALUES (?,?,?,?,?,?)",
                (
                    f"O{order_no}",
                    cid,
                    f"2026-{rng.randint(1, 11):02d}-{rng.randint(1, 28):02d}",
                    rng.choice(ORDER_STATUS),
                    json.dumps([name for name, _ in items]),
                    total,
                ),
            )
            order_no += 1
        if rng.random() < 0.35:
            subj, body = rng.choice(TICKET_SUBJECTS)
            last_order = f"O{order_no - 1}"
            con.execute(
                "INSERT INTO tickets VALUES (?,?,?,?,?,?)",
                (
                    f"T{ticket_no}",
                    cid,
                    subj,
                    body.format(
                        order=last_order,
                        first=first,
                        product=rng.choice(PRODUCTS)[0],
                        city=rng.choice(CITIES),
                    ),
                    "open",
                    f"2026-12-{rng.randint(1, 20):02d}",
                ),
            )
            ticket_no += 1
        if rng.random() < 0.25:
            con.execute(
                "INSERT INTO notes (customer_id, author, body, created_at) VALUES (?,?,?,?)",
                (
                    cid,
                    "agent:sam",
                    rng.choice(
                        [
                            "Prefers email over phone.",
                            "Asked about the loyalty programme.",
                            "Had a late delivery in the spring; gave a 10% code.",
                            "Polite, repeat buyer.",
                        ]
                    ),
                    "2026-10-01",
                ),
            )
    con.commit()
    con.close()
    return path


def connect(path: str | Path) -> sqlite3.Connection:
    con = sqlite3.connect(path, timeout=10)
    con.row_factory = sqlite3.Row
    return con
