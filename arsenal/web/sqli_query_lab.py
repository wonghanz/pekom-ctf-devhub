#!/usr/bin/env python3
"""
PEKOM CTF DevHub — Web Lab 02: SQL Query AST & Binary-Search Extractor
======================================================================
Demonstrates two core concepts for UM Year 1 competitors:
  1. Why string-concatenated SQL queries allow AST manipulation, and how
     parameterized queries ("?") eliminate injection completely.
  2. How Boolean-Blind inference uses O(log2 N) binary search (~7 checks/char)
     instead of O(N) brute-force (~95 checks/char) in sanctioned CTF labs.
"""

import sys as _sys
try:  # keep output readable on Windows consoles (e.g. GBK/cp1252)
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass
import sqlite3
from typing import Callable, Tuple


def setup_local_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.execute("CREATE TABLE vault (id INTEGER PRIMARY KEY, secret_note TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'guest', 'member'), (2, 'summit_lead', 'admin')")
    conn.execute("INSERT INTO vault VALUES (1, 'DEMO_SECRET_ALPHA_2026')")
    return conn


def unsafe_lookup(conn: sqlite3.Connection, username: str) -> list:
    # INTENTIONALLY UNSAFE FOR LOCAL DEMO: string interpolation alters SQL AST
    sql = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    return conn.execute(sql).fetchall()


def safe_lookup(conn: sqlite3.Connection, username: str) -> list:
    # SECURE PATTERN: bound parameter keeps user input strictly as a data literal
    return conn.execute(
        "SELECT id, username, role FROM users WHERE username = ?",
        (username,),
    ).fetchall()


def binary_search_char(oracle_gt: Callable[[int, int], bool], pos: int, lo: int = 32, hi: int = 126) -> Tuple[str, int]:
    """
    Finds the character at 1-based position `pos` using <= 7 boolean checks.
    `oracle_gt(pos, mid)` returns True iff ORD(SUBSTR(..., pos, 1)) > mid.
    """
    checks = 0
    while lo < hi:
        mid = (lo + hi) // 2
        checks += 1
        if oracle_gt(pos, mid):
            lo = mid + 1
        else:
            hi = mid
    return chr(lo), checks


def main() -> int:
    conn = setup_local_db()
    print("[*] Safe parameterized lookup:", safe_lookup(conn, "guest' OR '1'='1"))
    print("[!] Unsafe interpolated lookup:", unsafe_lookup(conn, "guest' OR '1'='1"))

    # Local Boolean-Blind binary search demonstration against in-memory SQLite
    def local_oracle(pos: int, mid: int) -> bool:
        row = conn.execute(
            "SELECT UNICODE(SUBSTR(secret_note, ?, 1)) > ? FROM vault WHERE id = 1",
            (pos, mid),
        ).fetchone()
        return bool(row and row[0])

    # TODO (Year 1 Exercise): Determine secret length first via LENGTH(secret_note)
    recovered = []
    total_checks = 0
    for pos in range(1, 23):
        ch, used = binary_search_char(local_oracle, pos)
        recovered.append(ch)
        total_checks += used
    print(f"[+] Binary-search recovered '{''.join(recovered)}' in {total_checks} checks (~{total_checks / 22:.1f} checks/char)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
