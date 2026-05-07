from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from utils import get_db_path, utc_now_iso


SCHEMA_VERSION = 1


@dataclass
class VaultEntryRow:
    """Represents a row from the vault table (encrypted fields remain encrypted strings)."""

    id: int
    website: str
    username: str
    password_nonce: str
    password_ciphertext: str
    category: str
    notes: str
    created_at: str
    last_modified: str
    usage_count: int
    password_fingerprint: str


class Database:
    """SQLite database wrapper for the password manager."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        """Initialize database and ensure schema exists."""
        self.db_path = db_path or get_db_path()
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.execute("PRAGMA journal_mode = WAL;")
        self._ensure_schema()

    def close(self) -> None:
        """Close the database connection."""
        try:
            self._conn.close()
        except Exception:
            pass

    def _ensure_schema(self) -> None:
        """Create tables if missing and apply minimal migrations."""
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS app_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vault (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                website TEXT NOT NULL,
                username TEXT NOT NULL,
                password_nonce TEXT NOT NULL,
                password_ciphertext TEXT NOT NULL,
                category TEXT NOT NULL,
                notes TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_modified TEXT NOT NULL,
                usage_count INTEGER NOT NULL DEFAULT 0,
                password_fingerprint TEXT NOT NULL DEFAULT ''
            );
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vault_website ON vault(website);"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vault_category ON vault(category);"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vault_fingerprint ON vault(password_fingerprint);"
        )
        self._set_config_if_missing("schema_version", str(SCHEMA_VERSION))
        self._conn.commit()

    def _set_config_if_missing(self, key: str, value: str) -> None:
        """Set a config value only if the key doesn't exist."""
        cur = self._conn.execute("SELECT value FROM app_config WHERE key = ?;", (key,))
        if cur.fetchone() is None:
            self._conn.execute("INSERT INTO app_config(key, value) VALUES(?, ?);", (key, value))

    def set_config(self, key: str, value: str) -> None:
        """Upsert a config value."""
        self._conn.execute(
            """
            INSERT INTO app_config(key, value) VALUES(?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
            """,
            (key, value),
        )
        self._conn.commit()

    def get_config(self, key: str) -> Optional[str]:
        """Get a config value, or None if missing."""
        cur = self._conn.execute("SELECT value FROM app_config WHERE key = ?;", (key,))
        row = cur.fetchone()
        return None if row is None else str(row["value"])

    def is_initialized(self) -> bool:
        """Return True if a master password has been set up."""
        return self.get_config("master_salt_b64") is not None and self.get_config("master_verifier") is not None

    def add_entry(
        self,
        website: str,
        username: str,
        password_nonce: str,
        password_ciphertext: str,
        category: str,
        notes: str,
        password_fingerprint: str,
    ) -> int:
        """Insert a new vault entry and return its ID."""
        now = utc_now_iso()
        cur = self._conn.execute(
            """
            INSERT INTO vault(
                website, username, password_nonce, password_ciphertext,
                category, notes, created_at, last_modified, usage_count, password_fingerprint
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, 0, ?);
            """,
            (website, username, password_nonce, password_ciphertext, category, notes, now, now, password_fingerprint),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    def update_entry(
        self,
        entry_id: int,
        website: str,
        username: str,
        password_nonce: str,
        password_ciphertext: str,
        category: str,
        notes: str,
        password_fingerprint: str,
    ) -> None:
        """Update a vault entry by ID."""
        now = utc_now_iso()
        self._conn.execute(
            """
            UPDATE vault
               SET website = ?,
                   username = ?,
                   password_nonce = ?,
                   password_ciphertext = ?,
                   category = ?,
                   notes = ?,
                   last_modified = ?,
                   password_fingerprint = ?
             WHERE id = ?;
            """,
            (website, username, password_nonce, password_ciphertext, category, notes, now, password_fingerprint, entry_id),
        )
        self._conn.commit()

    def delete_entry(self, entry_id: int) -> None:
        """Delete a vault entry by ID."""
        self._conn.execute("DELETE FROM vault WHERE id = ?;", (entry_id,))
        self._conn.commit()

    def increment_usage(self, entry_id: int) -> None:
        """Increment usage_count for a vault entry."""
        self._conn.execute("UPDATE vault SET usage_count = usage_count + 1 WHERE id = ?;", (entry_id,))
        self._conn.commit()

    def list_entries(
        self,
        search: str = "",
        category: str = "All",
    ) -> List[VaultEntryRow]:
        """List vault entries with optional search and category filter."""
        where = []
        params: List[Any] = []
        if search.strip():
            where.append("(website LIKE ? OR username LIKE ? OR notes LIKE ?)")
            s = f"%{search.strip()}%"
            params.extend([s, s, s])
        if category and category != "All":
            where.append("category = ?")
            params.append(category)

        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        cur = self._conn.execute(
            f"""
            SELECT id, website, username, password_nonce, password_ciphertext,
                   category, notes, created_at, last_modified, usage_count, password_fingerprint
              FROM vault
              {where_sql}
             ORDER BY last_modified DESC;
            """,
            tuple(params),
        )
        rows = []
        for r in cur.fetchall():
            rows.append(
                VaultEntryRow(
                    id=int(r["id"]),
                    website=str(r["website"]),
                    username=str(r["username"]),
                    password_nonce=str(r["password_nonce"]),
                    password_ciphertext=str(r["password_ciphertext"]),
                    category=str(r["category"]),
                    notes=str(r["notes"]),
                    created_at=str(r["created_at"]),
                    last_modified=str(r["last_modified"]),
                    usage_count=int(r["usage_count"]),
                    password_fingerprint=str(r["password_fingerprint"]),
                )
            )
        return rows

    def list_categories(self) -> List[str]:
        """Return a sorted list of distinct categories."""
        cur = self._conn.execute("SELECT DISTINCT category FROM vault ORDER BY category ASC;")
        cats = [str(r["category"]) for r in cur.fetchall() if str(r["category"]).strip()]
        return cats

    def stats(self) -> Dict[str, Any]:
        """Compute dashboard stats."""
        total = self._conn.execute("SELECT COUNT(*) AS c FROM vault;").fetchone()["c"]
        unique_sites = self._conn.execute("SELECT COUNT(DISTINCT website) AS c FROM vault;").fetchone()["c"]
        total_usage = self._conn.execute("SELECT COALESCE(SUM(usage_count), 0) AS s FROM vault;").fetchone()["s"]
        weak = self._conn.execute(
            """
            SELECT COUNT(*) AS c
              FROM vault
             WHERE (LENGTH(password_ciphertext) < 40); -- heuristic (encrypted length tends to be larger)
            """
        ).fetchone()["c"]
        top = self._conn.execute(
            """
            SELECT website, username, usage_count
              FROM vault
             ORDER BY usage_count DESC, last_modified DESC
             LIMIT 5;
            """
        ).fetchall()
        top_list = [(str(r["website"]), str(r["username"]), int(r["usage_count"])) for r in top]
        return {
            "total_entries": int(total),
            "unique_sites": int(unique_sites),
            "total_usage": int(total_usage),
            "weak_heuristic": int(weak),
            "top_used": top_list,
        }

    def find_duplicate_fingerprints(self) -> List[Tuple[str, int]]:
        """Return list of (fingerprint, count) for duplicates (count > 1)."""
        cur = self._conn.execute(
            """
            SELECT password_fingerprint AS fp, COUNT(*) AS c
              FROM vault
             WHERE password_fingerprint <> ''
             GROUP BY password_fingerprint
            HAVING COUNT(*) > 1
             ORDER BY c DESC;
            """
        )
        return [(str(r["fp"]), int(r["c"])) for r in cur.fetchall()]

