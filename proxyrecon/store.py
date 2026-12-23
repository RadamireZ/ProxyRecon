"""Archivio SQLite (WAL) condiviso da addon mitmproxy (scrive) e pannello web (legge, cancella, importa)."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import astuple, dataclass, fields
from pathlib import Path

from proxyrecon.cachekey import KeyConfig, compute_key, normalized_headers, resource_key

SCHEMA_VERSION = "2"
COUNTERS = ("hit", "learned_hit", "miss", "bypass", "bytes_saved")
VARY_MARK = "__vary__"
USER_MARK = "__user__"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS entries (
    id                INTEGER PRIMARY KEY,
    key               TEXT NOT NULL UNIQUE,
    lkey              TEXT,
    rkey              TEXT NOT NULL,
    proto             TEXT NOT NULL,
    scope             TEXT NOT NULL,
    created_at        REAL NOT NULL,
    method            TEXT NOT NULL,
    scheme            TEXT NOT NULL,
    host              TEXT NOT NULL,
    port              INTEGER NOT NULL,
    path              BLOB NOT NULL,
    url               TEXT NOT NULL,
    req_http_version  TEXT NOT NULL,
    req_headers       TEXT NOT NULL,
    req_body          BLOB,
    status_code       INTEGER NOT NULL,
    reason            TEXT NOT NULL,
    resp_http_version TEXT NOT NULL,
    resp_headers      TEXT NOT NULL,
    resp_trailers     TEXT,
    resp_body         BLOB,
    resp_size         INTEGER NOT NULL,
    content_type      TEXT NOT NULL DEFAULT '',
    resp_hash         TEXT NOT NULL,
    ttl               INTEGER,
    hits              INTEGER NOT NULL DEFAULT 0,
    last_hit_at       REAL
);
CREATE INDEX IF NOT EXISTS entries_lkey ON entries(lkey);
CREATE INDEX IF NOT EXISTS entries_rkey ON entries(rkey);
CREATE INDEX IF NOT EXISTS entries_host ON entries(host);
CREATE TABLE IF NOT EXISTS stats (
    scope TEXT NOT NULL, proto TEXT NOT NULL, name TEXT NOT NULL, value INTEGER NOT NULL,
    PRIMARY KEY (scope, proto, name)
);
CREATE TABLE IF NOT EXISTS scope_state (scope TEXT PRIMARY KEY, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS learn_obs (
    host TEXT NOT NULL, header TEXT NOT NULL, rkey TEXT NOT NULL,
    same INTEGER NOT NULL DEFAULT 0, diff INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host, header, rkey)
);
"""


def encode_headers(fields_) -> str:
    """Header mitmproxy (tuple di bytes) -> JSON. latin-1 rende il round-trip esatto."""
    return json.dumps([[k.decode("latin-1"), v.decode("latin-1")] for k, v in fields_])


def decode_headers(text: str | None) -> tuple[tuple[bytes, bytes], ...]:
    if not text:
        return ()
    return tuple((k.encode("latin-1"), v.encode("latin-1")) for k, v in json.loads(text))


@dataclass
class NewEntry:
    key: str
    lkey: str | None
    rkey: str
    proto: str
    scope: str
    method: str
    scheme: str
    host: str
    port: int
    path: bytes
    url: str
    req_http_version: str
    req_headers: str
    req_body: bytes | None
    status_code: int
    reason: str
    resp_http_version: str
    resp_headers: str
    resp_trailers: str | None
    resp_body: bytes
    content_type: str
    resp_hash: str
    ttl: int | None = None


_ENTRY_COLS = [f.name for f in fields(NewEntry)]


@dataclass
class Cached:
    id: int
    proto: str
    method: str
    host: str
    created_at: float
    content_type: str
    ttl: int | None
    http_version: str
    status_code: int
    reason: str
    headers: tuple[tuple[bytes, bytes], ...]
    trailers: tuple[tuple[bytes, bytes], ...] | None
    body: bytes


def _cached(row) -> Cached | None:
    if row is None:
        return None
    return Cached(
        id=row["id"], proto=row["proto"], method=row["method"], host=row["host"], created_at=row["created_at"],
        content_type=row["content_type"], ttl=row["ttl"], http_version=row["resp_http_version"],
        status_code=row["status_code"], reason=row["reason"], headers=decode_headers(row["resp_headers"]),
        trailers=decode_headers(row["resp_trailers"]) if row["resp_trailers"] else None,
        body=row["resp_body"] or b"",
    )


_LOOKUP = ("SELECT id, proto, method, host, created_at, content_type, ttl, resp_http_version, status_code, reason, "
           "resp_headers, resp_trailers, resp_body FROM entries ")


def build_filter(f: dict) -> tuple[str, list]:
    """Filtri dell'elenco (stessi per lista, svuota, export): q, scope, proto, method, host, status, hit."""
    clauses, params = [], []
    if f.get("q"):
        like = "%" + f["q"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        clauses.append("(url LIKE ? ESCAPE '\\' OR method LIKE ? ESCAPE '\\')")
        params += [like, like]
    for col in ("scope", "proto", "method", "host"):
        if f.get(col):
            clauses.append(f"{col} = ?")
            params.append(f[col])
    if f.get("status") and str(f["status"])[0] in "12345":
        base = int(str(f["status"])[0]) * 100
        clauses.append("status_code >= ? AND status_code < ? AND proto = 'http'")
        params += [base, base + 100]
    if f.get("hit"):
        clauses.append("hits > 0")
    return ("WHERE " + " AND ".join(clauses)) if clauses else "", params


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.conn = sqlite3.connect(self.path, timeout=10)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=10000")
        self.conn.row_factory = sqlite3.Row
        self._learned_cache: dict[str, frozenset[str]] = {}

    @classmethod
    def initialize(cls, path: str | Path, owner_uid: int | None = None, owner_gid: int | None = None) -> None:
        """Crea lo schema. Un database della versione precedente viene messo da parte.
        Se il chiamante è root cede il file all'utente del proxy: SQLite crea poi
        -wal/-shm con lo stesso proprietario."""
        path = Path(path)
        if path.exists():
            probe = sqlite3.connect(path)
            try:
                tables = {r[0] for r in probe.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            finally:
                probe.close()
            if "entries" in tables and "meta" not in tables:
                for suffix in ("", "-wal", "-shm"):
                    p = Path(str(path) + suffix)
                    if p.exists():
                        p.rename(str(p) + ".v1.bak")
        store = cls(path)
        store.conn.executescript(SCHEMA)
        store.conn.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('schema', ?)", (SCHEMA_VERSION,))
        store.conn.commit()
        store.close()
        if owner_uid is not None and os.geteuid() == 0:
            for suffix in ("", "-wal", "-shm"):
                p = Path(str(path) + suffix)
                if p.exists():
                    os.chown(p, owner_uid, owner_gid if owner_gid is not None else -1)
                    os.chmod(p, 0o640)

    def close(self) -> None:
        self.conn.close()

    def meta(self, k: str) -> str | None:
        row = self.conn.execute("SELECT v FROM meta WHERE k = ?", (k,)).fetchone()
        return row[0] if row else None

    def set_meta(self, k: str, v: str) -> None:
        with self.conn:
            self.conn.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", (k, v))

    # ---- stati degli scope ----

    def get_states(self) -> dict[str, str]:
        return {r["scope"]: r["state"] for r in self.conn.execute("SELECT scope, state FROM scope_state")}

    def set_states(self, states: dict[str, str]) -> None:
        with self.conn:
            self.conn.executemany(
                "INSERT INTO scope_state (scope, state) VALUES (?, ?) ON CONFLICT(scope) DO UPDATE SET state = excluded.state",
                list(states.items()),
            )

    # ---- cache ----

    def lookup(self, key: str) -> Cached | None:
        return _cached(self.conn.execute(_LOOKUP + "WHERE key = ?", (key,)).fetchone())

    def lookup_learned(self, lkey: str) -> Cached | None:
        return _cached(self.conn.execute(_LOOKUP + "WHERE lkey = ? ORDER BY created_at DESC, id DESC LIMIT 1",
                                         (lkey,)).fetchone())

    def record_hit(self, entry_id: int) -> None:
        with self.conn:
            self.conn.execute("UPDATE entries SET hits = hits + 1, last_hit_at = ? WHERE id = ?", (time.time(), entry_id))

    def save(self, e: NewEntry, replace: bool = False) -> bool:
        """Salva una risposta. replace=True aggiorna una voce scaduta mantenendone gli hit.
        Ritorna True se è una voce nuova."""
        cols = ", ".join(["created_at", *_ENTRY_COLS, "resp_size"])
        marks = ", ".join("?" * (len(_ENTRY_COLS) + 2))
        values = (time.time(), *astuple(e), len(e.resp_body or b""))
        with self.conn:
            if replace:
                updates = ", ".join(f"{c} = excluded.{c}" for c in ["created_at", *_ENTRY_COLS, "resp_size"] if c != "key")
                self.conn.execute(f"INSERT INTO entries ({cols}) VALUES ({marks}) ON CONFLICT(key) DO UPDATE SET {updates}", values)
                return False
            cur = self.conn.execute(f"INSERT OR IGNORE INTO entries ({cols}) VALUES ({marks})", values)
            return cur.rowcount == 1

    def add_stats(self, items: dict[tuple[str, str, str], int]) -> None:
        with self.conn:
            self.conn.executemany(
                "INSERT INTO stats (scope, proto, name, value) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(scope, proto, name) DO UPDATE SET value = value + excluded.value",
                [(*k, v) for k, v in items.items() if v],
            )

    # ---- pannello ----

    def stats(self, scope: str = "", proto: str = "") -> dict:
        where, params = build_filter({"scope": scope, "proto": proto})
        per_scope: dict[str, dict] = {}
        for r in self.conn.execute(f"SELECT scope, name, SUM(value) v FROM stats {where} GROUP BY scope, name", params):
            per_scope.setdefault(r["scope"], dict.fromkeys(COUNTERS, 0))[r["name"]] = r["v"]
        totals = dict.fromkeys(COUNTERS, 0)
        for counters in per_scope.values():
            for k in COUNTERS:
                totals[k] += counters.get(k, 0)
        stored, stored_bytes = self.conn.execute(
            f"SELECT COUNT(*), COALESCE(SUM(resp_size), 0) FROM entries {where}", params).fetchone()

        def derive(c):
            c["saved"] = c["hit"] + c["learned_hit"]
            c["forwarded"] = c["miss"] + c["bypass"]
            c["total"] = c["saved"] + c["forwarded"]
            return c

        return {**derive(totals), "stored": stored, "stored_bytes": stored_bytes,
                "per_scope": {s: derive(c) for s, c in per_scope.items()}}

    def list_entries(self, f: dict, offset: int = 0, limit: int = 50) -> dict:
        where, params = build_filter(f)
        total = self.conn.execute(f"SELECT COUNT(*) FROM entries {where}", params).fetchone()[0]
        rows = self.conn.execute(
            f"SELECT id, created_at, proto, scope, method, url, host, status_code, reason, resp_size, hits, last_hit_at "
            f"FROM entries {where} ORDER BY id DESC LIMIT ? OFFSET ?", [*params, limit, offset]).fetchall()
        return {"total": total, "items": [dict(r) for r in rows]}

    def iter_entries(self, f: dict):
        where, params = build_filter(f)
        yield from self.conn.execute(f"SELECT * FROM entries {where} ORDER BY id", params)

    def get_entry(self, entry_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
        return dict(row) if row else None

    def delete_entries(self, f: dict | None = None, entry_id: int | None = None) -> int:
        with self.conn:
            if entry_id is not None:
                return self.conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,)).rowcount
            where, params = build_filter(f or {})
            return self.conn.execute(f"DELETE FROM entries {where}", params).rowcount

    def hosts(self, f: dict) -> list[dict]:
        where, params = build_filter({**f, "host": ""})
        return [dict(r) for r in self.conn.execute(
            f"SELECT host, COUNT(*) n FROM entries {where} GROUP BY host ORDER BY n DESC LIMIT 500", params)]

    # ---- apprendimento ----

    def observe(self, e: NewEntry, kc: KeyConfig, never_learn: set[str], vary: list[str]) -> None:
        """Confronta la nuova risposta con quelle della stessa risorsa ottenute con header diversi.
        Risposta uguale -> ogni header diverso è un indizio di irrilevanza.
        Risposta diversa con un solo header diverso -> quell'header conta."""
        updates: dict[tuple[str, str], list[int]] = {}
        mine = _header_map(decode_headers(e.req_headers), kc)
        for cand in self.conn.execute(
                "SELECT req_headers, resp_hash FROM entries WHERE rkey = ? AND key != ? AND proto = 'http' "
                "ORDER BY id DESC LIMIT 20", (e.rkey, e.key)):
            other = _header_map(decode_headers(cand["req_headers"]), kc)
            differing = [n for n in mine.keys() | other.keys() if mine.get(n) != other.get(n)]
            if not differing or len(differing) > 4:
                continue
            learnable = [n for n in differing if n not in never_learn]
            if cand["resp_hash"] == e.resp_hash:
                for n in learnable:
                    updates.setdefault((n, e.rkey), [0, 0])[0] += 1
            elif len(differing) == 1 and learnable:
                updates.setdefault((learnable[0], e.rkey), [0, 0])[1] += 1
        with self.conn:
            self.conn.executemany(
                "INSERT INTO learn_obs (host, header, rkey, same, diff) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(host, header, rkey) DO UPDATE SET same = same + excluded.same, diff = diff + excluded.diff",
                [(e.host, n, rk, s, d) for (n, rk), (s, d) in updates.items()],
            )
            # Il server dichiara (Vary) che la risposta dipende da questi header: mai irrilevanti.
            self.conn.executemany(
                "INSERT OR IGNORE INTO learn_obs (host, header, rkey, same, diff) VALUES (?, ?, ?, 0, 1)",
                [(e.host, v, VARY_MARK) for v in vary],
            )

    def learned_for(self, host: str, lc) -> frozenset[str]:
        never = set(lc.never_learn)
        rows = self.conn.execute(
            "SELECT header, SUM(same) s, SUM(diff) d, SUM(same > 0) p FROM learn_obs WHERE host = ? GROUP BY header",
            (host,))
        return frozenset(r["header"] for r in rows
                         if r["s"] >= lc.min_samples and r["p"] >= lc.min_paths and r["d"] == 0
                         and r["header"] not in never)

    def learned_map(self, lc) -> dict[str, frozenset[str]]:
        hosts = [r[0] for r in self.conn.execute("SELECT DISTINCT host FROM learn_obs")]
        return {h: s for h in hosts if (s := self.learned_for(h, lc))}

    def refresh_learned(self, host: str, lc, kc: KeyConfig) -> frozenset[str] | None:
        """Ricalcola gli header appresi per host; se sono cambiati aggiorna le lkey. Ritorna il nuovo insieme se cambiato."""
        learned = self.learned_for(host, lc)
        if self._learned_cache.get(host, frozenset()) == learned:
            return None
        self._learned_cache[host] = learned
        self.recompute_lkeys(host, learned, kc)
        return learned

    def recompute_lkeys(self, host: str, learned: frozenset[str], kc: KeyConfig) -> None:
        rows = self.conn.execute(
            "SELECT id, method, scheme, host, port, path, req_headers, req_body FROM entries "
            "WHERE host = ? AND proto = 'http'", (host,)).fetchall()
        updates = []
        for r in rows:
            lkey = (compute_key(r["method"], r["scheme"], r["host"], r["port"], r["path"],
                                decode_headers(r["req_headers"]), r["req_body"] or b"", kc, learned)
                    if learned else None)
            updates.append((lkey, r["id"]))
        with self.conn:
            self.conn.executemany("UPDATE entries SET lkey = ? WHERE id = ?", updates)

    def learning_rules(self, lc) -> list[dict]:
        never = set(lc.never_learn)
        out = []
        for r in self.conn.execute(
                "SELECT host, header, SUM(same) s, SUM(diff) d, SUM(same > 0) p, "
                "SUM(rkey = ?) vary, SUM(rkey = ?) user FROM learn_obs GROUP BY host, header ORDER BY host, header",
                (VARY_MARK, USER_MARK)):
            if r["user"]:
                status = "blocked_user"
            elif r["vary"]:
                status = "blocked_vary"
            elif r["d"] > 0:
                status = "relevant"
            elif r["header"] in never:
                status = "never"
            elif r["s"] >= lc.min_samples and r["p"] >= lc.min_paths:
                status = "learned"
            else:
                status = "candidate"
            out.append({"host": r["host"], "header": r["header"], "same": r["s"], "diff": r["d"] - r["vary"] - r["user"],
                        "paths": r["p"], "status": status})
        return out

    def set_user_block(self, host: str, header: str, blocked: bool) -> None:
        with self.conn:
            if blocked:
                self.conn.execute("INSERT OR IGNORE INTO learn_obs (host, header, rkey, same, diff) VALUES (?, ?, ?, 0, 1)",
                                  (host, header, USER_MARK))
            else:
                self.conn.execute("DELETE FROM learn_obs WHERE host = ? AND header = ? AND rkey = ?", (host, header, USER_MARK))

    # ---- chiavi ----

    def rekey_all(self, kc: KeyConfig, learned: dict[str, frozenset[str]]) -> int:
        """Ricalcola key/lkey/rkey dopo un cambio delle regole della chiave. Le voci che
        diventano uguali vengono fuse tenendo quella con più hit."""
        rows = self.conn.execute(
            "SELECT id, method, scheme, host, port, path, req_headers, req_body, hits FROM entries "
            "WHERE proto = 'http' ORDER BY hits DESC, id DESC").fetchall()
        seen: dict[str, int] = {}
        updates, drop = [], []
        for r in rows:
            parts = (r["method"], r["scheme"], r["host"], r["port"], r["path"])
            headers, body = decode_headers(r["req_headers"]), r["req_body"] or b""
            key = compute_key(*parts, headers, body, kc)
            if key in seen:
                drop.append((r["id"],))
                continue
            seen[key] = r["id"]
            host_learned = learned.get(r["host"])
            lkey = compute_key(*parts, headers, body, kc, host_learned) if host_learned else None
            updates.append((key, lkey, resource_key(*parts, body, kc), r["id"]))
        with self.conn:
            self.conn.executemany("DELETE FROM entries WHERE id = ?", drop)
            self.conn.execute("UPDATE entries SET key = 'tmp:' || id WHERE proto = 'http'")
            self.conn.executemany("UPDATE entries SET key = ?, lkey = ?, rkey = ? WHERE id = ?", updates)
        return len(drop)


def _header_map(headers, kc: KeyConfig) -> dict[str, list[bytes]]:
    out: dict[str, list[bytes]] = {}
    for k, v in normalized_headers(headers, kc.ignore_headers):
        out.setdefault(k.decode("latin-1"), []).append(v)
    return out
