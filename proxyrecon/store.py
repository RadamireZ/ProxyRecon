"""Archivio SQLite (WAL) condiviso da addon mitmproxy (scrive) e pannello web (legge, cancella, importa)."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import astuple, dataclass, fields
from pathlib import Path

from proxyrecon.bodies import readable, same_but_random, same_text
from proxyrecon.cachekey import (AGENT, RESPONSE_COMPARE_HEADERS, KeyConfig, compute_key, learned_key,
                                 normalized_headers, ordinary_agent, resource_key)
from proxyrecon.clients import Program

SCHEMA_VERSION = "3"
COUNTERS = ("hit", "learned_hit", "miss", "bypass", "bytes_saved")
VARY_MARK = "__vary__"
USER_MARK = "__user__"
REPEAT_MARK = "repeat:"   # stessa risorsa richiesta di nuovo, più tardi, con un altro User-Agent
REPEAT_AFTER = 60         # secondi: prima è una raffica (un fuzzing), non una ripetizione
STALE_AFTER = 3600        # secondi: poi una differenza può venire dalla pagina, non dallo User-Agent
CHANGING = 5              # risposte diverse tra loro: la risorsa cambia da sola, inutile confrontarla ancora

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
-- Programmi e CA del proxy. host = '': il programma (ok = l'ha accettata, passed = connessioni non intercettate);
-- altrimenti: un host per cui l'ha rifiutata.
CREATE TABLE IF NOT EXISTS tls_clients (
    ident TEXT NOT NULL, fp TEXT NOT NULL, host TEXT NOT NULL, name TEXT NOT NULL,
    ok INTEGER NOT NULL, passed INTEGER NOT NULL, last_at REAL NOT NULL,
    PRIMARY KEY (ident, fp, host)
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
        self._data_version: int | None = None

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
        if store.meta("schema") != SCHEMA_VERSION:  # le prove raccolte con le vecchie regole di confronto non valgono più
            store.conn.execute("DELETE FROM learn_obs WHERE rkey NOT IN (?, ?)", (VARY_MARK, USER_MARK))
            store.set_meta("schema", SCHEMA_VERSION)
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

    def lookup_learned(self, lkey: str, kc: KeyConfig) -> Cached | None:
        """La voce più recente a meno degli header appresi. Nessuna se le voci salvate non concordano: su
        quella risorsa gli header appresi contano. Se cambia solo lo User-Agent basta lo stesso status:
        le pagine dinamiche non sono mai identiche."""
        hashes, statuses = self.conn.execute(
            "SELECT COUNT(DISTINCT resp_hash), COUNT(DISTINCT status_code) FROM entries WHERE lkey = ?", (lkey,)).fetchone()
        if hashes > 1:
            others = {str(normalized_headers(decode_headers(r[0]), kc.ignore_headers | {AGENT})) for r in self.conn.execute(
                "SELECT req_headers FROM entries WHERE lkey = ? ORDER BY id DESC LIMIT 50", (lkey,))}
            if statuses > 1 or len(others) > 1:
                return None
        return _cached(self.conn.execute(
            _LOOKUP + "WHERE lkey = ? ORDER BY created_at DESC, id DESC LIMIT 1", (lkey,)).fetchone())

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
            deleted = self.conn.execute(f"DELETE FROM entries {where}", params).rowcount
        self._shrink()
        return deleted

    def _shrink(self) -> None:
        """Restituisce lo spazio al disco se il file è quasi vuoto. Riscrive solo ciò che resta:
        oltre 256 MB terrebbe bloccato il motore troppo a lungo."""
        free, total, size = (self.conn.execute(f"PRAGMA {p}").fetchone()[0] for p in ("freelist_count", "page_count", "page_size"))
        if free > total / 2 and (total - free) * size < 256 * 2**20:
            self.conn.execute("VACUUM")
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def hosts(self, f: dict) -> list[dict]:
        where, params = build_filter({**f, "host": ""})
        return [dict(r) for r in self.conn.execute(
            f"SELECT host, COUNT(*) n FROM entries {where} GROUP BY host ORDER BY n DESC LIMIT 500", params)]

    # ---- apprendimento ----

    def observe(self, e: NewEntry, kc: KeyConfig, never_learn: set[str], vary: list[str]) -> None:
        """Confronta la nuova risposta con l'ultima ottenuta per la stessa risorsa con altri header.
        Uguale -> ogni header diverso è un indizio di irrilevanza.
        Diversa con un solo header diverso -> quell'header conta, se non è la pagina a cambiare da sola."""
        now = time.time()
        endpoint = resource_key(e.method, e.scheme, e.host, e.port, e.path.partition(b"?")[0], b"", kc)
        fields = decode_headers(e.req_headers)
        mine, ordinary = _header_map(fields, kc), ordinary_agent(fields)
        rows = self.conn.execute(
            "SELECT id, created_at, req_headers, resp_hash FROM entries WHERE rkey = ? AND key != ? AND proto = 'http' "
            "ORDER BY id DESC LIMIT 20", (e.rkey, e.key)).fetchall()
        changing = len({r["resp_hash"] for r in rows}) > CHANGING
        judged: set[str] = set()
        updates = []
        for cand in rows:
            fields = decode_headers(cand["req_headers"])
            other = _header_map(fields, kc)
            differing = [n for n in mine.keys() | other.keys() if mine.get(n) != other.get(n)]
            names = [n for n in differing if n not in never_learn and n not in judged
                     and (n != AGENT or (ordinary and ordinary_agent(fields)))]  # payload e crawler non fanno testo
            if not names or len(differing) > 4:
                continue
            if cand["resp_hash"] == e.resp_hash:
                same = True
            elif len(differing) > 1 or changing:
                continue
            else:
                same = self._compare(cand["id"], e, names[0])
            judged.update(names)
            for n in names:
                age, unit = now - cand["created_at"], endpoint
                if n == AGENT and same and age >= REPEAT_AFTER:
                    unit = REPEAT_MARK + e.key
                if same is None or (n == AGENT and not same and age > STALE_AFTER):
                    continue
                updates.append((e.host, n, unit, int(same), int(not same)))
        with self.conn:
            self.conn.executemany(
                "INSERT INTO learn_obs (host, header, rkey, same, diff) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(host, header, rkey) DO UPDATE SET same = same + excluded.same, diff = diff + excluded.diff",
                updates,
            )
            # Il server dichiara (Vary) che la risposta dipende da questi header: mai irrilevanti.
            self.conn.executemany(
                "INSERT OR IGNORE INTO learn_obs (host, header, rkey, same, diff) VALUES (?, ?, ?, 0, 1)",
                [(e.host, v, VARY_MARK) for v in vary],
            )

    def _compare(self, entry_id: int, e: NewEntry, header: str) -> bool | None:
        """Due risposte non identiche dicono qualcosa sull'header? True: è irrilevante. False: conta.
        None: non si può dire. Per lo User-Agent basta lo stesso testo; per gli altri header, che possono
        essere un test, una differenza conta sempre, tranne ID e token che cambiano a ogni risposta."""
        old = self.conn.execute("SELECT status_code, content_type, resp_headers, resp_body FROM entries WHERE id = ?",
                                (entry_id,)).fetchone()
        if old is None:  # cancellata dal pannello in questo momento
            return None
        kind = [c.partition(";")[0].strip().lower() for c in (old["content_type"], e.content_type)]
        if old["status_code"] != e.status_code or kind[0] != kind[1]:
            return False
        shown = (b"location",) if header == AGENT else RESPONSE_COMPARE_HEADERS
        (head_a, a), (head_b, b) = (
            (b"\n".join(v for k, v in sorted(headers) if k.lower() in shown), readable(body or b"", headers))
            for headers, body in ((decode_headers(old["resp_headers"]), old["resp_body"]),
                                  (decode_headers(e.resp_headers), e.resp_body)))
        if not same_but_random(head_a, head_b):
            return False
        if header == AGENT:
            same = same_text(a, b)
            if same is None and head_a:  # un redirect verso lo stesso posto, senza testo
                return True
            # Un elenco lungo uguale ma con altri elementi: un campione casuale (api.subdomain.center oltre i 500 nomi)
            sample = same is False and kind[0] == "application/json" and abs(len(a) - len(b)) < 0.1 * len(a)
            return None if sample else same
        return None if same_but_random(a, b) else False

    def learned_for(self, host: str, lc) -> frozenset[str]:
        return frozenset(r["header"] for r in self.conn.execute(_EVIDENCE + "WHERE host = ? GROUP BY header", (host,))
                         if _status(r, lc) == "learned")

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
            lkey = learned_key(r["method"], r["scheme"], r["host"], r["port"], r["path"],
                               decode_headers(r["req_headers"]), r["req_body"] or b"", kc, learned)
            updates.append((lkey, r["id"]))
        with self.conn:
            self.conn.executemany("UPDATE entries SET lkey = ? WHERE id = ?", updates)

    def learning_rules(self, lc) -> list[dict]:
        return [{"host": r["host"], "header": r["header"], "same": r["s"], "diff": r["d"] - r["vary"] - r["user"],
                 "paths": r["p"], "status": _status(r, lc)}
                for r in self.conn.execute(_EVIDENCE + "GROUP BY host, header ORDER BY host, header")]

    def set_user_block(self, host: str, header: str, blocked: bool) -> None:
        with self.conn:
            if blocked:
                self.conn.execute("INSERT OR IGNORE INTO learn_obs (host, header, rkey, same, diff) VALUES (?, ?, ?, 0, 1)",
                                  (host, header, USER_MARK))
            else:
                self.conn.execute("DELETE FROM learn_obs WHERE host = ? AND header = ? AND rkey = ?", (host, header, USER_MARK))

    # ---- programmi che non accettano la CA ----

    def tls_programs(self, ca_version: str) -> dict[str, dict[str, Program]]:
        """Macchina o container -> impronta -> programma. Con un'altra CA, o un altro elenco di CA fidate,
        chi rifiutava può accettare: si ricomincia da capo."""
        if self.meta("ca_version") != ca_version:
            with self.conn:
                self.conn.execute("DELETE FROM tls_clients")
            self.set_meta("ca_version", ca_version)
        out: dict[str, dict[str, Program]] = {}
        for r in self.conn.execute("SELECT ident, fp, host, ok FROM tls_clients"):
            program = out.setdefault(r["ident"], {}).setdefault(r["fp"], Program())
            if r["host"]:
                program.refused.add(r["host"])
            else:
                program.ok = bool(r["ok"])
        return out

    def changed_elsewhere(self) -> bool:
        """Un altro processo (il pannello) ha scritto nel database dall'ultima chiamata?"""
        previous, self._data_version = self._data_version, self.conn.execute("PRAGMA data_version").fetchone()[0]
        return previous != self._data_version

    def tls_note(self, ident: str, fp: str, name: str, host: str = "", ok: int = 0, passed: int = 0) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO tls_clients (ident, fp, host, name, ok, passed, last_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(ident, fp, host) DO UPDATE SET name = excluded.name, ok = MAX(ok, excluded.ok), "
                "passed = passed + excluded.passed, last_at = excluded.last_at",
                (ident, fp, host, name, ok, passed, time.time()))

    def tls_refusals(self) -> list[dict]:
        """I programmi non intercettati: per gli host elencati o, se non hanno mai accettato la CA, per tutti."""
        return [{**dict(r), "hosts": (r["hosts"] or "").split()} for r in self.conn.execute(
            "SELECT ident, fp, name, MAX(ok) ok, SUM(passed) passed, MAX(last_at) last_at, "
            "GROUP_CONCAT(NULLIF(host, ''), ' ') hosts FROM tls_clients GROUP BY ident, fp "
            "HAVING MAX(host != '') OR (SUM(passed) AND NOT MAX(ok)) ORDER BY last_at DESC LIMIT 500")]

    def tls_forget(self, ident: str, fp: str) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM tls_clients WHERE ident = ? AND fp = ?", (ident, fp))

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
            lkey = learned_key(*parts, headers, body, kc, learned.get(r["host"]))
            updates.append((key, lkey, resource_key(*parts, body, kc), r["id"]))
        with self.conn:
            self.conn.executemany("DELETE FROM entries WHERE id = ?", drop)
            self.conn.execute("UPDATE entries SET key = 'tmp:' || id WHERE proto = 'http'")
            self.conn.executemany("UPDATE entries SET key = ?, lkey = ?, rkey = ? WHERE id = ?", updates)
        return len(drop)


_EVIDENCE = (f"SELECT host, header, SUM(same) s, SUM(diff) d, SUM(same > 0) p, SUM(rkey LIKE '{REPEAT_MARK}%') r, "
             f"SUM(rkey = '{VARY_MARK}') vary, SUM(rkey = '{USER_MARK}') user FROM learn_obs ")


def _status(r, lc) -> str:
    """Cosa dicono le prove raccolte su un header di un host. Lo User-Agent cambia a ogni esecuzione dei tool di
    recon, spesso su fonti con un solo percorso: bastano min_samples risposte uguali nel tempo, anche sulla stessa
    risorsa, e si tollera una differenza ogni tre conferme (errori passeggeri del server)."""
    agent = r["header"] == AGENT
    if r["user"]:
        return "blocked_user"
    if r["vary"]:
        return "blocked_vary"
    if r["d"] > (r["s"] // 3 if agent else 0):
        return "relevant"
    if r["header"] in lc.never_learn:
        return "never"
    if (r["s"] >= lc.min_samples and r["p"] >= lc.min_paths) or (agent and r["r"] + 1 >= lc.min_samples):
        return "learned"
    return "candidate"


def _header_map(headers, kc: KeyConfig) -> dict[str, list[bytes]]:
    out: dict[str, list[bytes]] = {}
    for k, v in normalized_headers(headers, kc.ignore_headers):
        out.setdefault(k.decode("latin-1"), []).append(v)
    return out
