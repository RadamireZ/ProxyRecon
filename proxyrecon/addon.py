"""Addon mitmproxy: risponde dalla cache alle richieste (HTTP e DNS) già viste.

Per ogni flusso sa da quale scope arriva (host, docker, explicit) dalla porta del
listener, e applica lo stato di quello scope:
  running  risponde dalla cache, inoltra e salva il resto
  stopped  inoltra tutto (nessuna risposta dalla cache), continua a salvare e imparare
  off      listener chiuso: il traffico non arriva al proxy

Gli stati sono scritti dal pannello nel database e letti qui ogni secondo; i
listener vengono aperti/chiusi a caldo. Tutto l'I/O SQLite gira su un thread dedicato.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor

from mitmproxy import ctx, dns, http

from proxyrecon.cachekey import KeyConfig, compute_key, dns_key, request_parts
from proxyrecon.config import SCOPES, load_config, parse_status_set
# Importato come modulo: mitmproxy tratta anche le funzioni globali dello script come hook
# (una funzione "dns_response" importata qui verrebbe chiamata come hook DNS).
from proxyrecon import flows
from proxyrecon.rules import TargetScope, TtlPolicy
from proxyrecon.store import SCHEMA, Cached, Store

log = logging.getLogger("proxyrecon")

M = "proxyrecon"            # esito: hit | learned_hit | miss | refresh | record
M_SCOPE = "proxyrecon_scope"
M_KEY = "proxyrecon_key"
POLL_SECONDS = 1.0
LEARNED_REFRESH_SECONDS = 10.0


class ProxyReconCache:
    def __init__(self) -> None:
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="proxyrecon-db")
        self.store: Store | None = None
        self.cfg = None
        self.kc: KeyConfig | None = None
        self.target: TargetScope | None = None
        self.ttl: TtlPolicy | None = None
        self.skip_status: frozenset[int] = frozenset()
        self.port_scope: dict[int, str] = {}
        self.states: dict[str, str] = {s: "running" for s in SCOPES}
        self.learned: dict[str, frozenset[str]] = {}
        self.inflight: dict[str, tuple[asyncio.Future, float]] = {}
        self.leaders: dict[str, asyncio.Future] = {}  # flow.id -> future di cui è responsabile
        self.pending = Counter()
        self._poll_task: asyncio.Task | None = None

    # ---- ciclo di vita ----

    def load(self, loader) -> None:
        loader.add_option("proxyrecon_config", str, "", "File di configurazione ProxyRecon (TOML).")
        loader.add_option("proxyrecon_db", str, "", "Percorso del database della cache.")

    def configure(self, updated) -> None:
        if "proxyrecon_config" not in updated and "proxyrecon_db" not in updated:
            return
        cfg = load_config(ctx.options.proxyrecon_config or None)
        self.cfg = cfg
        self.kc = KeyConfig.from_cache_config(cfg.cache)
        self.target = TargetScope(cfg.cache)
        self.ttl = TtlPolicy(cfg.cache)
        self.skip_status = parse_status_set(cfg.cache.skip_status)
        self.port_scope = cfg.port_scopes()
        self.executor.submit(self._open, ctx.options.proxyrecon_db or str(cfg.db_path)).result()

    def _open(self, db: str) -> None:
        if self.store:
            self.store.close()
        store = Store(db)
        store.conn.executescript(SCHEMA)
        lc = self.cfg.learning
        fp = self.kc.fingerprint()
        if store.meta("key_fp") != fp:
            merged = store.rekey_all(self.kc, store.learned_map(lc))
            store.set_meta("key_fp", fp)
            log.info("ProxyRecon: regole della chiave cambiate, chiavi ricalcolate (%d voci fuse)", merged)
        self.learned = store.learned_map(lc) if lc.enabled else {}
        store._learned_cache = dict(self.learned)
        self.states = {**self.states, **store.get_states()}
        self.store = store
        log.info("ProxyRecon cache attiva: %s", db)

    def running(self) -> None:
        if self._poll_task is None:
            self._poll_task = asyncio.get_running_loop().create_task(self._poll())

    def done(self) -> None:
        if self._poll_task:
            self._poll_task.cancel()
        self._flush_stats()

        def _close():
            if self.store:
                self.store.close()
                self.store = None

        self.executor.submit(_close).result()
        self.executor.shutdown(wait=True)

    async def _poll(self) -> None:
        last_learned = time.monotonic()
        while True:
            await asyncio.sleep(POLL_SECONDS)
            try:
                states = await self._db(self.store.get_states)
                if states and states != self.states:
                    self.states = {**self.states, **states}
                    self._apply_modes()
                self._flush_stats()
                self.target.reload()
                self._expire_inflight()
                if self.cfg.learning.enabled and time.monotonic() - last_learned > LEARNED_REFRESH_SECONDS:
                    last_learned = time.monotonic()
                    learned = await self._db(self.store.learned_map, self.cfg.learning)
                    if learned is not None:
                        self.learned = learned
                        self.store._learned_cache = dict(learned)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("ProxyRecon: errore nel ciclo di controllo")

    def _apply_modes(self) -> None:
        """Apre/chiude i listener secondo gli stati (mitmproxy li aggiorna senza riavvio)."""
        desired = self.cfg.modes_for(self.states)
        if desired and desired != list(ctx.options.mode):
            log.info("ProxyRecon: listener -> %s", ", ".join(desired))
            ctx.options.update(mode=desired)

    # ---- helper ----

    async def _db(self, fn, *args):
        try:
            return await asyncio.get_running_loop().run_in_executor(self.executor, fn, *args)
        except Exception:
            log.exception("ProxyRecon: operazione sul database fallita")
            return None

    def _bg(self, fn, *args) -> None:
        self.executor.submit(fn, *args).add_done_callback(_log_failure)

    def _count(self, scope: str, proto: str, name: str, n: int = 1) -> None:
        self.pending[(scope, proto, name)] += n

    def _flush_stats(self) -> None:
        if self.pending and self.store:
            items, self.pending = dict(self.pending), Counter()
            self._bg(self.store.add_stats, items)

    def scope_of(self, flow) -> str:
        mode = flow.client_conn.proxy_mode
        return self.port_scope.get(mode.custom_listen_port, "explicit")

    def _expired(self, c: Cached) -> bool:
        if c.proto == "dns" and self.cfg.dns.respect_ttl:
            ttl = c.ttl
        else:
            ttl = self.ttl.ttl_for(c.host, c.content_type)
        return ttl is not None and time.time() - c.created_at > ttl

    def _cacheable(self, req: http.Request) -> bool:
        methods = self.cfg.cache.methods
        if methods and req.method.upper() not in methods:
            return False
        if req.raw_content is None:  # body in streaming: non confrontabile
            return False
        return "upgrade" not in req.headers  # WebSocket e simili

    def _hit(self, flow, scope: str, proto: str, outcome: str, c: Cached) -> None:
        flow.metadata[M] = outcome
        self._count(scope, proto, outcome)
        self._count(scope, proto, "bytes_saved", len(c.body))
        self._bg(self.store.record_hit, c.id)

    # ---- coalescing: richieste identiche in volo partono una volta sola ----

    async def _join_inflight(self, key: str) -> http.Response | None:
        entry = self.inflight.get(key)
        if entry is None:
            return None
        fut, started = entry
        remaining = self.cfg.cache.coalesce_timeout - (time.monotonic() - started)
        if remaining <= 0:
            return None
        try:
            resp = await asyncio.wait_for(asyncio.shield(fut), remaining)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            return None
        return resp.copy() if resp is not None else None

    def _lead(self, flow, key: str) -> None:
        fut = asyncio.get_running_loop().create_future()
        self.inflight[key] = (fut, time.monotonic())
        self.leaders[flow.id] = fut

    def _resolve(self, flow, resp: http.Response | None) -> None:
        # Risolve il proprio future, anche se nel frattempo un altro flusso ha preso il suo posto
        # in inflight: chi si era accodato a questo lo sta ancora aspettando.
        fut = self.leaders.pop(flow.id, None)
        if fut is None:
            return
        key = flow.metadata.get(M_KEY)
        if key in self.inflight and self.inflight[key][0] is fut:
            del self.inflight[key]
        if not fut.done():
            fut.set_result(resp)

    def _expire_inflight(self) -> None:
        limit = time.monotonic() - self.cfg.cache.coalesce_timeout
        for key in [k for k, (_, started) in self.inflight.items() if started < limit]:
            fut, _ = self.inflight.pop(key)
            if not fut.done():
                fut.set_result(None)
        self.leaders = {fid: fut for fid, fut in self.leaders.items() if not fut.done()}

    # ---- HTTP ----

    async def request(self, flow: http.HTTPFlow) -> None:
        if flow.response is not None or self.store is None:
            return
        scope = self.scope_of(flow)
        flow.metadata[M_SCOPE] = scope
        req = flow.request
        if not self._cacheable(req) or not self.target.allows(req.pretty_host):
            self._count(scope, "http", "bypass")
            return
        parts = request_parts(req)
        key = compute_key(*parts, self.kc)
        flow.metadata[M_KEY] = key
        if self.states.get(scope) != "running":
            flow.metadata[M] = "record"
            self._count(scope, "http", "bypass")
            return

        cached = await self._db(self.store.lookup, key)
        if cached is not None and (self._expired(cached) or cached.status_code in self.skip_status):
            flow.metadata[M] = "refresh"
            self._count(scope, "http", "miss")
            return
        if cached is not None:
            flow.response = flows.http_response(cached)
            self._hit(flow, scope, "http", "hit", cached)
            return

        learned = self.learned.get(parts[2]) if self.cfg.learning.enabled else None
        if learned:
            cached = await self._db(self.store.lookup_learned, compute_key(*parts, self.kc, learned))
            if cached is not None and not self._expired(cached) and cached.status_code not in self.skip_status:
                flow.response = flows.http_response(cached)
                self._hit(flow, scope, "http", "learned_hit", cached)
                return

        if self.cfg.cache.coalesce:
            resp = await self._join_inflight(key)
            if resp is not None:
                flow.response = resp
                flow.metadata[M] = "hit"
                self._count(scope, "http", "hit")
                self._count(scope, "http", "bytes_saved", len(resp.raw_content or b""))
                return
            self._lead(flow, key)
        flow.metadata[M] = "miss"
        self._count(scope, "http", "miss")

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        # Server-Sent Events non finiscono mai: vanno inoltrati in streaming.
        if flow.metadata.get(M) in ("hit", "learned_hit") or flow.response is None:
            return
        if flow.response.headers.get("content-type", "").lower().startswith("text/event-stream"):
            flow.response.stream = True

    def response(self, flow: http.HTTPFlow) -> None:
        outcome = flow.metadata.get(M)
        if outcome not in ("miss", "record", "refresh") or self.store is None:
            return
        resp = flow.response
        ok = (resp is not None and not resp.stream and resp.raw_content is not None and resp.status_code != 101
              and resp.status_code not in self.skip_status)
        self._resolve(flow, resp.copy() if ok else None)
        if not ok:
            return
        learning = self.cfg.learning.enabled
        host = flow.request.pretty_host.lower()
        entry = flows.http_entry(flow, flow.metadata[M_SCOPE], self.kc, self.learned.get(host) if learning else None)
        self._bg(self._save_and_learn, entry, outcome == "refresh", flows.vary_names(resp) if learning else [])

    def error(self, flow: http.HTTPFlow) -> None:
        self._resolve(flow, None)

    def _save_and_learn(self, entry, replace: bool, vary: list[str]) -> None:
        """Thread del database."""
        if not self.store.save(entry, replace) or not self.cfg.learning.enabled:
            return
        lc = self.cfg.learning
        self.store.observe(entry, self.kc, set(lc.never_learn), vary)
        changed = self.store.refresh_learned(entry.host, lc, self.kc)
        if changed is not None:
            learned = dict(self.learned)
            if changed:
                learned[entry.host] = changed
                log.info("ProxyRecon: per %s questi header non cambiano la risposta: %s", entry.host, ", ".join(sorted(changed)))
            else:
                learned.pop(entry.host, None)
            self.learned = learned

    # ---- DNS ----

    async def dns_request(self, flow: dns.DNSFlow) -> None:
        if flow.response is not None or self.store is None:
            return
        scope = self.scope_of(flow)
        flow.metadata[M_SCOPE] = scope
        msg = flow.request
        if (not msg.query or msg.op_code != dns.op_codes.QUERY or len(msg.questions) != 1
                or not self.target.allows(msg.question.name)):
            self._count(scope, "dns", "bypass")
            return
        q = msg.question
        key = dns_key(q.name, q.type, q.class_)
        flow.metadata[M_KEY] = key
        if self.states.get(scope) != "running":
            flow.metadata[M] = "record"
            self._count(scope, "dns", "bypass")
            return
        cached = await self._db(self.store.lookup, key)
        if cached is not None and not self._expired(cached):
            try:
                flow.response = flows.dns_response(cached, msg, self.cfg.dns.respect_ttl)
            except Exception:
                log.exception("ProxyRecon: risposta DNS in cache non valida")
            else:
                self._hit(flow, scope, "dns", "hit", cached)
                return
        flow.metadata[M] = "refresh" if cached is not None else "miss"
        self._count(scope, "dns", "miss")

    def dns_response(self, flow: dns.DNSFlow) -> None:
        outcome = flow.metadata.get(M)
        if outcome not in ("miss", "record", "refresh") or self.store is None or flow.response is None:
            return
        if flow.response.truncation:  # il client riproverà via TCP: non va riusata
            return
        if flow.response.response_code in (dns.response_codes.SERVFAIL, dns.response_codes.REFUSED):
            return  # errori temporanei del resolver
        entry = flows.dns_entry(flow, flow.metadata[M_SCOPE], flow.metadata[M_KEY], self.cfg.dns.negative_ttl)
        self._bg(self.store.save, entry, outcome == "refresh")


def _log_failure(fut: Future) -> None:
    exc = fut.exception()
    if exc is not None:
        log.error("ProxyRecon: scrittura sul database fallita: %r", exc)


addons = [ProxyReconCache()]
