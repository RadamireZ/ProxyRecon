import asyncio
import ipaddress
import json
import os
import random
import socket
import time
import zlib
from types import SimpleNamespace

import pytest
from mitmproxy import certs, dns, options
from mitmproxy.addons import dns_resolver
from mitmproxy.test import taddons, tflow, tutils
from mitmproxy.tools.dump import DumpMaster

import proxyrecon.addon as engine
from proxyrecon.addon import ProxyReconCache
from proxyrecon.bodies import DECODE_LIMIT, same_but_random, same_text
from proxyrecon.cachekey import KeyConfig, compute_key, ordinary_agent, request_parts
from proxyrecon.config import DEFAULT_NEVER_LEARN, Config, load_config, parse_status_set
from proxyrecon.controller import ControllerError, ProxyController, _listeners
from proxyrecon.netredirect import build_rules
from proxyrecon.rules import HostPatterns, TargetScope, parse_ttl
from proxyrecon.store import Store
from proxyrecon.web import create_app, render_body

KC = KeyConfig.from_cache_config(Config().cache)


def key(**kw):
    return compute_key(*request_parts(tutils.treq(**kw)), KC)


def resp(body=b"ok", headers=((b"content-type", b"text/plain"),), status=200):
    return tutils.tresp(content=body, headers=headers, status_code=status)


def write_config(tmp_path, extra=""):
    path = tmp_path / "config.toml"
    path.write_text(f'data_dir = "{tmp_path}"\n[proxy]\nrun_as_user = ""\n{extra}')
    return str(path)


def run_addon(tmp_path, scenario, extra=""):
    async def main():
        addon = ProxyReconCache()
        with taddons.context(addon) as tctx:
            tctx.configure(addon, proxyrecon_config=write_config(tmp_path, extra),
                           proxyrecon_db=str(tmp_path / "cache.db"))
            await scenario(addon)
            addon.done()

    asyncio.run(main())


def run_real_proxy(tmp_path, mode, scenario, **opts):
    """Un mitmproxy vero con l'addon caricato come fa il servizio (-s), quindi prima degli hook predefiniti."""
    # Come nel servizio la CA c'è già: se nascesse ora sembrerebbe cambiata, e si dimenticherebbe chi non l'accetta.
    certs.CertStore.from_store(tmp_path / "conf", "mitmproxy", 2048)

    async def main():
        o = options.Options(confdir=str(tmp_path / "conf"), mode=[mode + "@127.0.0.1:0"])
        master = DumpMaster(o, with_termlog=False, with_dumper=False)
        o.update_defer(proxyrecon_config=write_config(tmp_path), proxyrecon_db=str(tmp_path / "cache.db"))
        o.update(scripts=[engine.__file__], **opts)
        running = asyncio.create_task(master.run())
        while not (addrs := master.addons.get("proxyserver").listen_addrs()):
            await asyncio.sleep(0.05)
        try:
            await asyncio.wait_for(asyncio.to_thread(scenario, addrs[0][1]), 20)
        finally:
            master.shutdown()
            await running

    asyncio.run(main())


def flush(addon):
    addon.executor.submit(lambda: None).result()


def db(addon, fn, *args):
    """Le chiamate al database dell'addon vanno fatte dal suo thread."""
    return addon.executor.submit(fn, *args).result()


async def roundtrip(addon, flow, response):
    """Simula un flusso: request hook, risposta del server, response hook."""
    await addon.request(flow)
    if flow.response is None:
        flow.response = response
        addon.responseheaders(flow)
        addon.response(flow)
        flush(addon)
        return "forwarded"
    return flow.metadata["proxyrecon"]


# ---- chiave ----

def test_identical_requests_share_key():
    assert key() == key()


def test_key_changes_with_body_query_method_and_headers():
    base = key()
    assert key(content=b"other") != base
    assert key(path=b"/path?x=2") != base
    assert key(method=b"POST") != base
    assert key(headers=((b"header", b"other"),)) != base


def test_header_case_order_and_ignored_headers_do_not_matter():
    assert key(headers=((b"A", b"1"), (b"b", b"2"))) == key(headers=((b"b", b"2"), (b"a", b"1")))
    assert key(headers=((b"host", b"address"), (b"accept", b"*/*"))) == key(headers=((b"accept", b"*/*"), (b"connection", b"close")))


def test_query_order_and_volatile_params_ignored():
    assert key(path=b"/p?a=1&b=2") == key(path=b"/p?b=2&a=1")
    assert key(path=b"/p?a=1&_=123") == key(path=b"/p?a=1&_=999") == key(path=b"/p?a=1")
    assert key(path=b"/p?a=1") != key(path=b"/p?a=2")


# ---- regole ----

def test_host_patterns_and_ttl():
    p = HostPatterns(["*.example.com", ".target.io", "10.0.0.0/8", "exact.org"])
    assert p.match("a.example.com") and not p.match("example.com")
    assert p.match("target.io") and p.match("x.target.io")
    assert p.match("10.1.2.3") and not p.match("11.1.2.3")
    assert p.match("EXACT.org") and not p.match("other.org")
    p = HostPatterns(["https://a.test/x?y=1", "b.test:8443", "http://10.1.1.1:8080/"])
    assert p.match("a.test") and p.match("b.test") and p.match("10.1.1.1") and not p.match("c.test")
    assert parse_ttl("10m") == 600 and parse_ttl("") is None and parse_ttl("2h") == 7200
    with pytest.raises(ValueError):
        parse_ttl("dieci")


def test_redirect_rules_per_scope():
    cfg = Config()
    host = [" ".join(a) for _, a in build_rules("host", cfg, 999)]
    assert "--uid-owner 999 -j RETURN" in host[1], "l'utente del proxy va escluso prima del REDIRECT"
    assert any("--dports 80,443 -j REDIRECT --to-ports 3129" in r for r in host)
    assert any("-p udp --dport 53 -j REDIRECT --to-ports 3131" in r for r in host)
    assert any("-I OUTPUT 1 -j PROXYRECON_HOST" in r for r in host)
    docker = [" ".join(a) for _, a in build_rules("docker", cfg, 999)]
    assert any("-I PREROUTING 1 -i docker0 -j PROXYRECON_DOCKER" in r for r in docker)
    assert any("--to-ports 3130" in r for r in docker)
    assert not any("53" in r for r in (" ".join(a) for _, a in build_rules("host", cfg, 999, ipv6=True)))


# ---- addon ----

def test_miss_then_hit_and_stats(tmp_path):
    async def scenario(addon):
        assert await roundtrip(addon, tflow.tflow(), resp(b"originale", ((b"x-dup", b"1"), (b"x-dup", b"2")))) == "forwarded"
        second = tflow.tflow()
        assert await roundtrip(addon, second, resp(b"mai")) == "hit"
        assert second.response.raw_content == b"originale"
        assert second.response.headers.get_all("x-dup") == ["1", "2"]
        assert await roundtrip(addon, tflow.tflow(req=tutils.treq(content=b"altro")), resp()) == "forwarded"
        addon._flush_stats()
        flush(addon)
        s = db(addon, addon.store.stats)
        assert (s["stored"], s["hit"], s["miss"], s["saved"], s["total"], s["bytes_saved"]) == (2, 1, 2, 1, 3, 9)
        assert s["per_scope"]["explicit"]["hit"] == 1

    run_addon(tmp_path, scenario)


def test_stopped_scope_forwards_but_records(tmp_path):
    async def scenario(addon):
        addon.states["explicit"] = "stopped"
        assert await roundtrip(addon, tflow.tflow(), resp()) == "forwarded"
        assert await roundtrip(addon, tflow.tflow(), resp()) == "forwarded", "in stop non si risponde dalla cache"
        addon.states["explicit"] = "running"
        assert await roundtrip(addon, tflow.tflow(), resp()) == "hit", "start riprende con quanto salvato"

    run_addon(tmp_path, scenario)


def test_target_exclude_list_bypasses_cache(tmp_path):
    hosts = tmp_path / "exclude.txt"
    hosts.write_text("# commento\naddress\n")
    async def scenario(addon):
        assert await roundtrip(addon, tflow.tflow(), resp()) == "forwarded"
        assert await roundtrip(addon, tflow.tflow(), resp()) == "forwarded"
        assert db(addon, addon.store.stats)["stored"] == 0

    run_addon(tmp_path, scenario, f'[cache]\nexclude_file = "{hosts}"\n')


def test_git_always_talks_to_the_server(tmp_path):
    async def scenario(addon):
        for _ in range(2):  # "git pull": con la risposta di ieri direbbe sempre "già aggiornato"
            req = tutils.treq(path=b"/x.git/info/refs?service=git-upload-pack", headers=((b"user-agent", b"git/2.47.3"),))
            assert await roundtrip(addon, tflow.tflow(req=req), resp()) == "forwarded"
        assert db(addon, addon.store.stats)["stored"] == 0

    run_addon(tmp_path, scenario)


def test_ttl_expired_entry_is_refreshed(tmp_path):
    async def scenario(addon):
        await roundtrip(addon, tflow.tflow(), resp(b"vecchia"))
        def age():
            addon.store.conn.execute("UPDATE entries SET created_at = ?", (time.time() - 120,))
            addon.store.conn.commit()
        db(addon, age)
        fresh = tflow.tflow()
        assert await roundtrip(addon, fresh, resp(b"nuova")) == "forwarded"
        again = tflow.tflow()
        assert await roundtrip(addon, again, resp()) == "hit"
        assert again.response.raw_content == b"nuova"

    run_addon(tmp_path, scenario, '[cache]\ndefault_ttl = "1m"\n')


def test_learning_header_irrelevant_after_evidence(tmp_path):
    def req(path, ua):
        return tflow.tflow(req=tutils.treq(path=path, headers=((b"user-agent", ua),)))

    async def scenario(addon):
        for p in (b"/a", b"/b", b"/c"):
            await roundtrip(addon, req(p, b"tool-1"), resp(b"same " + p))
            await roundtrip(addon, req(p, b"tool-2"), resp(b"same " + p))
        assert addon.learned.get("address") == frozenset({"user-agent"})
        third = req(b"/b", b"tool-3")
        assert await roundtrip(addon, third, resp(b"mai")) == "learned_hit"
        assert third.response.raw_content == b"same /b"
        rules = {r["header"]: r for r in db(addon, addon.store.learning_rules, addon.cfg.learning)}
        assert rules["user-agent"]["status"] == "learned" and rules["user-agent"]["paths"] == 3

    run_addon(tmp_path, scenario)


def test_learning_respects_vary_and_differences(tmp_path):
    def req(path, lang):
        return tflow.tflow(req=tutils.treq(path=path, headers=((b"accept-language", lang),)))

    async def scenario(addon):
        vary = ((b"content-type", b"text/plain"), (b"vary", b"Accept-Language"))
        for p in (b"/a", b"/b", b"/c", b"/d"):
            await roundtrip(addon, req(p, b"it"), resp(b"x", vary))
            await roundtrip(addon, req(p, b"en"), resp(b"x", vary))
        assert "address" not in addon.learned
        rules = {r["header"]: r["status"] for r in db(addon, addon.store.learning_rules, addon.cfg.learning)}
        assert rules["accept-language"] == "blocked_vary"

    run_addon(tmp_path, scenario)


def test_coalescing_identical_inflight_requests(tmp_path):
    async def scenario(addon):
        leader, follower = tflow.tflow(), tflow.tflow()
        await addon.request(leader)
        assert leader.response is None
        waiting = asyncio.create_task(addon.request(follower))
        await asyncio.sleep(0.05)
        assert not waiting.done(), "la seconda richiesta identica attende la prima"
        leader.response = resp(b"unica")
        addon.response(leader)
        await waiting
        assert follower.response.raw_content == b"unica"
        assert follower.metadata["proxyrecon"] == "hit"

    run_addon(tmp_path, scenario)


def test_dns_cache_hit_keeps_query_id(tmp_path):
    async def scenario(addon):
        first = tflow.tdnsflow()
        await addon.dns_request(first)
        assert first.response is None
        first.response = tutils.tdnsresp()
        addon.dns_response(first)
        flush(addon)
        second = tflow.tdnsflow()
        second.request.id = 4242
        await addon.dns_request(second)
        assert second.metadata["proxyrecon"] == "hit"
        assert second.response.id == 4242
        assert [a.data for a in second.response.answers] == [a.data for a in first.response.answers]

    run_addon(tmp_path, scenario, "[dns]\nrespect_ttl = false\n")


def question(n=1, name="crt.sh", kind=dns.types.A):
    flow = tflow.tdnsflow()
    flow.request.id = n
    flow.request.questions = [dns.Question(name, kind, dns.classes.IN)]
    return flow


def answer(addon, flow, code=dns.response_codes.NOERROR, **kw):
    flow.response = tutils.tdnsresp(**{"questions": flow.request.questions, "response_code": code, **kw})
    addon.dns_response(flow)


def test_same_dns_question_in_flight_is_asked_once(tmp_path):
    """8 container avviati insieme chiedono gli stessi nomi nello stesso istante."""
    async def scenario(addon):
        for outcome in ("miss", "refresh"):  # anche quando la risposta salvata è scaduta
            leader, *others = [question(n, name) for n, name in enumerate(["crt.sh", "CRT.sh"] * 4)]
            await addon.dns_request(leader)
            waiting = [asyncio.create_task(addon.dns_request(f)) for f in others]
            await asyncio.sleep(0.05)
            assert leader.metadata["proxyrecon"] == outcome and not any(w.done() for w in waiting)
            answer(addon, leader)
            await asyncio.gather(*waiting)
            assert {f.metadata["proxyrecon"] for f in others} == {"hit"}
            assert [(f.response.id, f.response.question.name) for f in others] == [(f.request.id, f.request.question.name) for f in others]
            assert not addon.inflight and not addon.leaders
            later(addon, 3600)

    run_addon(tmp_path, scenario)


@pytest.mark.parametrize(("limit", "extra"), [(0.3, ""), (30, "[cache]\ncoalesce_timeout = 0.3\n")])
def test_dns_question_goes_on_without_its_leader(tmp_path, monkeypatch, limit, extra):
    """Se la domanda uguale già in corso fallisce, o non riceve risposta, chi aspettava fa la sua."""
    monkeypatch.setattr(engine, "DNS_WAIT_SECONDS", limit)
    ends = {"errore.example": lambda addon, f: addon.dns_error(f),
            "servfail.example": lambda addon, f: answer(addon, f, dns.response_codes.SERVFAIL),
            "troncata.example": lambda addon, f: answer(addon, f, truncation=True),
            "muto.example": lambda addon, f: None}

    async def scenario(addon):
        for name, end in ends.items():
            leader, waiter = question(name=name), question(name=name)
            await addon.dns_request(leader)
            started = time.monotonic()
            waiting = asyncio.create_task(addon.dns_request(waiter))
            await asyncio.sleep(0.05)
            end(addon, leader)
            await waiting
            assert waiter.response is None and waiter.metadata["proxyrecon"] == "miss"
            elapsed = time.monotonic() - started
            assert 0.25 < elapsed < 1 if name == "muto.example" else elapsed < 0.2

    run_addon(tmp_path, scenario, extra)


@pytest.mark.parametrize(("kinds", "extra"), [
    ((dns.types.TXT, dns.types.NS, dns.types.MX, dns.types.CNAME), ""),
    ((dns.types.A, dns.types.AAAA), "[cache]\ncoalesce = false\n"),
])
def test_dns_questions_that_never_wait(tmp_path, kinds, extra):
    """Un hook in attesa ferma la connessione, che non riceve più risposte dal server: con le domande che ci passano due
    connessioni si bloccherebbero a vicenda."""
    async def scenario(addon):
        for kind in kinds:
            for n in range(2):
                flow = question(n, kind=kind)
                await asyncio.wait_for(addon.dns_request(flow), 0.2)
                assert flow.metadata["proxyrecon"] == "miss"
        assert not addon.inflight

    run_addon(tmp_path, scenario, extra)


def test_answer_to_another_dns_question_is_not_saved(tmp_path):
    """Stesso ID per due domande in corso sulla stessa connessione: mitmproxy usa un solo flusso per entrambe."""
    async def scenario(addon):
        flow = question(name="uno.example", kind=dns.types.TXT)
        await addon.dns_request(flow)
        first, second = flow.request, question(name="due.example", kind=dns.types.TXT).request
        flow.request = second
        await addon.dns_request(flow)
        for asked in (first, second):
            answer(addon, flow, questions=asked.questions)
        flush(addon)
        saved = db(addon, lambda: addon.store.conn.execute("SELECT url, resp_body FROM entries").fetchall())
        assert [(r["url"], dns.DNSMessage.unpack(r["resp_body"]).question.name) for r in saved] == [("dns:due.example?type=TXT", "due.example")]

    run_addon(tmp_path, scenario)


def test_real_dns_simultaneous_clients_and_reused_id(tmp_path, monkeypatch):
    asked = []

    async def resolve(self, query):
        asked.append(query.question.name)
        await asyncio.sleep(0.3)
        return query.succeed([dns.ResourceRecord.A(query.question.name, ipaddress.IPv4Address("10.0.0.1"))])

    monkeypatch.setattr(dns_resolver.DnsResolver, "resolve", resolve)

    def talk(port):
        clients = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(20)]

        def send(client, n, name):
            client.sendto(question(n, name).request.packed, ("127.0.0.1", port))

        def receive(client):
            client.settimeout(5)
            msg = dns.DNSMessage.unpack(client.recv(512))
            return msg.id, msg.question.name, len(msg.answers)

        try:
            for n, client in enumerate(clients):
                send(client, n, "crt.sh")
            assert [receive(c) for c in clients] == [(n, "crt.sh", 1) for n in range(20)]
            assert asked == ["crt.sh"]
            for name in ("a.example", "b.example"):  # sulla stessa connessione, con lo stesso ID
                send(clients[0], 7, name)
                assert receive(clients[0]) == (7, name, 1)
        finally:
            for client in clients:
                client.close()

    run_real_proxy(tmp_path, "dns", talk)


def test_har_export_import_roundtrip(tmp_path):
    async def fill(addon):
        await roundtrip(addon, tflow.tflow(), resp(b"dal har", ((b"content-type", b"text/plain"),)))

    run_addon(tmp_path, fill)
    cfg = load_config(write_config(tmp_path))
    client = create_app(cfg, ProxyController(cfg)).test_client()
    base = {"base_url": "http://127.0.0.1:8090"}
    har = client.get("/api/export.har", **base).get_json()
    assert len(har["log"]["entries"]) == 1

    assert client.post("/api/entries/clear", json={}, headers={"X-ProxyRecon": "1"}, **base).get_json()["deleted"] == 1
    res = client.post("/api/import", data=json.dumps(har), headers={"X-ProxyRecon": "1"}, **base).get_json()
    assert res["imported"] == 1
    items = client.get("/api/entries?scope=import", **base).get_json()["items"]
    assert len(items) == 1 and items[0]["url"].startswith("http://address:22/path")
    assert client.post("/api/entries/clear", json={}, **base).status_code == 403, "POST senza header anti-CSRF"


def test_store_initialize_moves_v1_database_aside(tmp_path):
    import sqlite3
    db = tmp_path / "cache.db"
    old = sqlite3.connect(db)
    old.execute("CREATE TABLE entries (id INTEGER PRIMARY KEY)")
    old.commit()
    old.close()
    Store.initialize(db)
    assert (tmp_path / "cache.db.v1.bak").exists()
    s = Store(db)
    assert s.stats()["stored"] == 0
    s.close()


def test_addon_module_exposes_no_stray_hooks():
    # mitmproxy tratta anche le funzioni globali dello script come hook: un import
    # come "from flows import dns_response" verrebbe chiamato a ogni risposta DNS.
    # Si carica come fa lui, fuori da sys.modules: una @dataclass nello script fermava il motore.
    from mitmproxy import hooks
    from mitmproxy.addons.script import load_script
    module = load_script(engine.__file__)
    assert module is not None
    stray = {name for name in hooks.all_hooks if callable(getattr(module, name, None))}
    assert not stray, f"funzioni globali con nome di hook: {stray}"


def test_replay_adds_content_length_when_missing(tmp_path):
    """Risposta HTTP/2 senza Content-Length servita poi a un client HTTP/1.1."""
    def h2(body, status=200):
        r = resp(body, ((b"content-type", b"text/html"),), status)
        r.http_version = "HTTP/2.0"
        return r

    async def scenario(addon):
        await roundtrip(addon, tflow.tflow(), h2(b"corpo"))
        hit = tflow.tflow()
        assert await roundtrip(addon, hit, resp(b"mai")) == "hit"
        assert hit.response.headers["content-length"] == "5" and hit.response.raw_content == b"corpo"

        head = lambda: tflow.tflow(req=tutils.treq(method=b"HEAD"))
        await roundtrip(addon, head(), h2(b""))
        hit = head()
        assert await roundtrip(addon, hit, resp(b"mai")) == "hit"
        assert "content-length" not in hit.response.headers  # HEAD: la lunghezza è quella del GET

        nocontent = lambda: tflow.tflow(req=tutils.treq(path=b"/204"))
        await roundtrip(addon, nocontent(), h2(b"", 204))
        hit = nocontent()
        assert await roundtrip(addon, hit, resp(b"mai")) == "hit"
        assert "content-length" not in hit.response.headers

    run_addon(tmp_path, scenario)


def test_learned_hit_uses_freshest_entry(tmp_path):
    """Con un TTL, la voce più usata può essere scaduta mentre un'altra della stessa risorsa è fresca."""
    def req(ua):
        return tflow.tflow(req=tutils.treq(path=b"/b", headers=((b"user-agent", ua),)))

    async def scenario(addon):
        for p in (b"/a", b"/b", b"/c"):
            for ua in (b"tool-1", b"tool-2"):
                await roundtrip(addon, tflow.tflow(req=tutils.treq(path=p, headers=((b"user-agent", ua),))), resp(b"same " + p))
        assert await roundtrip(addon, req(b"tool-3"), resp(b"mai")) == "learned_hit"
        flush(addon)
        db(addon, lambda: addon.store.conn.execute("UPDATE entries SET created_at = created_at - 3600") and addon.store.conn.commit())
        assert await roundtrip(addon, req(b"tool-4"), resp(b"same /b")) == "forwarded"  # tutte scadute
        assert await roundtrip(addon, req(b"tool-5"), resp(b"mai")) == "learned_hit"  # usa quella appena salvata

    run_addon(tmp_path, scenario, '[cache]\ndefault_ttl = "10m"\n')


def test_coalescing_waiter_gets_its_leaders_response(tmp_path):
    """Un altro flusso prende il posto del leader in inflight: chi aspettava il primo riceve comunque la risposta."""
    async def scenario(addon):
        leader, waiter, other = tflow.tflow(), tflow.tflow(), tflow.tflow()
        await addon.request(leader)
        waiting = asyncio.create_task(addon.request(waiter))
        await asyncio.sleep(0.05)
        addon._lead(other, leader.metadata["proxyrecon_key"])
        leader.response = resp(b"dal leader")
        addon.response(leader)
        await asyncio.wait_for(waiting, 2)
        assert waiter.response.raw_content == b"dal leader"
        assert addon.leaders.keys() == {other.id}

    run_addon(tmp_path, scenario)


def test_never_learn_covers_ip_spoofing_headers():
    for h in ("x-forwarded-for", "forwarded", "x-client-ip", "true-client-ip", "x-originating-ip", "x-custom-ip-authorization"):
        assert h in DEFAULT_NEVER_LEARN
    assert load_config("config.example.toml").learning.never_learn == DEFAULT_NEVER_LEARN


def test_port_owner_distinguishes_engine_from_other_processes(tmp_path, monkeypatch):
    ctrl = ProxyController(load_config(write_config(tmp_path)))
    me = os.geteuid()
    monkeypatch.setattr("proxyrecon.controller._listeners", lambda: {3129: {me}, 3130: {me + 1}})
    assert ctrl._port_owners([3129, 3130, 3131]) == (set(), {3129, 3130})  # motore spento: sono di altri
    ctrl.proc = SimpleNamespace(poll=lambda: None)
    try:
        assert ctrl._port_owners([3129, 3130, 3131]) == ({3129}, {3130})
        with pytest.raises(ControllerError, match="3130"):
            ctrl._check_ports_free([3129, 3130])
    finally:
        ctrl.proc = None


def test_listeners_reads_owner_uid():
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        assert os.geteuid() in _listeners()[srv.getsockname()[1]]


def test_temporary_errors_are_not_cached(tmp_path):
    def req(path):
        return tflow.tflow(req=tutils.treq(path=path))

    async def scenario(addon):
        for path, status in ((b"/down", 503), (b"/slow", 429)):
            assert await roundtrip(addon, req(path), resp(b"errore", status=status)) == "forwarded"
            assert await roundtrip(addon, req(path), resp(b"errore", status=status)) == "forwarded"
        assert await roundtrip(addon, req(b"/down"), resp(b"tornato")) == "forwarded"
        hit = req(b"/down")
        assert await roundtrip(addon, hit, resp(b"mai")) == "hit" and hit.response.raw_content == b"tornato"

        await roundtrip(addon, req(b"/missing"), resp(b"404", status=404))  # 4xx stabili: in cache
        assert await roundtrip(addon, req(b"/missing"), resp(b"mai")) == "hit"

        addon.skip_status = frozenset()  # voce di errore salvata da una versione precedente
        await roundtrip(addon, req(b"/old"), resp(b"vecchio 502", status=502))
        addon.skip_status = parse_status_set(addon.cfg.cache.skip_status)
        assert await roundtrip(addon, req(b"/old"), resp(b"nuovo")) == "forwarded"
        hit = req(b"/old")
        assert await roundtrip(addon, hit, resp(b"mai")) == "hit" and hit.response.raw_content == b"nuovo"

        leader, follower = req(b"/busy"), req(b"/busy")  # chi era in coda riprova da sé
        await addon.request(leader)
        waiting = asyncio.create_task(addon.request(follower))
        await asyncio.sleep(0.05)
        leader.response = resp(b"errore", status=500)
        addon.response(leader)
        await asyncio.wait_for(waiting, 2)
        assert follower.response is None

    run_addon(tmp_path, scenario)


def test_skip_status_parsing():
    codes = parse_status_set(["5xx", 429])
    assert {500, 503, 599, 429} <= codes and 404 not in codes and 200 not in codes
    with pytest.raises(ValueError):
        parse_status_set(["6xx"])


def test_dns_servfail_not_cached(tmp_path):
    async def scenario(addon):
        first = tflow.tdnsflow()
        await addon.dns_request(first)
        first.response = tutils.tdnsresp()
        first.response.response_code = dns.response_codes.SERVFAIL
        addon.dns_response(first)
        flush(addon)
        second = tflow.tdnsflow()
        await addon.dns_request(second)
        assert second.response is None and second.metadata["proxyrecon"] == "miss"

    run_addon(tmp_path, scenario)


def to_ip(ip, name, path=b"/", **kw):
    """Richiesta di uno scope trasparente: connessione a un IP, nome nell'header Host."""
    headers = ((b"host", name.encode()), *kw.pop("headers", ()))
    return tflow.tflow(req=tutils.treq(host=ip, port=80, authority=b"", path=path, headers=headers, **kw))


def test_same_host_on_another_address_is_another_request(tmp_path):
    async def scenario(addon):
        await roundtrip(addon, to_ip("104.16.0.1", "target.com"), resp(b"cdn"))
        origin = to_ip("10.10.10.5", "target.com")
        assert await roundtrip(addon, origin, resp(b"origin")) == "forwarded" and origin.response.raw_content == b"origin"
        assert await roundtrip(addon, to_ip("10.10.10.5", "target.com"), resp(b"mai")) == "hit"

        # Indirizzi che il DNS associa allo stesso nome: è lo stesso server.
        q = tflow.tdnsflow()
        await addon.dns_request(q)
        q.response = tutils.tdnsresp()  # dns.google -> 8.8.8.8, 8.8.4.4
        addon.dns_response(q)
        assert await roundtrip(addon, to_ip("8.8.8.8", "dns.google"), resp(b"x")) == "forwarded"
        assert await roundtrip(addon, to_ip("8.8.4.4", "dns.google"), resp(b"mai")) == "hit"
        assert {r["host"] for r in db(addon, addon.store.hosts, {})} == {"target.com@104.16.0.1", "target.com@10.10.10.5", "dns.google"}

    run_addon(tmp_path, scenario, "[dns]\nrespect_ttl = false\n")


def test_international_names_are_one_host(tmp_path):
    uni, puny = "münchen.de", "xn--mnchen-3ya.de"  # come arriva dal DNS e come arriva in Host
    for pattern in (uni, puny, "." + uni, f"https://{uni}/x"):
        assert HostPatterns([pattern]).match(uni) and HostPatterns([pattern]).match(puny), pattern
    assert HostPatterns(["*." + uni]).match("www." + puny)

    async def scenario(addon):
        q = tflow.tdnsflow()
        await addon.dns_request(q)
        q.response = tutils.tdnsresp(questions=[dns.Question(uni, dns.types.A, dns.classes.IN)])
        addon.dns_response(q)
        assert await roundtrip(addon, to_ip("8.8.8.8", puny), resp(b"x")) == "forwarded"
        assert await roundtrip(addon, to_ip("8.8.4.4", puny), resp(b"mai")) == "hit"
        assert await roundtrip(addon, to_ip(uni, puny), resp(b"mai")) == "hit"  # proxy esplicito

    run_addon(tmp_path, scenario)


def test_target_network_matches_contacted_address(tmp_path):
    async def scenario(addon):
        inside, outside = to_ip("10.10.10.5", "target.htb"), to_ip("1.2.3.4", "altro.com")
        await addon.request(inside)
        await addon.request(outside)
        assert inside.metadata["proxyrecon"] == "miss" and "proxyrecon" not in outside.metadata

    run_addon(tmp_path, scenario, '[cache]\ninclude_hosts = ["10.10.10.0/24"]\n')


def test_learning_needs_different_endpoints(tmp_path):
    async def scenario(addon):
        for q in (b"1", b"2", b"3", b"4"):
            for v in (b"a", b"b"):
                await roundtrip(addon, tflow.tflow(req=tutils.treq(path=b"/cerca?q=" + q, headers=((b"x-debug", v),))), resp(b"uguale"))
        assert not addon.learned

    run_addon(tmp_path, scenario)


def test_learned_rule_not_used_where_it_could_be_wrong(tmp_path):
    def req(path, ua):
        return tflow.tflow(req=tutils.treq(path=path, headers=((b"user-agent", ua),)))

    async def scenario(addon):
        # /home risponde in modo diverso, ma cambiano due header insieme: non si sa di chi è la colpa.
        for ua, lang in ((b"u1", b"it"), (b"u2", b"en")):
            f = tflow.tflow(req=tutils.treq(path=b"/home", headers=((b"user-agent", ua), (b"accept-language", lang))))
            await roundtrip(addon, f, resp(b"home " + lang))
        for p in (b"/a", b"/b", b"/c"):
            for ua, lang in ((b"u1", b"it"), (b"u2", b"en")):
                f = tflow.tflow(req=tutils.treq(path=p, headers=((b"user-agent", ua), (b"accept-language", lang))))
                await roundtrip(addon, f, resp(b"uguale " + p))
        assert addon.learned["address"] == {"user-agent", "accept-language"}
        third = tflow.tflow(req=tutils.treq(path=b"/home", headers=((b"user-agent", b"u3"), (b"accept-language", b"de"))))
        assert await roundtrip(addon, third, resp(b"home de")) == "forwarded"

        await roundtrip(addon, req(b"/admin", b"u1"), resp(b"negato", status=403))
        assert await roundtrip(addon, req(b"/admin", b"u2"), resp(b"dentro")) == "forwarded"
        assert await roundtrip(addon, req(b"/admin", b"u1"), resp(b"mai")) == "hit"  # identica: resta in cache

    run_addon(tmp_path, scenario)


def test_unreadable_target_file_never_means_everything(tmp_path):
    cfg = load_config(write_config(tmp_path, f'[cache]\ninclude_file = "{tmp_path}/target.txt"\n')).cache
    t = TargetScope(cfg)
    assert not t.allows("google.com") and not t.allows("target.com") and "nulla va in cache" in t.error
    (tmp_path / "target.txt").write_text("target.com\n")
    t.reload()
    assert t.allows("target.com") and not t.allows("google.com") and not t.error
    (tmp_path / "target.txt").unlink()
    t.reload()
    assert t.allows("target.com") and not t.allows("google.com") and "ultima versione" in t.error


def test_dns_over_https_expires_with_its_ttl(tmp_path):
    def req():
        return tflow.tflow(req=tutils.treq(method=b"POST", path=b"/dns-query", content=b"q"))

    async def scenario(addon):
        doh = resp(tutils.tdnsresp().packed, ((b"content-type", b"application/dns-message"),))
        await roundtrip(addon, req(), doh)
        assert await roundtrip(addon, req(), resp(b"mai")) == "hit"
        assert "dns.google" not in addon.addrs  # un DoH qualsiasi non decide di chi è un indirizzo
        db(addon, lambda: addon.store.conn.execute("UPDATE entries SET created_at = created_at - 3600") and addon.store.conn.commit())
        assert await roundtrip(addon, req(), resp(b"nuova")) == "forwarded"

        as_json = lambda: tflow.tflow(req=tutils.treq(path=b"/resolve?name=x"))
        await roundtrip(addon, as_json(), resp(b'{"Answer": []}', ((b"content-type", b"application/dns-json"),)))
        ttls = db(addon, lambda: [r[0] for r in addon.store.conn.execute("SELECT ttl FROM entries WHERE url LIKE '%/resolve%'")])
        assert ttls == [addon.cfg.dns.negative_ttl]

    run_addon(tmp_path, scenario)


def test_ntlm_connections_are_passed_through(tmp_path):
    async def scenario(addon):
        first = tflow.tflow(req=tutils.treq(headers=((b"authorization", b"NTLM TlRMTVNTUAAB"),)))
        await addon.request(first)
        after = tflow.tflow()  # stessa connessione, già autenticata: nessun header, ma risposta personale
        after.client_conn = first.client_conn
        await addon.request(after)
        other = tflow.tflow()
        await addon.request(other)
        assert "proxyrecon" not in first.metadata and "proxyrecon" not in after.metadata and other.metadata["proxyrecon"] == "miss"
        addon.client_disconnected(first.client_conn)
        assert not addon.conn_auth

    run_addon(tmp_path, scenario)


def test_body_preview_is_bounded():
    bomb = zlib.compress(b"\0" * (4 * DECODE_LIMIT), 9)
    shown = render_body(bomb, [["Content-Encoding", "deflate"], ["Content-Type", "text/plain"]])
    assert shown["decoded_size"] <= DECODE_LIMIT and shown["truncated"]
    assert render_body(zlib.compress(b"ciao"), [["content-encoding", "deflate"], ["content-type", "text/plain"]])["text"] == "ciao"
    assert "decode_error" in render_body(b"rotto", [["content-encoding", "gzip"]])


def test_har_import_skips_unusable_entries(tmp_path):
    def entry(path, status, content, version="http/2.0"):
        return {"startedDateTime": "2026-12-23T10:00:00.000Z", "time": 1,
                "request": {"method": "GET", "url": f"http://t.test{path}", "httpVersion": version, "headers": []},
                "response": {"status": status, "httpVersion": version, "headers": [], "content": content}}

    cfg = load_config(write_config(tmp_path))
    Store.initialize(cfg.db_path)
    client = create_app(cfg, ProxyController(cfg)).test_client()
    data = {"log": {"entries": [entry("/annullata", 0, {"size": 0}), entry("/senza-body", 200, {"size": 5000}),
                                entry("/buona", 200, {"size": 4, "text": "ciao"}), entry("/vuota", 204, {"size": 0})]}}
    opts = {"headers": {"X-ProxyRecon": "1"}, "base_url": "http://127.0.0.1:8090"}
    assert client.post("/api/import", data=json.dumps(data), **opts).get_json() == {"ok": True, "imported": 2, "skipped": 2}

    async def scenario(addon):
        f = tflow.tflow(req=tutils.treq(host="t.test", port=80, authority=b"", path=b"/buona", headers=(), content=b""))
        assert await roundtrip(addon, f, resp(b"mai")) == "hit"
        assert f.response.is_http2  # riconosciuta da mitmproxy, che la converte per i client HTTP/1.1

    run_addon(tmp_path, scenario)


def test_clear_rejects_bad_json_and_frees_disk(tmp_path):
    async def fill(addon):
        for i in range(8):
            await roundtrip(addon, tflow.tflow(req=tutils.treq(path=b"/%d" % i)), resp(os.urandom(300_000)))

    run_addon(tmp_path, fill)
    cfg = load_config(write_config(tmp_path))
    client = create_app(cfg, ProxyController(cfg)).test_client()
    opts = {"headers": {"X-ProxyRecon": "1"}, "base_url": "http://127.0.0.1:8090", "content_type": "application/json"}
    assert client.post("/api/entries/clear", data='{"host": "x"', **opts).status_code == 400
    assert cfg.db_path.stat().st_size > 2_000_000
    assert client.post("/api/entries/clear", data="{}", **opts).get_json()["deleted"] == 8
    assert cfg.db_path.stat().st_size < 200_000


# ---- apprendimento sulle pagine dinamiche e con i tool di recon ----

BROWSERS = [b"Mozilla/5.0 (X11; Linux x86_64; rv:%d.0) Gecko/20100101 Firefox/%d.0" % (n, n) for n in range(100, 140)]


def dork(n, q=b"site:target.com", host=b"cerca.example"):
    """La stessa ricerca con uno User-Agent diverso: un solo percorso, come motori e fonti passive."""
    agent = BROWSERS[n] if isinstance(n, int) else n
    return tflow.tflow(req=tutils.treq(host=host.decode(), path=b"/search?q=" + q, headers=((b"user-agent", agent),)))


def results(text=b"admin login backup portal", n=0):
    """Una pagina di risultati: nonce, ID e tempi cambiano a ogni risposta, il testo no."""
    html = (b"<html><head><script nonce='x%dKq'>var t=%d</script></head><body><!-- %d --><h1>Risultati</h1>"
            b"<a href='/r?id=%d'>%s</a><p>Trovati in 0.%d secondi</p></body></html>") % (n, n * 7919, n, n * 104729, text, n)
    return resp(html, ((b"content-type", b"text/html; charset=utf-8"),))


def later(addon, seconds=120):
    flush(addon)
    db(addon, lambda: addon.store.conn.execute("UPDATE entries SET created_at = created_at - ?", (seconds,)) and addon.store.conn.commit())


def rule(addon, host="cerca.example", header="user-agent"):
    return {(r["host"], r["header"]): r["status"] for r in db(addon, addon.store.learning_rules, addon.cfg.learning)}.get((host, header))


def test_ordinary_agents_are_told_from_payloads():
    def ordinary(agent):
        return ordinary_agent([(b"User-Agent", agent)])

    for agent in (b"curl/8.5.0", b"python-requests/2.32.3", b"Go-http-client/2.0", b"scanner/1.0 (+https://example.com)", b"Opera/7.51 (Windows NT 5.1; U) [en]",
                  b"Mozilla/5.0 (Linux; U; Android 1.6; en-us) AppleWebKit/528.5  (KHTML, like Gecko) Version/3.1.2 Mobile Safari/525.20.1",
                  b"Mozilla/5.0 (Linux; Android 12; Pixel 4a (5G)) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/101.0.4951.61 Mobile Safari/537.36",
                  b"Mozilla/5.0 (Linux; U; en-us; KFTT) AppleWebKit/535.19 (KHTML, like Gecko) Silk/2.1 Safari/535.19 Silk-Accelerated=true"):
        assert ordinary(agent), agent
    for agent in (b"${jndi:ldap://x/a}", b"Mozilla/5.0' OR '1'='1", b"Mozilla/5.0 OR 1=1", b"Mozilla/5.0 AND SLEEP(5)", b"Mozilla/5.0 (X11) AND (SELECT(SLEEP(5)))",
                  b"Mozilla/5.0;id", b"Mozilla/5.0 | id", b"() { :; }; id", b"../../etc/passwd", b"<script>alert(1)</script>", b"{{7*7}}",
                  b"Mozilla/5.0 root@x.example.com", b"http://x.example.com/", b"Mozilla/5.0 (compatible; Googlebot/2.1)", b""):
        assert not ordinary(agent), agent


def test_random_agents_are_learned_on_one_dynamic_endpoint(tmp_path):
    async def scenario(addon):
        for n in range(3):
            assert await roundtrip(addon, dork(n), results(n=n)) == "forwarded"
            later(addon)
        assert rule(addon) == "learned"
        again = dork(3)
        assert await roundtrip(addon, again, resp(b"mai")) == "learned_hit" and b"Trovati in 0.2 " in again.response.content
        # Vale per tutto l'host: un'altra ricerca parte una volta sola.
        assert await roundtrip(addon, dork(4, b"altro"), results(b"altri risultati", 4)) == "forwarded"
        assert await roundtrip(addon, dork(5, b"altro"), resp(b"mai")) == "learned_hit"

        # Un payload o un crawler nello User-Agent arriva sempre al server, e la sua risposta resta sua.
        for agent in (b"${jndi:ldap://x/a}", b"Mozilla/5.0' OR SLEEP(5)-- -", b"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"):
            assert await roundtrip(addon, dork(agent), resp(b"solo per " + agent)) == "forwarded"
        after = dork(6)
        assert await roundtrip(addon, after, resp(b"mai")) == "learned_hit" and b"admin login" in after.response.content

    run_addon(tmp_path, scenario)


def test_fuzzing_the_agent_teaches_nothing(tmp_path):
    async def scenario(addon):
        await roundtrip(addon, dork(0), resp(b"normale"))
        later(addon)
        for n in range(1, 30):  # raffica sulla stessa risorsa: uno di questi potrebbe cambiare la risposta
            assert await roundtrip(addon, dork(n), resp(b"normale")) == "forwarded"
        assert rule(addon) == "candidate"

    run_addon(tmp_path, scenario)


def test_block_button_reaches_the_engine(tmp_path, monkeypatch):
    """Blocca nel pannello: da subito ogni User-Agent arriva al server. Sblocca: si torna alla cache."""
    monkeypatch.setattr(engine, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(engine, "LEARNED_REFRESH_SECONDS", 0)
    cfg = load_config(write_config(tmp_path))
    client = create_app(cfg, ProxyController(cfg)).test_client()

    def press(blocked):
        body = {"host": "cerca.example", "header": "user-agent", "blocked": blocked}
        res = client.post("/api/learning/block", json=body, headers={"X-ProxyRecon": "1"}, base_url="http://127.0.0.1:8090")
        assert res.get_json() == {"ok": True}

    async def scenario(addon):
        poll = asyncio.create_task(addon._poll())
        for n in range(3):
            await roundtrip(addon, dork(n), results(n=n))
            later(addon)
        assert await roundtrip(addon, dork(3), resp(b"mai")) == "learned_hit"
        press(True)
        assert await roundtrip(addon, dork(4), results(n=4)) == "forwarded"
        await asyncio.sleep(0.2)
        assert await roundtrip(addon, dork(5), results(n=5)) == "forwarded"
        press(False)
        await asyncio.sleep(0.2)
        assert await roundtrip(addon, dork(6), resp(b"mai")) == "learned_hit"
        poll.cancel()

    run_addon(tmp_path, scenario)


def test_entry_deleted_from_the_panel_while_being_compared(tmp_path):
    async def scenario(addon):
        await roundtrip(addon, dork(0), results(n=0))
        compare, outcome = addon.store._compare, []

        def after_delete(entry_id, *rest):
            addon.store.delete_entries(entry_id=entry_id)
            outcome.append(compare(entry_id, *rest))

        addon.store._compare = after_delete
        await roundtrip(addon, dork(1), results(n=1))
        assert outcome == [None] and rule(addon) is None

    run_addon(tmp_path, scenario)


def test_agent_that_matters_or_random_results_are_not_learned(tmp_path):
    async def scenario(addon):
        texts = [b"versione completa con menu e articoli", b"versione mobile", b"versione completa con menu e articoli", b"accesso negato ai bot"]
        for n in range(8):
            await roundtrip(addon, dork(n, host=b"sito.example"), results(texts[n % 4], n))
            await roundtrip(addon, dork(n, host=b"casuale.example"), results(b" ".join(b"parola" + bytes([97 + n]) * (i + 1) for i in range(9)), n))
            await roundtrip(addon, dork(n, host=b"stato.example"), results(n=n) if n % 2 else resp(b"", status=404))
            later(addon)
        assert {rule(addon, h) for h in ("sito.example", "casuale.example", "stato.example")} == {"relevant"}

    run_addon(tmp_path, scenario)


def test_random_sample_of_a_long_list_says_nothing_about_the_agent(tmp_path):
    """Come api.subdomain.center: di un dominio piccolo dà tutti i nomi, mescolati; di uno grande 500 a caso."""
    def names(count, seed, order=0):
        rnd = random.Random(seed)
        found = ["".join(rnd.choices("abcdefghij", k=8)) + ".example.com" for _ in range(count)]
        random.Random(order).shuffle(found)
        return resp(json.dumps(found).encode(), ((b"content-type", b"application/json"),))

    async def scenario(addon):
        for n in range(4):
            assert await roundtrip(addon, dork(n, b"grande"), names(500, seed=n)) == "forwarded"
            later(addon)
        assert rule(addon) is None
        for n in range(3):
            await roundtrip(addon, dork(n, b"piccolo"), names(20, seed=99, order=n))
            later(addon)
        assert rule(addon) == "learned"
        assert await roundtrip(addon, dork(9, b"grande"), resp(b"mai")) == "learned_hit"
        for n, count in enumerate((0, 100)):  # a un client l'API dà meno nomi: lo User-Agent conta
            await roundtrip(addon, dork(n, host=b"api.example"), names(count, seed=n))
        assert rule(addon, "api.example") == "relevant"

    run_addon(tmp_path, scenario)


def test_upgrade_drops_evidence_collected_with_the_old_rules(tmp_path):
    db_path = tmp_path / "cache.db"
    for version in ("2", "3"):
        Store.initialize(db_path)
        store = Store(db_path)
        store.conn.executemany("INSERT OR IGNORE INTO learn_obs VALUES ('h', ?, ?, 0, 1)",
                               [("user-agent", "risorsa"), ("accept", "__vary__")])
        store.set_user_block("h", "x-prova", True)
        store.set_meta("schema", version)
        store.close()
        Store.initialize(db_path)
        store = Store(db_path)
        kept = {r[0] for r in store.conn.execute("SELECT header FROM learn_obs")}
        store.close()
        assert kept == {"accept", "x-prova"} | ({"user-agent"} if version == "3" else set())


def test_agent_that_changes_the_redirect_is_not_learned(tmp_path):
    async def scenario(addon):
        for n in range(6):
            home = b"https://m.example.com" if n % 2 else b"https://www.example.com"
            to = home + b"/it/prodotti/scarpe/corsa/uomo/estate/novita/offerte/modello/taglia/colore"
            await roundtrip(addon, dork(n), resp(b"", ((b"location", to),), 302))
            later(addon)
        assert rule(addon) == "relevant"

    run_addon(tmp_path, scenario)


def test_passing_server_error_does_not_unlearn_the_agent(tmp_path):
    async def scenario(addon):
        for n in range(4):
            await roundtrip(addon, dork(n), resp(b"uguale") if n != 1 else resp(b"Not Found", status=404))
            later(addon)
        assert rule(addon) == "relevant"  # 1 uguale, 2 diverse
        for n in range(4, 10):
            await roundtrip(addon, dork(n), resp(b"uguale"))
            later(addon)
        assert rule(addon) == "learned"
        db(addon, addon.store.set_user_block, "cerca.example", "user-agent", True)
        assert rule(addon) == "blocked_user"  # la scelta dell'utente vince sulla tolleranza

    run_addon(tmp_path, scenario)


def test_dynamic_page_does_not_block_other_headers(tmp_path):
    def req(path, v):
        return tflow.tflow(req=tutils.treq(path=path, headers=((b"x-debug", v),)))

    async def scenario(addon):
        for n, v in enumerate((b"0", b"1")):
            await roundtrip(addon, req(b"/form", v), resp(b"<input name=csrf value=%064x> Accedi" % (n + 10**60)))
        assert rule(addon, "address", "x-debug") is None  # cambia solo il token: non dice nulla
        for p in (b"/a", b"/b", b"/c"):
            for v in (b"0", b"1"):
                await roundtrip(addon, req(p, v), resp(b"uguale " + p))
        assert rule(addon, "address", "x-debug") == "learned"
        assert await roundtrip(addon, req(b"/form", b"2"), resp(b"altro token")) == "forwarded"  # qui non si deduce
        for v, saldo in ((b"0", b"100"), (b"1", b"250")):  # un numero diverso invece conta
            await roundtrip(addon, req(b"/conto", v), resp(b'{"saldo": %s}' % saldo))
        assert rule(addon, "address", "x-debug") == "relevant"

    run_addon(tmp_path, scenario)


def test_cookie_check_before_the_results_is_replayed(tmp_path):
    """Yahoo: 307 verso un controllo con token nuovi a ogni visita, che imposta un cookie, poi i risultati."""
    async def visit(addon, n):
        def step(path, cookie, response):
            flow = dork(n)
            flow.request.path = path
            if cookie:
                flow.request.headers["cookie"] = cookie
            return flow, response

        token, seen = b"%040x" % (n * 7919**9), []
        flow, answer = step("/search?q=x", None, resp(b"", ((b"location", b"/_bv/y?orig=search&c=1." + token), (b"set-cookie", b"v=1" + token)), 307))
        seen.append(await roundtrip(addon, flow, answer))
        flow, answer = step(flow.response.headers["location"], flow.response.headers["set-cookie"], resp(b"", ((b"location", b"/search?q=x"), (b"set-cookie", b"v=2" + token)), 307))
        seen.append(await roundtrip(addon, flow, answer))
        flow, answer = step(flow.response.headers["location"], flow.response.headers["set-cookie"], results(n=n))
        return [*seen, await roundtrip(addon, flow, answer)], flow.response.text

    async def scenario(addon):
        for n in range(3):
            assert (await visit(addon, n))[0] == ["forwarded"] * 3
            later(addon)
        outcome, page = await visit(addon, 3)
        assert outcome == ["learned_hit"] * 3 and "admin login" in page

    run_addon(tmp_path, scenario)


def test_block_pages_are_never_cached(tmp_path):
    cf = resp(b"Just a moment...", ((b"content-type", b"text/html"), (b"cf-mitigated", b"challenge")), 403)
    blocks = [cf, resp(b"API count exceeded - Increase Quota"), resp(b"<html><title>Captcha</title>"),
              resp(b"", ((b"x-amzn-waf-action", b"challenge"),), 202), resp(b"Verification", ((b"X-Yandex-Captcha", b"captcha"),)),
              resp(b"", ((b"Location", b"https://consent.google.com/ml?continue=https://www.google.com/search"),), 302),
              resp(b"<address>Apache Server at crt.sh Port 443</address>", status=404), resp(b"blocco mio")]

    async def scenario(addon):
        for i, page in enumerate(blocks):
            for _ in range(2):
                assert await roundtrip(addon, dork(0, b"%d" % i), page.copy()) == "forwarded", page.text
        for _ in range(2):  # un 404 normale, o una pagina che parla di captcha, restano in cache
            last = [await roundtrip(addon, dork(0, q), r) for q, r in ((b"x", resp(b"Not Found", status=404)), (b"y", resp(b"<script src=recaptcha.js></script>")))]
        assert last == ["hit", "hit"]

    text = json.dumps(Config().cache.skip_text + ["Blocco MIO"])
    run_addon(tmp_path, scenario, f"[cache]\nskip_text = {text}\n")


def test_comparisons_stay_fast_on_hostile_pages():
    start = time.perf_counter()
    for piece in (b"<script", b"<!--", b"<", b"</script ", b"a", b"a=", b"1", b"a1", b"\xc3\xa9", b"<svg><script>"):
        page = piece * (256 * 1024 // len(piece))
        same_text(page, page + b"x")
        same_but_random(page[:-9], page[:-9] + b"x")
    assert time.perf_counter() - start < 8
    assert same_text(b"<script>solo codice</script>", b"<script>altro</script>") is None
