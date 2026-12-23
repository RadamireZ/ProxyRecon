import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
from mitmproxy import dns
from mitmproxy.test import taddons, tflow, tutils

from proxyrecon.addon import ProxyReconCache
from proxyrecon.cachekey import KeyConfig, compute_key, request_parts
from proxyrecon.config import DEFAULT_NEVER_LEARN, Config, load_config, parse_status_set
from proxyrecon.controller import ProxyController
from proxyrecon.netredirect import build_rules
from proxyrecon.rules import HostPatterns, parse_ttl
from proxyrecon.store import Store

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


def test_har_export_import_roundtrip(tmp_path):
    from proxyrecon.controller import ProxyController
    from proxyrecon.web import create_app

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
    import proxyrecon.addon as module
    from mitmproxy import hooks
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


def test_port_owner_distinguishes_engine_from_other_processes(tmp_path):
    mine = socket.socket()
    mine.bind(("127.0.0.1", 0))
    mine.listen()
    other = subprocess.Popen([sys.executable, "-c", "import socket, time; s = socket.socket(); s.bind(('127.0.0.1', 0)); "
                              "s.listen(); print(s.getsockname()[1], flush=True); time.sleep(30)"], stdout=subprocess.PIPE, text=True)
    ctrl = ProxyController(load_config(write_config(tmp_path)))
    try:
        other_port, my_port = int(other.stdout.readline()), mine.getsockname()[1]
        assert ctrl._port_owners([my_port, other_port]) == (set(), {my_port, other_port})  # motore spento
        ctrl.proc = SimpleNamespace(pid=os.getpid(), poll=lambda: None)  # "motore" = questo processo
        assert ctrl._port_owners([my_port, other_port]) == ({my_port}, {other_port})
        with pytest.raises(Exception, match=str(other_port)):
            ctrl._check_ports_free([my_port, other_port])
    finally:
        ctrl.proc = None
        other.kill()
        mine.close()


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
