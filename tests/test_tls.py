"""Chi non accetta la CA passa intatto: impronte, decisione, container, e un proxy vero con handshake veri."""

import asyncio
import http.client
import http.server
import json
import os
import resource
import socket
import ssl
import threading
import time
from types import SimpleNamespace

import pytest
from cryptography import x509
from mitmproxy import certs, options, tls
from mitmproxy.proxy.context import Context
from mitmproxy.proxy.layers.tls import parse_client_hello
from mitmproxy.test import tflow
from mitmproxy.tools.dump import DumpMaster

from proxyrecon import clients
from proxyrecon.addon import ProxyReconCache
from proxyrecon.clients import Program, accepts, fingerprint
from proxyrecon.config import Config
from proxyrecon.controller import ProxyController
from proxyrecon.store import Store
from proxyrecon.web import create_app
from test_cache import db, flush, run_addon, write_config

REFUSED = "The client does not trust the proxy's certificate for x (tlsv1 alert unknown ca)"
CLOSED = "The client disconnected during the handshake. If this happens consistently for x, ..."


def hello(sni="a.example", ciphers="", alpn=()):
    """Un ClientHello vero, prodotto da OpenSSL."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    if ciphers:
        ctx.set_ciphers(ciphers)
    if alpn:
        ctx.set_alpn_protocols(alpn)
    out = ssl.MemoryBIO()
    with pytest.raises(ssl.SSLWantReadError):
        ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=sni).do_handshake()
    return parse_client_hello(out.read())


async def connect(addon, sni="a.example", ip="93.184.216.34", client_ip="127.0.0.1", **kw):
    """Il ClientHello di una nuova connessione arriva all'addon."""
    client = tflow.tclient_conn()
    client.peername = (client_ip, 40000)
    context = Context(client, options.Options())
    context.server.address = (ip, 443)
    data = tls.ClientHelloData(context, hello(sni, **kw))
    await addon.tls_clienthello(data)
    return data


def failed(addon, data, error=REFUSED):
    data.context.client.error = error
    addon.tls_failed_client(tls.TlsData(data.context.client, data.context))
    flush(addon)


def established(addon, data):
    addon.tls_established_client(tls.TlsData(data.context.client, data.context))


def requested(addon, data):
    addon.requestheaders(SimpleNamespace(client_conn=data.context.client))
    flush(addon)


def test_fingerprint_is_the_program_not_the_connection():
    fp = fingerprint(hello())
    assert fp == fingerprint(hello("un-altro-nome.molto.piu.lungo.example")) == fingerprint(hello(None)) == fingerprint(hello(alpn=["h2"]))
    assert fp != fingerprint(hello(ciphers="ECDHE-RSA-AES128-GCM-SHA256"))
    # Chrome: valori GREASE a caso e ordine delle estensioni diverso a ogni connessione
    groups = [b"\x00\x06" + g + b"\x00\x1d\x00\x17" for g in (b"\x0a\x0a", b"\xfa\xfa")]
    a = SimpleNamespace(cipher_suites=[0x1A1A, 0x1301, 0x1302], extensions=[(0x2A2A, b""), (10, groups[0]), (43, b"x"), (0, b"a")])
    b = SimpleNamespace(cipher_suites=[0xDADA, 0x1301, 0x1302], extensions=[(43, b"y"), (41, b"ripresa"), (10, groups[1]), (0x3A3A, b"")])
    assert fingerprint(a) == fingerprint(b)
    b.cipher_suites.append(0x1303)
    assert fingerprint(a) != fingerprint(b)


def test_who_accepts_the_ca():
    assert accepts({}, "curl", "a.test") is None
    assert accepts({"curl": Program(refused={"a.test"})}, "curl", "b.test") is False, "non ha la CA: vale per tutti gli host"
    pinned = {"app": Program(ok=True, refused={"a.test"})}
    assert accepts(pinned, "app", "a.test") is False and accepts(pinned, "app", "b.test") is True
    # tre programmi diversi dello stesso container rifiutano: il quarto non si prova nemmeno
    without = {n: Program(refused={"a.test"}) for n in ("git", "curl")}
    assert accepts(without, "python", "a.test") is None
    without["go"] = Program(refused={"a.test"})
    assert accepts(without, "python", "a.test") is False
    without["curl -k"] = Program(ok=True)
    assert accepts(without, "python", "a.test") is None


def test_client_without_the_ca_loses_one_connection_and_then_passes(tmp_path):
    async def scenario(addon):
        first = await connect(addon)
        assert not first.ignore_connection, "la prima connessione è una prova"
        # le altre, aperte insieme, aspettano l'esito invece di perdersi tutte
        others = [asyncio.create_task(connect(addon, f"h{i}.example")) for i in range(5)]
        await asyncio.sleep(0.05)
        assert not any(t.done() for t in others)
        failed(addon, first)
        assert all(d.ignore_connection for d in await asyncio.gather(*others))
        assert not (await connect(addon, ciphers="ECDHE-RSA-AES128-GCM-SHA256")).ignore_connection, "è un altro programma"
        flush(addon)
        [row] = db(addon, addon.store.tls_refusals)
        assert (row["name"], row["hosts"], row["ok"], row["passed"]) == ("Sistema", ["a.example"], 0, 5)
        assert addon.pending["explicit", "http", "bypass"] == 5

    run_addon(tmp_path, scenario)

    async def after_restart(addon):
        assert (await connect(addon)).ignore_connection, "se ne ricorda"
        # "Riprova" nel pannello: un altro processo scrive nel database
        [row] = db(addon, addon.store.tls_refusals)
        cfg = Config(data_dir=tmp_path)
        cfg.proxy.run_as_user = ""
        panel = create_app(cfg, ProxyController(cfg)).test_client()
        assert [p["ident"] for p in panel.get("/api/tls").json] == ["host"]
        assert panel.post("/api/tls/forget", json={"ident": row["ident"], "fp": row["fp"]}).status_code == 403
        assert panel.post("/api/tls/forget", json={"ident": row["ident"], "fp": row["fp"]}, headers={"X-ProxyRecon": "1"}).json == {"ok": True}
        assert db(addon, addon.store.changed_elsewhere) and not db(addon, addon.store.changed_elsewhere)
        addon.programs = db(addon, addon.store.tls_programs, addon.ca_version)
        assert not (await connect(addon)).ignore_connection

    run_addon(tmp_path, after_restart)


def test_client_with_the_ca_is_intercepted(tmp_path):
    async def scenario(addon):
        first = await connect(addon)
        waiting = asyncio.create_task(connect(addon, "b.example"))
        await asyncio.sleep(0.05)
        established(addon, first)
        assert not waiting.done(), "l'handshake riuscito non basta: GnuTLS verifica il certificato dopo"
        requested(addon, first)
        second = await waiting
        assert not second.ignore_connection
        # un browser chiude una connessione aperta in anticipo e mai usata: non è un rifiuto
        established(addon, second)
        addon.client_disconnected(second.context.client)
        assert not (await connect(addon, "b.example")).ignore_connection
        # ma se per un host succede sempre, senza mai una richiesta (curl senza -k, dopo curl -k), non resta bloccato
        failed(addon, await connect(addon, "b.example"), CLOSED)
        assert (await connect(addon, "b.example")).ignore_connection
        for _ in range(3):
            failed(addon, await connect(addon, "a.example"), CLOSED)
        assert not (await connect(addon, "a.example")).ignore_connection, "lì le richieste sono arrivate"
        # un'app che accetta solo il certificato vero (pinning): passa solo quell'host
        failed(addon, await connect(addon, "pinned.example"))
        assert (await connect(addon, "pinned.example")).ignore_connection
        assert not (await connect(addon, "c.example")).ignore_connection
        [row] = db(addon, addon.store.tls_refusals)
        assert (row["hosts"], row["ok"]) == (["b.example", "pinned.example"], 1)

    run_addon(tmp_path, scenario)


def test_silent_close_is_a_refusal_only_if_immediate(tmp_path):
    async def scenario(addon):
        slow = await connect(addon)
        established(addon, slow)
        addon.handshakes[slow.context.client.id].at -= 5
        addon.client_disconnected(slow.context.client)
        failed(addon, await connect(addon), "connection closed early")  # non ha nemmeno visto il certificato
        git = await connect(addon)
        assert not git.ignore_connection
        established(addon, git)
        addon.client_disconnected(git.context.client)
        assert (await connect(addon)).ignore_connection
        other = {"ciphers": "ECDHE-RSA-AES128-GCM-SHA256"}
        failed(addon, await connect(addon, **other), CLOSED)
        assert (await connect(addon, **other)).ignore_connection
        assert not addon.handshakes and not addon.probes

    run_addon(tmp_path, scenario)


def test_leader_that_says_nothing_does_not_block_the_others(tmp_path, monkeypatch):
    monkeypatch.setattr("proxyrecon.addon.PROBE_SECONDS", 0.05)

    async def scenario(addon):
        await connect(addon)  # aperta e lasciata lì
        assert not (await asyncio.wait_for(connect(addon), 1)).ignore_connection

    run_addon(tmp_path, scenario)


def test_out_of_target_https_is_not_decrypted(tmp_path):
    async def scenario(addon):
        assert not (await connect(addon, "www.target.io")).ignore_connection
        assert (await connect(addon, "altro.example")).ignore_connection
        assert (await connect(addon, "cdn.target.io")).ignore_connection
        # senza SNI il nome sta nell'header Host e può essere un target
        assert not (await connect(addon, None)).ignore_connection
        assert addon.pending["explicit", "http", "bypass"] == 2
        assert db(addon, addon.store.tls_refusals) == [], "è una scelta della configurazione, non un rifiuto"

    run_addon(tmp_path, scenario, '[cache]\ninclude_hosts = [".target.io"]\nexclude_hosts = ["cdn.target.io"]\n')


def test_new_ca_means_a_new_try(tmp_path, monkeypatch):
    bundle = tmp_path / "ca-certificates.crt"
    bundle.write_text("senza")
    monkeypatch.setattr("proxyrecon.addon.CA_BUNDLE", bundle)

    async def refuse(addon):
        failed(addon, await connect(addon))
        assert (await connect(addon)).ignore_connection

    async def still(addon):
        assert (await connect(addon)).ignore_connection

    async def again(addon):
        assert not (await connect(addon)).ignore_connection

    run_addon(tmp_path, refuse)
    run_addon(tmp_path, still)
    os.utime(bundle, (1, 1))  # trust-ca.sh lo ha riscritto
    run_addon(tmp_path, again)


def test_containers_are_told_apart_even_on_the_same_address(tmp_path, monkeypatch):
    now = {"ident": "senza-ca", "name": "ptg/tool"}
    monkeypatch.setattr(clients, "ask", lambda web, ip: dict(now) if now else None)

    async def scenario(addon):
        docker = {"client_ip": "172.17.0.2"}
        failed(addon, await connect(addon, **docker))
        assert (await connect(addon, **docker)).ignore_connection
        addon.lookups.clear()
        now["ident"] = "con-la-ca"  # stessa immagine e stesso indirizzo, ma con la CA montata
        assert not (await connect(addon, **docker)).ignore_connection
        assert [r["name"] for r in db(addon, addon.store.tls_refusals)] == ["ptg/tool"]
        addon.lookups.clear()
        now.clear()  # non è un container: vale l'indirizzo
        failed(addon, await connect(addon, client_ip="10.0.0.9"))
        assert {r["name"] for r in db(addon, addon.store.tls_refusals)} == {"ptg/tool", "10.0.0.9"}

    run_addon(tmp_path, scenario)


class FakeDocker(threading.Thread):
    """Risponde come l'API di Docker su un socket Unix."""

    def __init__(self, path):
        super().__init__(daemon=True)
        self.container = {"Id": "abc", "Image": "ptg/tool", "ImageID": "sha256:1", "Mounts": [], "Labels": {"job": "1"},
                          "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.17.0.2", "GlobalIPv6Address": ""}}}}
        self.env = ["PATH=/bin"]
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(path)
        self.sock.listen()
        self.start()

    def run(self):
        while True:
            conn, _ = self.sock.accept()
            path = conn.recv(4096).split()[1].decode()
            body = [self.container] if path == "/containers/json" else {"Config": {"Env": self.env}} if self.env is not None else {"message": "No such container"}
            data = json.dumps(body).encode()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(data) + data)
            conn.close()


def test_container_identity_survives_restarts_but_not_a_new_ca(tmp_path, monkeypatch):
    path = str(tmp_path / "docker.sock")
    monkeypatch.setattr(clients, "DOCKER_SOCKET", path)
    assert clients.container("172.17.0.2") is None, "senza Docker"
    docker = FakeDocker(path)
    first = clients.container("172.17.0.2")
    assert first["name"] == "ptg/tool" and clients.container("172.17.0.3") is None
    # un nuovo "docker run" della stessa immagine
    c = docker.container
    c.update(Id="def", Labels={"job": "2"}, Mounts=[{"Source": "/home/x/out-2", "Destination": "/out"}])
    c["NetworkSettings"]["Networks"]["bridge"]["IPAddress"] = "172.17.0.9"
    docker.env = ["PATH=/bin", "TARGET=example.com"]
    assert clients.container("172.17.0.9") == first
    # ciò che può fargli accettare la CA lo rende un altro
    c["Mounts"].append({"Source": "/etc/ssl/certs/ca-certificates.crt", "Destination": "/etc/ssl/certs/ca-certificates.crt"})
    mounted = clients.container("172.17.0.9")
    docker.env.append("REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt")
    configured = clients.container("172.17.0.9")
    c["ImageID"] = "sha256:2"
    assert len({x["ident"] for x in (first, mounted, configured, clients.container("172.17.0.9"))}) == 4
    docker.env = None  # finito mentre lo si cercava
    assert clients.container("172.17.0.9") is None


def test_engine_asks_the_panel_about_containers(tmp_path, monkeypatch):
    from werkzeug.serving import make_server
    monkeypatch.setattr(clients, "container", lambda ip: {"ident": "x", "name": "img"} if ip == "172.17.0.2" else None)
    cfg = Config(data_dir=tmp_path)
    cfg.proxy.run_as_user = ""
    server = make_server("127.0.0.1", 0, create_app(cfg, ProxyController(cfg)), threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        cfg.web.port = server.server_port
        for listen in ("127.0.0.1", "0.0.0.0"):
            cfg.web.listen = listen
            assert clients.ask(cfg.web, "172.17.0.2") == {"ident": "x", "name": "img"}
            assert clients.ask(cfg.web, "10.0.0.1") is None
    finally:
        server.shutdown()


def test_real_proxy_with_and_without_the_ca(tmp_path):
    """mitmproxy vero: i messaggi d'errore e l'ordine degli hook su cui si basa l'addon sono i suoi."""
    ca = certs.CertStore.from_store(tmp_path / "origin", "origin", 2048)
    entry = ca.get_cert("localhost", [x509.DNSName("localhost")])
    pem = tmp_path / "origin.pem"
    pem.write_bytes(entry.privatekey.private_bytes(certs.serialization.Encoding.PEM, certs.serialization.PrivateFormat.PKCS8,
                                                   certs.serialization.NoEncryption()) + entry.cert.to_pem())
    served = []

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            served.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "4")
            self.end_headers()
            self.wfile.write(b"ciao")

        def log_message(self, *args):
            pass

    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(pem)
    origin.socket = server_ctx.wrap_socket(origin.socket, server_side=True)
    threading.Thread(target=origin.serve_forever, daemon=True).start()

    def get(proxy_port, trusted, tls12=False):
        """Un client che si fida solo di quella CA. tls12: un altro programma, con un'altra impronta."""
        ctx = ssl.create_default_context(cafile=trusted)
        if tls12:
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, context=ctx, timeout=10)
        conn.set_tunnel("localhost", origin.server_port)
        try:
            conn.request("GET", "/")
            issuer = dict(x[0] for x in conn.sock.getpeercert()["issuer"])["commonName"]
            return conn.getresponse().read(), issuer
        except ssl.SSLCertVerificationError:
            return "rifiutato"
        finally:
            conn.close()

    async def main():
        opts = options.Options(confdir=str(tmp_path / "conf"), mode=["regular@127.0.0.1:0"], ssl_insecure=True)
        master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        addon = ProxyReconCache()
        master.addons.add(addon)
        opts.update(connection_strategy="lazy", proxyrecon_config=write_config(tmp_path), proxyrecon_db=str(tmp_path / "cache.db"))
        running = asyncio.create_task(master.run())
        while not (addrs := master.addons.get("proxyserver").listen_addrs()):
            await asyncio.sleep(0.05)
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        assert soft == hard, "con 1024 descrittori un amass blocca il motore"
        port, real = addrs[0][1], str(tmp_path / "origin" / "origin-ca-cert.pem")
        proxy = str(tmp_path / "conf" / "mitmproxy-ca-cert.pem")
        try:
            assert await asyncio.to_thread(get, port, real) == "rifiutato", "la prova"
            assert served == []
            for _ in range(2):  # intatto fino al server: certificato vero, nessuna cache
                assert await asyncio.to_thread(get, port, real) == (b"ciao", "origin")
            assert len(served) == 2
            for _ in range(2):  # chi ha la CA riceve la seconda risposta dalla cache
                assert await asyncio.to_thread(get, port, proxy, True) == (b"ciao", "mitmproxy")
            assert len(served) == 3
        finally:
            master.shutdown()
            await running
        store = Store(tmp_path / "cache.db")
        [row] = store.tls_refusals()
        assert (row["hosts"], row["passed"]) == (["localhost"], 2)
        store.close()

    try:
        started = time.monotonic()
        asyncio.run(main())
        assert time.monotonic() - started < 20
    finally:
        origin.shutdown()
