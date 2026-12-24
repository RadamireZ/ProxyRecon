"""Pannello web: scope (start/stop/off), statistiche, cache, apprendimento, export/import HAR."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

from flask import Flask, Response, abort, jsonify, request, send_from_directory
from mitmproxy import dns
from mitmproxy.addons.savehar import SaveHar
from mitmproxy.io import har

from proxyrecon import clients
from proxyrecon.bodies import decode_body
from proxyrecon.cachekey import KeyConfig, ascii_host
from proxyrecon.config import Config
from proxyrecon.controller import ControllerError, ProxyController
from proxyrecon.flows import flow_from_row, http_entry
from proxyrecon.store import Store

log = logging.getLogger("proxyrecon.web")

STATIC = Path(__file__).with_name("static")
TEXT_LIMIT = 512 * 1024
HEX_LIMIT = 4096
TEXT_TYPES = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded", "graphql", "yaml", "csv")
FILTER_KEYS = ("q", "scope", "proto", "method", "host", "status", "hit")


def _header(headers: list[list[str]], name: str) -> str:
    for k, v in headers:
        if k.lower() == name:
            return v
    return ""


def _hexdump(data: bytes) -> str:
    out = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{off:08x}  {hexpart:<47}  {text}")
    return "\n".join(out)


def render_body(raw: bytes | None, headers: list[list[str]]) -> dict:
    """Body leggibile: decompresso (gzip/br/zstd/deflate) e mostrato come testo o hexdump."""
    raw = raw or b""
    result = {"size": len(raw), "encoding": None, "content_type": _header(headers, "content-type")}
    body = raw
    enc = _header(headers, "content-encoding").strip().lower()
    if enc and enc != "identity" and raw:
        result["encoding"] = enc
        try:
            body = decode_body(raw, enc)
        except Exception:
            result["decode_error"] = f"impossibile decodificare {enc}"
    result["decoded_size"] = len(body)
    ctype = result["content_type"].lower()
    is_text = any(t in ctype for t in TEXT_TYPES)
    if not is_text and b"\x00" not in body[:4096]:
        try:
            body[:TEXT_LIMIT].decode("utf-8")
            is_text = True
        except UnicodeDecodeError:
            pass
    if is_text:
        result.update(kind="text", text=body[:TEXT_LIMIT].decode("utf-8", "replace"), truncated=len(body) > TEXT_LIMIT)
    else:
        result.update(kind="binary", text=_hexdump(body[:HEX_LIMIT]), truncated=len(body) > HEX_LIMIT)
    return result


def render_dns(raw: bytes | None) -> dict:
    try:
        text = json.dumps(dns.DNSMessage.unpack(raw or b"").to_json(), indent=2)
    except Exception as exc:
        text = f"messaggio DNS non decodificabile: {exc}"
    return {"size": len(raw or b""), "encoding": None, "content_type": "application/dns-message",
            "decoded_size": len(raw or b""), "kind": "text", "text": text, "truncated": False}


def create_app(cfg: Config, controller: ProxyController) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 512 * 1024 * 1024
    kc = KeyConfig.from_cache_config(cfg.cache)
    allowed_hosts = {"localhost", "127.0.0.1", "[::1]", *cfg.web.allowed_hosts}
    if cfg.web.listen not in ("0.0.0.0", "::", ""):
        allowed_hosts.add(f"[{cfg.web.listen}]" if ":" in cfg.web.listen else cfg.web.listen)

    def with_store(fn):
        s = Store(cfg.db_path)
        try:
            return fn(s)
        finally:
            s.close()

    def filters(source=None) -> dict:
        source = request.args if source is None else source
        return {k: str(source.get(k, "")).strip() for k in FILTER_KEYS if source.get(k)}

    @app.before_request
    def guard():
        # Host fisso contro DNS rebinding; header custom sulle POST contro CSRF
        # (un sito esterno non può inviarlo senza preflight CORS, che non concediamo).
        host = request.host
        hostname = host.rsplit(":", 1)[0] if not host.endswith("]") else host
        if hostname not in allowed_hosts:
            abort(403)
        if request.method == "POST" and request.headers.get("X-ProxyRecon") != "1":
            abort(403)

    @app.after_request
    def no_store(resp):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        return resp

    @app.get("/")
    def index():
        return send_from_directory(STATIC, "index.html")

    @app.get("/static/<path:name>")
    def static_file(name):
        return send_from_directory(STATIC, name)

    # ---- scope ----

    @app.get("/api/status")
    def status():
        return jsonify(controller.status())

    @app.post("/api/scope/<scope>/<action>")
    def scope_action(scope: str, action: str):
        state = {"start": "running", "stop": "stopped", "off": "off"}.get(action)
        if state is None:
            abort(404)
        try:
            controller.set_scope(scope, state)
        except ControllerError as exc:
            return jsonify({"ok": False, "error": str(exc), "status": controller.status()}), 409
        return jsonify({"ok": True, "status": controller.status()})

    @app.post("/api/poweroff")
    def poweroff():
        controller.poweroff()
        return jsonify({"ok": True, "status": controller.status()})

    # ---- statistiche e cache ----

    @app.get("/api/stats")
    def stats():
        f = filters()
        return jsonify(with_store(lambda s: s.stats(f.get("scope", ""), f.get("proto", ""))))

    @app.get("/api/entries")
    def entries():
        offset = max(0, request.args.get("offset", 0, type=int))
        limit = min(200, max(1, request.args.get("limit", 50, type=int)))
        f = filters()
        return jsonify(with_store(lambda s: s.list_entries(f, offset, limit)))

    @app.get("/api/hosts")
    def hosts():
        f = filters()
        return jsonify(with_store(lambda s: s.hosts(f)))

    @app.get("/api/entries/<int:entry_id>")
    def entry(entry_id: int):
        row = with_store(lambda s: s.get_entry(entry_id))
        if row is None:
            abort(404)
        req_headers = json.loads(row["req_headers"])
        resp_headers = json.loads(row["resp_headers"])
        is_dns = row["proto"] == "dns"
        return jsonify({
            "id": row["id"], "proto": row["proto"], "scope": row["scope"], "created_at": row["created_at"],
            "hits": row["hits"], "last_hit_at": row["last_hit_at"], "ttl": row["ttl"],
            "request": {
                "method": row["method"], "url": row["url"], "http_version": row["req_http_version"],
                "headers": req_headers,
                "body": render_dns(row["req_body"]) if is_dns else render_body(row["req_body"], req_headers),
            },
            "response": {
                "status_code": row["status_code"], "reason": row["reason"], "http_version": row["resp_http_version"],
                "headers": resp_headers,
                "trailers": json.loads(row["resp_trailers"]) if row["resp_trailers"] else [],
                "body": render_dns(row["resp_body"]) if is_dns else render_body(row["resp_body"], resp_headers),
            },
        })

    @app.post("/api/entries/<int:entry_id>/delete")
    def delete_entry(entry_id: int):
        return jsonify({"deleted": with_store(lambda s: s.delete_entries(entry_id=entry_id))})

    @app.post("/api/entries/clear")
    def clear_entries():
        f = filters(request.get_json())  # JSON non valido: 400, non "nessun filtro"
        return jsonify({"deleted": with_store(lambda s: s.delete_entries(f))})

    # ---- apprendimento ----

    @app.get("/api/learning")
    def learning():
        return jsonify({"enabled": cfg.learning.enabled, "min_samples": cfg.learning.min_samples,
                        "min_paths": cfg.learning.min_paths,
                        "rules": with_store(lambda s: s.learning_rules(cfg.learning))})

    @app.post("/api/learning/block")
    def learning_block():
        data = request.get_json(silent=True) or {}
        host, header = str(data.get("host", "")), str(data.get("header", "")).lower()
        if not host or not header:
            abort(400)

        def apply(s: Store):
            s.set_user_block(host, header, bool(data.get("blocked", True)))
            s.recompute_lkeys(host, s.learned_for(host, cfg.learning), kc)

        with_store(apply)
        return jsonify({"ok": True})

    # ---- programmi che non accettano la CA ----

    @app.get("/api/container")
    def container():
        return jsonify(clients.container(request.args.get("ip", "")))

    @app.get("/api/tls")
    def tls_refusals():
        return jsonify(with_store(lambda s: s.tls_refusals()))

    @app.post("/api/tls/forget")
    def tls_forget():
        data = request.get_json(silent=True) or {}
        with_store(lambda s: s.tls_forget(str(data.get("ident", "")), str(data.get("fp", ""))))
        return jsonify({"ok": True})

    # ---- export / import HAR ----

    @app.get("/api/export.har")
    def export_har():
        f = {**filters(), "proto": "http"}
        flows = with_store(lambda s: [flow_from_row(dict(r)) for r in s.iter_entries(f)])
        data = SaveHar().make_har(flows)
        data["log"]["creator"] = {"name": "ProxyRecon", "version": "0.2.0"}
        name = time.strftime("proxyrecon-%Y%m%d-%H%M%S.har")
        return Response(json.dumps(data), mimetype="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.post("/api/import")
    def import_har():
        upload = request.files.get("file")
        try:
            data = json.loads(upload.read() if upload else request.get_data())
            items = data["log"]["entries"]
        except Exception:
            return jsonify({"ok": False, "error": "File HAR non valido"}), 400

        def run(s: Store) -> dict:
            imported = skipped = 0
            for item in items:
                try:
                    content = item["response"]["content"]
                    if not item["response"]["status"] or (content.get("size", 0) > 0 and "text" not in content):
                        skipped += 1  # richiesta annullata, o HAR esportato senza i body
                        continue
                    flow = har.request_to_flow(item)
                    for name in [k for k in flow.request.headers if k.startswith(":")]:
                        del flow.request.headers[name]  # pseudo-header HTTP/2 dei browser
                    host = ascii_host(flow.request.pretty_host)
                    learned = s.learned_for(host, cfg.learning) if cfg.learning.enabled else None
                    if s.save(http_entry(flow, "import", kc, learned or None)):
                        imported += 1
                    else:
                        skipped += 1
                except Exception:
                    skipped += 1
            return {"ok": True, "imported": imported, "skipped": skipped}

        return jsonify(with_store(run))

    return app
