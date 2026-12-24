"""Conversioni tra flussi mitmproxy e voci di cache (addon, import/export HAR)."""

from __future__ import annotations

import ipaddress
import time

from mitmproxy import connection, dns, http

from proxyrecon.cachekey import (KeyConfig, ascii_host, compute_key, learned_key, request_parts, resource_key,
                                 response_hash)
from proxyrecon.store import Cached, NewEntry, decode_headers, encode_headers


def http_entry(flow: http.HTTPFlow, scope: str, kc: KeyConfig, learned: frozenset[str] | None,
               host: str = "", ttl: int | None = None) -> NewEntry:
    req, resp = flow.request, flow.response
    method, scheme, host, port, path, headers, body = request_parts(req, host)
    return NewEntry(
        key=compute_key(method, scheme, host, port, path, headers, body, kc),
        lkey=learned_key(method, scheme, host, port, path, headers, body, kc, learned),
        rkey=resource_key(method, scheme, host, port, path, body, kc),
        proto="http", scope=scope, method=method, scheme=scheme, host=host, port=port, path=path,
        url=req.pretty_url, req_http_version=req.http_version, req_headers=encode_headers(req.headers.fields),
        req_body=req.raw_content, status_code=resp.status_code, reason=resp.reason,
        resp_http_version=resp.http_version, resp_headers=encode_headers(resp.headers.fields),
        resp_trailers=encode_headers(resp.trailers.fields) if resp.trailers else None,
        resp_body=resp.raw_content or b"", content_type=resp.headers.get("content-type", ""),
        resp_hash=response_hash(resp.status_code, resp.headers.fields, resp.raw_content or b""), ttl=ttl,
    )


def http_response(c: Cached) -> http.Response:
    now = time.time()
    headers = http.Headers(c.headers)
    # Le risposte HTTP/2 spesso non hanno Content-Length (la fine la segna il framing): servite
    # a un client HTTP/1.1, senza lunghezza il client non sa dove finisce il body.
    if ("content-length" not in headers and "chunked" not in headers.get("transfer-encoding", "").lower()
            and c.method != "HEAD" and c.status_code >= 200 and c.status_code not in (204, 304)):
        headers["content-length"] = str(len(c.body))
    version = "HTTP/2.0" if c.http_version == "HTTP/2" else c.http_version  # dagli HAR arriva "HTTP/2"
    return http.Response(
        http_version=version.encode("ascii"), status_code=c.status_code, reason=c.reason.encode("latin-1"),
        headers=headers, content=c.body,
        trailers=http.Headers(c.trailers) if c.trailers else None, timestamp_start=now, timestamp_end=now,
    )


def vary_names(resp: http.Response) -> list[str]:
    names = []
    for value in resp.headers.get_all("vary"):
        names += [n.strip().lower() for n in value.split(",") if n.strip() and n.strip() != "*"]
    return names


def doh_message(resp: http.Response) -> dns.DNSMessage | None:
    """Il messaggio DNS dentro una risposta DNS-over-HTTPS (None se è in JSON o non valido)."""
    try:
        return dns.DNSMessage.unpack(resp.get_content(strict=False) or b"")
    except Exception:
        return None


def answered_ips(msg: dns.DNSMessage) -> set[str]:
    return {str(ipaddress.ip_address(rr.data)) for rr in msg.answers
            if rr.type in (dns.types.A, dns.types.AAAA) and len(rr.data) in (4, 16)}


def dns_min_ttl(msg: dns.DNSMessage, negative_ttl: int) -> int:
    ttls = [rr.ttl for rr in msg.answers + msg.authorities if rr.type != dns.types.OPT]
    return min(ttls) if ttls else negative_ttl


def dns_entry(flow: dns.DNSFlow, scope: str, key: str, negative_ttl: int) -> NewEntry:
    q, resp = flow.request.question, flow.response
    name = ascii_host(q.name).rstrip(".")
    type_name = dns.types.to_str(q.type)
    packed = resp.packed
    return NewEntry(
        key=key, lkey=None, rkey=key, proto="dns", scope=scope, method="DNS", scheme="dns", host=name, port=53,
        path=f"{name} {type_name}".encode(), url=f"dns:{name}?type={type_name}", req_http_version="DNS",
        req_headers="[]", req_body=flow.request.packed, status_code=resp.response_code,
        reason=dns.response_codes.to_str(resp.response_code), resp_http_version="DNS", resp_headers="[]",
        resp_trailers=None, resp_body=packed, content_type="application/dns-message",
        resp_hash=response_hash(resp.response_code, (), packed[2:]), ttl=dns_min_ttl(resp, negative_ttl),
    )


def dns_response(c: Cached, request: dns.DNSMessage, respect_ttl: bool) -> dns.DNSMessage:
    """Risposta salvata adattata alla nuova query: stesso ID e stessa domanda (anche nelle maiuscole,
    per i resolver che usano 0x20); con respect_ttl i TTL scalano con l'età della voce."""
    resp = dns.DNSMessage.unpack(c.body)
    resp.id = request.id
    resp.questions = request.questions
    resp.recursion_desired = request.recursion_desired
    if respect_ttl:
        age = int(time.time() - c.created_at)
        for rr in resp.answers + resp.authorities + resp.additionals:
            if rr.type != dns.types.OPT:
                rr.ttl = max(0, rr.ttl - age)
    return resp


def flow_from_row(row: dict) -> http.HTTPFlow:
    """Ricostruisce un HTTPFlow da una voce salvata (per l'export HAR)."""
    client = connection.Client(peername=("127.0.0.1", 0), sockname=("127.0.0.1", 0), timestamp_start=row["created_at"])
    host = row["host"].partition("@")[0]
    server = connection.Server(address=(host, row["port"]))
    f = http.HTTPFlow(client, server)
    t = row["created_at"]
    f.request = http.Request(
        host=host, port=row["port"], method=row["method"].encode(), scheme=row["scheme"].encode(),
        authority=b"", path=row["path"], http_version=row["req_http_version"].encode(),
        headers=http.Headers(decode_headers(row["req_headers"])), content=row["req_body"] or b"",
        trailers=None, timestamp_start=t, timestamp_end=t,
    )
    f.response = http.Response(
        http_version=row["resp_http_version"].encode(), status_code=row["status_code"],
        reason=row["reason"].encode("latin-1"), headers=http.Headers(decode_headers(row["resp_headers"])),
        content=row["resp_body"] or b"", trailers=None, timestamp_start=t, timestamp_end=t,
    )
    return f
