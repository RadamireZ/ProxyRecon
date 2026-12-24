"""Corpi delle risposte: decompressione limitata e confronti che tollerano il rumore delle pagine dinamiche."""

from __future__ import annotations

import re
import zlib
from collections import Counter

import brotli

try:
    from compression import zstd
except ImportError:  # Python < 3.14
    from backports import zstd

DECODE_LIMIT = 16 * 1024 * 1024
COMPARE_LIMIT = 256 * 1024  # quanto si guarda di ogni risposta: basta, e tiene i confronti sotto i 20 ms

# Ciò che non si vede in una pagina. "|\Z": un tag mai chiuso arriva in fondo, senza ripartire ogni volta.
_HIDDEN = re.compile(rb"(?is)<(script|style|svg|noscript)\b.*?(?:</\1\s*>|\Z)|<!--.*?(?:-->|\Z)|<[^>]*(?:>|\Z)")
_TOKEN = re.compile(rb"[A-Za-z0-9_\x80-\xff]{2,}")
_WORD = re.compile(rb"[A-Z]?[a-z\x80-\xff]+|[A-Z]+")  # "dominio", "Dominio", "DNS": non numeri né ID
# ID, nonce, token e timestamp: 8+ caratteri con lettere e cifre insieme, o 9+ cifre.
_RANDOM = re.compile(rb"(?<![\w+=-])(?:(?=[A-Za-z+=_-]*\d)(?=[\d+=_-]*[A-Za-z])[\w+=-]{8,}|\d{9,})")


def decode_body(raw: bytes, enc: str, limit: int = DECODE_LIMIT) -> bytes:
    """Decomprime al massimo limit byte: il body è di terzi e pochi KB possono espandersi a GB."""
    if enc in ("", "identity"):
        return raw[:limit]
    if enc in ("gzip", "deflate"):
        try:
            return zlib.decompressobj(47).decompress(raw, limit)  # 47: riconosce gzip e zlib
        except zlib.error:
            if enc == "gzip":
                raise
            return zlib.decompressobj(-15).decompress(raw, limit)  # deflate senza intestazione
    if enc == "br":
        return brotli.Decompressor().process(raw, output_buffer_limit=limit)[:limit]
    if enc == "zstd":
        return zstd.ZstdDecompressor().decompress(raw, limit)
    raise ValueError(enc)


def readable(raw: bytes, headers) -> bytes:
    """L'inizio del body decompresso (così com'è, se non si riesce a decomprimerlo)."""
    enc = b"".join(v for k, v in headers if k.lower() == b"content-encoding").decode("latin-1").strip().lower()
    try:
        return decode_body(raw, enc, COMPARE_LIMIT)
    except Exception:
        return raw[:COMPARE_LIMIT]


def same_but_random(a: bytes, b: bytes) -> bool:
    """Uguali a meno di ID, nonce, token e timestamp."""
    return len(a) < COMPARE_LIMIT and len(b) < COMPARE_LIMIT and _RANDOM.sub(b"", a) == _RANDOM.sub(b"", b)


def same_text(a: bytes, b: bytes) -> bool | None:
    """Stesso testo visibile: almeno il 90% delle parole in comune, senza contare numeri e ID.
    None se non c'è testo da confrontare (pagine fatte solo di script)."""
    wa, wb = _words(a), _words(b)
    total = max(wa.total(), wb.total())
    return (wa & wb).total() >= 0.9 * total if total else None


def _words(body: bytes) -> Counter:
    return Counter(t for t in _TOKEN.findall(_HIDDEN.sub(b" ", body)) if _WORD.fullmatch(t))
