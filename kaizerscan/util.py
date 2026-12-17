"""Shared helpers: URLs, comparison, encoders, config, formatting.

Kept dependency-free so the core engine stays importable from a headless shell.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import difflib
import hashlib
import html
import ipaddress
import json
import os
import random
import re
import socket
import string
import threading
import time
import urllib.parse
from datetime import datetime
from typing import Any, Iterable

from . import APP_NAME, APP_TAGLINE, AUTHOR, VERSION  # noqa: F401  (re-exported)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "data")
OUT_DIR = os.path.join(ROOT, "scans")
CONFIG_PATH = os.path.join(ROOT, "config.json")
DB_PATH = os.path.join(ROOT, "kaizerscan.db")

SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "": 0}
CVSS = {"critical": 9.8, "high": 8.1, "medium": 5.5, "low": 2.6, "info": 0.0, "": 0.0}

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)

DEFAULT_CONFIG: dict[str, Any] = {
    "profile": "full",
    "timeout": 8,
    "verify_tls": False,
    "rate": 25.0,
    "concurrency": 10,
    "max_pages": 60,
    "max_depth": 3,
    "max_requests": 4000,
    "user_agent": USER_AGENT,
    "proxy": "",
    "follow_redirects": True,
    "max_body": 200_000,
    "authorized": False,
    "allow_subdomains": True,
    "verbose_http": True,
    "scan_ports": True,
    "port_range": "top100",
    "callback_port": 8899,
    "callback_host": "",
    "extra_headers": {},
    "exclude_patterns": [],
    "msf_rpc": {"host": "127.0.0.1", "port": 55553, "password": "", "ssl": True},
}

_print_lock = threading.Lock()


# --------------------------------------------------------------------------- #
# time / formatting
# --------------------------------------------------------------------------- #
def now() -> float:
    return time.time()


def stamp(ts: float | None = None) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts or time.time()))


def iso_now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def human_bytes(n: int | float | None) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024.0:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"


def human_ms(ms: float | None) -> str:
    ms = float(ms or 0)
    if ms < 1000:
        return f"{ms:.0f}ms"
    return f"{ms / 1000:.1f}s"


def human_duration(seconds: float | None) -> str:
    seconds = int(seconds or 0)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}h {m:02d}m"
    if m:
        return f"{m}m {s:02d}s"
    return f"{s}s"


def truncate(text: str | None, limit: int = 240, ellipsis: str = "...") -> str:
    text = text or ""
    if len(text) <= limit:
        return text
    return text[: max(0, limit - len(ellipsis))] + ellipsis


def oneline(text: str | None, limit: int = 240) -> str:
    return truncate(re.sub(r"\s+", " ", (text or "").strip()), limit)


def stable_hash(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    return hashlib.sha256(data).hexdigest()[:16]


# --------------------------------------------------------------------------- #
# HTTP response comparison
# --------------------------------------------------------------------------- #
_VOLATILE_RE = re.compile(
    r"(?:csrf|authenticity|nonce|token|requestid|rayid)[\"'=:\s]+[A-Za-z0-9_\-+/=]{6,}",
    re.I,
)
_LONGHEX_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_NUM_RE = re.compile(r"\b\d{6,}\b")


def normalize_body(text: str | None) -> str:
    """Strip values that change on every request so comparisons are stable."""
    text = text or ""
    text = _VOLATILE_RE.sub("", text)
    text = _LONGHEX_RE.sub("", text)
    text = _NUM_RE.sub("", text)
    return text


def similarity(a: str | None, b: str | None) -> float:
    """0..1 similarity between two response bodies, cheap but stable."""
    if a is None or b is None:
        return 0.0
    a = normalize_body(a)[:12000]
    b = normalize_body(b)[:12000]
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    return float(sm.ratio())


def length_delta(a: int, b: int) -> float:
    hi = max(a, b, 1)
    return abs(a - b) / hi


def counter(data: str | bytes | None) -> str:
    """Small fingerprint of a response."""
    if data is None:
        return ""
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    return hashlib.sha1(data).hexdigest()[:12]


def response_signature(status: int | None, body: str | None) -> tuple[int | None, int, str]:
    body = body or ""
    return status, len(body), counter(normalize_body(body))


# --------------------------------------------------------------------------- #
# URLs
# --------------------------------------------------------------------------- #
def ensure_scheme(raw: str, default: str = "http") -> str:
    raw = (raw or "").strip().strip("'\"")
    if not raw:
        return raw
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        return raw
    return f"{default}://{raw}"


def split_host_port(raw: str) -> tuple[str, int | None]:
    parsed = urllib.parse.urlsplit(ensure_scheme(raw))
    host = parsed.hostname or ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    return host, port


def host_of(url_or_host: str) -> str:
    value = (url_or_host or "").strip()
    if "://" not in value and "/" not in value and not value.startswith("["):
        return value.split(":")[0].strip("[]").lower()
    return (urllib.parse.urlsplit(ensure_scheme(value)).hostname or "").lower()


def port_of(url: str) -> int | None:
    try:
        return urllib.parse.urlsplit(url).port
    except ValueError:
        return None


def origin(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    scheme = p.scheme or "http"
    netloc = p.netloc
    return f"{scheme}://{netloc}"


def defrag(url: str) -> str:
    return urllib.parse.urldefrag(url)[0]


def join_url(base: str, href: str) -> str:
    href = (href or "").strip()
    if not href or href.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
        return ""
    return defrag(urllib.parse.urljoin(base, href))


def same_origin(a: str, b: str) -> bool:
    return origin(a).lower() == origin(b).lower()


def query_params(url: str) -> list[tuple[str, str]]:
    q = urllib.parse.urlsplit(url).query
    if not q:
        return []
    return urllib.parse.parse_qsl(q, keep_blank_values=True)


def set_query_param(url: str, name: str, value: str) -> str:
    p = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    out, done = [], False
    for k, v in pairs:
        if k == name and not done:
            out.append((k, value))
            done = True
        else:
            out.append((k, v))
    if not done:
        out.append((name, value))
    query = urllib.parse.urlencode(out, doseq=True, safe="%/:?&=+$,;@!*'()[]{}~")
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, query, ""))


def add_query_param(url: str, name: str, value: str) -> str:
    p = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    if not any(k == name for k, _ in pairs):
        pairs.append((name, value))
    query = urllib.parse.urlencode(pairs, doseq=True, safe="%/:?&=+$,;@!*'()[]{}~")
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, query, ""))


def set_form_value(data: dict[str, Any], name: str, value: str) -> dict[str, Any]:
    out = dict(data or {})
    out[name] = value
    return out


def path_of(url: str) -> str:
    try:
        return urllib.parse.urlsplit(url).path or "/"
    except Exception:
        return "/"


def with_scheme(url: str, scheme: str) -> str:
    p = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((scheme, p.netloc, p.path, p.query, ""))


def encode_url_component(value: str) -> str:
    return urllib.parse.quote(value, safe="")


# --------------------------------------------------------------------------- #
# network helpers
# --------------------------------------------------------------------------- #
def ip_of(host: str):
    host = (host or "").strip().strip("[]")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        return ipaddress.ip_address(socket.gethostbyname(host))
    except Exception:
        return None


def is_private_host(host: str) -> bool:
    ip = ip_of(host)
    if ip is None:
        return False
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


def reverse_dns(host: str) -> str:
    try:
        return socket.gethostbyaddr(host)[0]
    except Exception:
        return ""


def resolve(host: str) -> list[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
    except Exception:
        return []


# --------------------------------------------------------------------------- #
# random tokens
# --------------------------------------------------------------------------- #
_ALPHABET = string.ascii_lowercase + string.digits


def random_token(n: int = 8, prefix: str = "kz") -> str:
    return prefix + "".join(random.choice(_ALPHABET) for _ in range(max(1, n)))


def random_int(digits: int = 5) -> int:
    return random.randint(10 ** (digits - 1), 10**digits - 1)


# --------------------------------------------------------------------------- #
# payload lab encoders / decoders
# --------------------------------------------------------------------------- #
def enc_url(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def enc_url_double(value: str) -> str:
    return urllib.parse.quote(urllib.parse.quote(value, safe=""), safe="")


def enc_hex(value: str) -> str:
    return "".join(f"{b:02x}" for b in value.encode("utf-8", "replace"))


def enc_hex_0x(value: str) -> str:
    return "0x" + enc_hex(value)


def enc_base64(value: str) -> str:
    return base64.b64encode(value.encode("utf-8", "replace")).decode("ascii")


def enc_html(value: str) -> str:
    return html.escape(value)


def enc_html_decimal(value: str) -> str:
    return "".join(f"&#{ord(c)};" for c in value)


def enc_unicode(value: str) -> str:
    return "".join(f"\\u{ord(c):04x}" for c in value)


def enc_ascii_codes(value: str) -> str:
    return " ".join(str(ord(c)) for c in value)


def enc_binary(value: str) -> str:
    return " ".join(f"{b:08b}" for b in value.encode("utf-8", "replace"))


def enc_rot13(value: str) -> str:
    return codecs.encode(value, "rot13")


def enc_reverse(value: str) -> str:
    return value[::-1]


def enc_sql_spaces(value: str) -> str:
    """Inline-comment every space, a classic WAF bypass."""
    return re.sub(r"\s+", "/**/", value)


def enc_sql_case(value: str) -> str:
    return "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(value))


ENCODERS: dict[str, Any] = {
    "url": enc_url,
    "url-double": enc_url_double,
    "hex": enc_hex,
    "hex-0x": enc_hex_0x,
    "base64": enc_base64,
    "html": enc_html,
    "html-decimal": enc_html_decimal,
    "unicode": enc_unicode,
    "ascii-codes": enc_ascii_codes,
    "binary": enc_binary,
    "rot13": enc_rot13,
    "reverse": enc_reverse,
    "sql-comments": enc_sql_spaces,
    "sql-case": enc_sql_case,
}


def decode_auto(value: str) -> list[tuple[str, str]]:
    """Return every decoding that succeeds, like HackBar's replace tool."""
    out: list[tuple[str, str]] = []
    candidates = [
        ("url", urllib.parse.unquote(value)),
        ("url-double", urllib.parse.unquote(urllib.parse.unquote(value))),
        ("base64", _try_base64(value)),
        ("hex", _try_hex(value)),
        ("html", html.unescape(value)),
        ("rot13", codecs.decode(value, "rot13")),
    ]
    for name, decoded in candidates:
        if decoded is not None and decoded != value:
            out.append((name, decoded))
    return out


def _try_base64(value: str) -> str | None:
    cleaned = re.sub(r"\s+", "", value)
    if len(cleaned) < 4 or len(cleaned) % 4:
        return None
    try:
        raw = base64.b64decode(cleaned, validate=True)
        text = raw.decode("utf-8")
        if text.isprintable() or "\n" in text:
            return text
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return None


def _try_hex(value: str) -> str | None:
    cleaned = re.sub(r"[\s:]", "", value)
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) < 4 or len(cleaned) % 2:
        return None
    try:
        raw = bytes.fromhex(cleaned)
        text = raw.decode("utf-8")
        if text.isprintable() or "\n" in text:
            return text
    except (ValueError, UnicodeDecodeError):
        return None
    return None


# --------------------------------------------------------------------------- #
# curl rendering (PoC)
# --------------------------------------------------------------------------- #
def shell_quote(value: str) -> str:
    if not value:
        return "''"
    if re.fullmatch(r"[A-Za-z0-9_./:=?&%+@,~-]+", value):
        return value
    return "'" + value.replace("'", "'\\''") + "'"


def curl_cmd(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
) -> str:
    parts = ["curl", "-sk", "-X", (method or "GET").upper(), shell_quote(url)]
    for key, value in (headers or {}).items():
        if key.lower() in ("host", "content-length", "connection", "accept-encoding"):
            continue
        parts += ["-H", shell_quote(f"{key}: {value}")]
    if body:
        parts += ["--data-raw", shell_quote(body)]
    return " ".join(parts)


# --------------------------------------------------------------------------- #
# config
# --------------------------------------------------------------------------- #
def deep_merge(base: dict, extra: dict) -> dict:
    out = dict(base)
    for key, value in (extra or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config() -> dict[str, Any]:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
            cfg = deep_merge(cfg, json.load(fh))
    except Exception:
        pass
    return cfg


def save_config(cfg: dict[str, Any]) -> bool:
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
        return True
    except Exception:
        return False


def ensure_dirs() -> None:
    for path in (DATA_DIR, OUT_DIR):
        os.makedirs(path, exist_ok=True)


def load_wordlist(name: str) -> list[str]:
    path = os.path.join(DATA_DIR, name)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    except Exception:
        return []


def slug(value: str, limit: int = 48) -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "-", (value or "").strip()).strip("-")
    return (value or "target")[:limit]


def pct(a: int, b: int) -> int:
    return int(round(100.0 * a / b)) if b else 0


def chunks(items: list[Any], size: int) -> Iterable[list[Any]]:
    for i in range(0, len(items), max(1, size)):
        yield items[i : i + max(1, size)]
