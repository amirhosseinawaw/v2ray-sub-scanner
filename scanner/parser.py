"""Parsing, validation, normalization, and deduplication of proxy URIs."""

from __future__ import annotations

import base64
import html
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import parse_qs, quote, unquote, urlparse, urlunparse

SUPPORTED_PROTOCOLS = ("vless", "vmess", "trojan", "ss", "hy2", "hysteria2", "tuic")

PROTOCOL_CANON = {
    "hysteria2": "hy2",
}

PROTOCOL_SHORT = {
    "vless": "VL",
    "vmess": "VM",
    "trojan": "TR",
    "ss": "SS",
    "hy2": "HY2",
    "tuic": "TUIC",
}

# Match proxy URIs stopping cleanly at whitespace, quotes, angle brackets, or common HTML delimiters.
URI_PATTERN = re.compile(
    r"(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic)://[^\s<>\"'`\\|{}^\[\]]+",
    re.IGNORECASE,
)

# Characters that frequently trail a pasted URL in Telegram messages.
TRAILING_JUNK = ".,;:!?)("

BOGON_HOSTS = {
    "localhost",
    "example.com",
    "example.org",
    "example.net",
    "domain.com",
    "your-domain.com",
    "server.com",
    "test.com",
    "0.0.0.0",
    "127.0.0.1",
}

INVALID_HOST_CHARS = set(" \t\r\n/@?#\\<>\"'")

# Higher score = preferred when latencies are close.
PROTOCOL_QUALITY_BONUS = {
    "vless": 20,
    "hy2": 18,
    "tuic": 16,
    "trojan": 14,
    "vmess": 6,
    "ss": 4,
}


@dataclass
class ProxyNode:
    protocol: str
    raw_uri: str
    host: str
    port: int
    credential: str = ""
    network: str = "tcp"
    security: str = "none"
    sni: str = ""
    path: str = ""
    source: str = ""
    fingerprint: str = ""
    extra: dict = field(default_factory=dict)
    tcp_latency_ms: float | None = None
    real_latency_ms: float | None = None
    alive: bool = False
    test_method: str = ""

    @property
    def canonical_key(self) -> tuple:
        return (
            self.protocol,
            self.host.lower(),
            self.port,
            self.credential,
            self.network.lower(),
            self.security.lower(),
            self.sni.lower(),
            self.path,
        )

    @property
    def display_latency_ms(self) -> float:
        if self.real_latency_ms is not None:
            return self.real_latency_ms
        if self.tcp_latency_ms is not None:
            return self.tcp_latency_ms
        return 99999.0

    @property
    def score(self) -> float:
        """Lower is better (latency adjusted slightly by protocol/security quality)."""
        lat = self.display_latency_ms
        bonus = PROTOCOL_QUALITY_BONUS.get(self.protocol, 0)
        if self.security in ("reality", "tls"):
            bonus += 15
        return lat - bonus

    def with_remark(self, remark: str) -> str:
        """Return the URI rewritten with a clean display remark/ps."""
        if self.protocol == "vmess":
            data = dict(self.extra) if self.extra else _decode_vmess_json(self.raw_uri)
            if data:
                data["ps"] = remark
                encoded = base64.b64encode(
                    json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                ).decode("ascii")
                return f"vmess://{encoded}"
        base = self.raw_uri.split("#", 1)[0]
        return f"{base}#{quote(remark, safe='-_.:|')}"

    def short_label(self) -> str:
        proto = PROTOCOL_SHORT.get(self.protocol, self.protocol.upper())
        sec = self.security.upper() if self.security and self.security != "none" else ""
        if sec == "REALITY":
            return f"{proto}-REALITY"
        if sec == "TLS":
            return f"{proto}-TLS"
        return proto


def safe_b64decode(value: str) -> bytes | None:
    """Decode standard or URL-safe Base64 with tolerant padding."""
    cleaned = re.sub(r"\s+", "", value.strip())
    if not cleaned:
        return None
    cleaned = cleaned.replace("-", "+").replace("_", "/")
    pad = len(cleaned) % 4
    if pad:
        cleaned += "=" * (4 - pad)
    try:
        return base64.b64decode(cleaned, validate=False)
    except Exception:
        return None


def maybe_decode_subscription(text: str) -> str:
    """If text looks like a Base64-encoded subscription blob, decode it."""
    stripped = text.strip()
    if not stripped:
        return ""
    if URI_PATTERN.search(stripped):
        return stripped
    # Remove whitespace and try decoding as base64.
    compact = re.sub(r"\s+", "", stripped)
    if len(compact) < 16 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return stripped
    decoded = safe_b64decode(compact)
    if not decoded:
        return stripped
    try:
        decoded_text = decoded.decode("utf-8", errors="ignore")
    except Exception:
        return stripped
    if URI_PATTERN.search(decoded_text):
        return decoded_text
    return stripped


def extract_uris_from_text(text: str) -> list[str]:
    """Extract candidate proxy URIs from plain text, HTML, or Base64 subscription text."""
    if not text:
        return []
    expanded = maybe_decode_subscription(text)
    # Replace common HTML breaks/tags with newlines so adjacent URIs don't glue together.
    cleaned = re.sub(r"<br\s*/?>", "\n", expanded, flags=re.IGNORECASE)
    cleaned = re.sub(r"</?(?:p|div|li|tr|td|code|pre|span|a)[^>]*>", "\n", cleaned, flags=re.IGNORECASE)
    cleaned = html.unescape(cleaned)

    found: list[str] = []
    for match in URI_PATTERN.finditer(cleaned):
        uri = match.group(0).strip()
        while uri and uri[-1] in TRAILING_JUNK:
            uri = uri[:-1]
        # Skip truncated URIs containing ellipsis from web previews.
        if "…" in uri or "..." in uri:
            continue
        if len(uri) < 16:
            continue
        found.append(uri)
    return found


def is_valid_public_host(host: str) -> bool:
    """Return True if host is a syntactically valid non-local domain or public IP."""
    if not host:
        return False
    h = host.strip().strip("[]").lower()
    if not h or h in BOGON_HOSTS or len(h) > 253:
        return False
    if any(ch in INVALID_HOST_CHARS for ch in h):
        return False
    # Check if IP address.
    try:
        ip = ipaddress.ip_address(h)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
            or ip.is_link_local
        ):
            return False
        return True
    except ValueError:
        pass
    # Basic domain check.
    if "." not in h or h.startswith(".") or h.endswith(".") or ".." in h:
        return False
    if not re.fullmatch(r"[a-z0-9.-]+", h):
        return False
    tld = h.rsplit(".", 1)[-1]
    if len(tld) < 2:
        return False
    return True


def _valid_port(port: int | str | None) -> int | None:
    try:
        p = int(str(port).strip())
    except (TypeError, ValueError):
        return None
    return p if 1 <= p <= 65535 else None


def _decode_vmess_json(uri: str) -> dict | None:
    if not uri.lower().startswith("vmess://"):
        return None
    payload = uri[8:].split("#", 1)[0].split("?", 1)[0]
    raw = safe_b64decode(payload)
    if not raw:
        return None
    try:
        obj = json.loads(raw.decode("utf-8", errors="ignore"))
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def _parse_vmess(uri: str, source: str) -> ProxyNode | None:
    data = _decode_vmess_json(uri)
    if not data:
        return None
    host = str(data.get("add", "")).strip()
    port = _valid_port(data.get("port"))
    uid = str(data.get("id", "")).strip()
    if not port or not uid or not is_valid_public_host(host):
        return None
    network = str(data.get("net", "tcp") or "tcp").lower()
    tls_val = str(data.get("tls", "") or "").lower()
    security = "tls" if tls_val in ("tls", "1", "true") else "none"
    sni = str(data.get("sni") or data.get("host") or "").strip()
    path = str(data.get("path") or "").strip()
    return ProxyNode(
        protocol="vmess",
        raw_uri=uri,
        host=host,
        port=port,
        credential=uid,
        network=network,
        security=security,
        sni=sni,
        path=path,
        source=source,
        extra=data,
    )


def _parse_url_like(uri: str, protocol: str, source: str) -> ProxyNode | None:
    parsed = urlparse(uri)
    host = (parsed.hostname or "").strip()
    port = _valid_port(parsed.port)
    cred = unquote(parsed.username or "").strip()
    if not port or not is_valid_public_host(host):
        return None
    if protocol in ("vless", "trojan", "hy2", "tuic") and not cred:
        return None
    qs = parse_qs(parsed.query, keep_blank_values=False)

    def first(key: str, default: str = "") -> str:
        vals = qs.get(key)
        return unquote(vals[0]).strip() if vals else default

    network = first("type", "tcp").lower()
    security = first("security", "").lower()
    if protocol in ("trojan", "hy2", "tuic") and not security:
        security = "tls"
    if not security:
        security = "none"
    sni = first("sni") or first("peer") or first("host")
    path = first("path") or first("serviceName")
    fp = first("fp")

    return ProxyNode(
        protocol=protocol,
        raw_uri=uri,
        host=host,
        port=port,
        credential=cred,
        network=network,
        security=security,
        sni=sni,
        path=path,
        source=source,
        fingerprint=fp,
        extra={k: v[0] for k, v in qs.items()},
    )


def _parse_ss(uri: str, source: str) -> ProxyNode | None:
    body = uri[5:].split("#", 1)[0]
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)

    method = ""
    password = ""
    host = ""
    port: int | None = None

    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        userinfo = unquote(userinfo)
        if ":" not in userinfo:
            decoded = safe_b64decode(userinfo)
            if decoded:
                userinfo = decoded.decode("utf-8", errors="ignore")
        if ":" in userinfo:
            method, password = userinfo.split(":", 1)
        parsed_hp = urlparse(f"//{hostport}")
        host = (parsed_hp.hostname or "").strip()
        port = _valid_port(parsed_hp.port)
    else:
        decoded = safe_b64decode(body)
        if not decoded:
            return None
        text = decoded.decode("utf-8", errors="ignore").strip()
        if "@" not in text:
            return None
        userinfo, hostport = text.rsplit("@", 1)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
        parsed_hp = urlparse(f"//{hostport}")
        host = (parsed_hp.hostname or "").strip()
        port = _valid_port(parsed_hp.port)

    if not method or not password or not port or not is_valid_public_host(host):
        return None
    if len(method) > 40 or not re.fullmatch(r"[A-Za-z0-9_-]+", method):
        return None

    return ProxyNode(
        protocol="ss",
        raw_uri=uri,
        host=host,
        port=port,
        credential=f"{method}:{password}",
        network="tcp",
        security="none",
        source=source,
        extra={"method": method, "password": password, "query": query},
    )


def parse_uri(uri: str, source: str = "") -> ProxyNode | None:
    """Parse and validate a single proxy URI. Returns None if invalid."""
    if not uri or "://" not in uri:
        return None
    scheme = uri.split("://", 1)[0].lower().strip()
    if scheme not in SUPPORTED_PROTOCOLS:
        return None
    protocol = PROTOCOL_CANON.get(scheme, scheme)
    try:
        if protocol == "vmess":
            return _parse_vmess(uri, source)
        if protocol == "ss":
            return _parse_ss(uri, source)
        return _parse_url_like(uri, protocol, source)
    except Exception:
        return None


def parse_and_deduplicate(items: Iterable[tuple[str, str]]) -> list[ProxyNode]:
    """Parse (uri, source) pairs and deduplicate while preserving first valid entry."""
    seen: set[tuple] = set()
    nodes: list[ProxyNode] = []
    for uri, source in items:
        node = parse_uri(uri, source=source)
        if not node:
            continue
        key = node.canonical_key
        if key in seen:
            continue
        seen.add(key)
        nodes.append(node)
    return nodes
