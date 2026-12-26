"""Two-stage proxy testing: fast TCP latency check + real end-to-end Xray test."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qs, unquote, urlparse

from .parser import ProxyNode

# Protocols Xray-core natively supports in our outbound converter.
XRAY_SUPPORTED = {"vless", "vmess", "trojan", "ss"}

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
HEX_RE = re.compile(r"^[0-9a-fA-F]*$")
SS_METHODS = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
    "plain",
}
VMESS_SECURITY = {"aes-128-gcm", "chacha20-poly1305", "auto", "none", "zero"}


def find_xray_binary(explicit_path: str | None = None) -> str | None:
    """Locate an xray executable from flag, env var, local bin/, or PATH."""
    candidates = [
        explicit_path,
        os.environ.get("XRAY_PATH"),
        os.path.join(os.getcwd(), "bin", "xray.exe"),
        os.path.join(os.getcwd(), "bin", "xray"),
        shutil.which("xray"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return os.path.abspath(path)
    return None


def tcp_ping(host: str, port: int, timeout: float = 2.5) -> float | None:
    """Measure TCP handshake latency in milliseconds, or None on failure."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return round((time.perf_counter() - start) * 1000.0, 1)
    except Exception:
        return None


def run_tcp_stage(
    nodes: list[ProxyNode],
    timeout: float = 2.5,
    workers: int = 60,
    max_candidates: int = 600,
    max_latency_ms: float = 4000.0,
    verbose: bool = True,
) -> list[ProxyNode]:
    """Fast concurrent TCP reachability filter sorted by RTT."""
    candidates = nodes[:max_candidates]
    if verbose:
        print(f"[tcp] Testing {len(candidates)} candidate nodes (timeout={timeout}s, workers={workers})...")

    passed: list[ProxyNode] = []
    # Deduplicate (host, port) TCP checks so nodes sharing an endpoint reuse one RTT probe.
    unique_endpoints = {(n.host.lower(), n.port) for n in candidates}
    rtt_map: dict[tuple[str, int], float | None] = {}

    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_to_ep = {
            pool.submit(tcp_ping, host, port, timeout): (host, port)
            for host, port in unique_endpoints
        }
        for fut in as_completed(future_to_ep):
            ep = future_to_ep[fut]
            try:
                rtt_map[ep] = fut.result()
            except Exception:
                rtt_map[ep] = None

    for node in candidates:
        # UDP-based protocols (hy2, tuic) don't accept TCP connect on their port;
        # keep them as alive-by-tcp-skip only when we do NOT require Xray TCP check,
        # or mark separately so TCP stage doesn't falsely drop valid UDP nodes.
        if node.protocol in ("hy2", "tuic"):
            continue
        rtt = rtt_map.get((node.host.lower(), node.port))
        if rtt is not None and rtt <= max_latency_ms:
            node.tcp_latency_ms = rtt
            node.alive = True
            node.test_method = "tcp"
            passed.append(node)

    passed.sort(key=lambda n: n.score)
    if verbose:
        print(f"[tcp] Reachable: {len(passed)} / {len(candidates)} TCP-based nodes")
    return passed


def _build_stream_settings(
    network: str,
    security: str,
    params: dict[str, str],
    default_sni: str = "",
) -> dict:
    net = (network or "tcp").lower()
    if net in ("websocket",):
        net = "ws"
    elif net == "http":
        net = "tcp"

    sec = (security or "none").lower()
    stream: dict = {"network": net, "security": sec}

    sni = params.get("sni") or params.get("peer") or default_sni or ""
    fp = params.get("fp") or "chrome"
    alpn_raw = params.get("alpn", "")
    alpn = [a.strip() for a in unquote(alpn_raw).split(",") if a.strip()] if alpn_raw else None

    if sec == "tls":
        tls_cfg: dict = {
            "fingerprint": fp,
        }
        if params.get("allowInsecure", "0") in ("1", "true"):
            tls_cfg["allowInsecure"] = True
        if sni:
            tls_cfg["serverName"] = sni
        if alpn:
            tls_cfg["alpn"] = alpn
        stream["tlsSettings"] = tls_cfg
    elif sec == "reality":
        pbk = params.get("pbk", "").strip()
        sid = params.get("sid", "").strip()
        if not pbk or len(pbk) < 40 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", pbk):
            return {}
        if len(sid) > 16 or len(sid) % 2 != 0 or not HEX_RE.fullmatch(sid):
            sid = ""
        reality_cfg: dict = {
            "fingerprint": fp,
            "publicKey": pbk,
            "shortId": sid,
            "spiderX": unquote(params.get("spx", "")),
        }
        if sni:
            reality_cfg["serverName"] = sni
        stream["realitySettings"] = reality_cfg
    elif sec != "none":
        return {}

    if net == "ws":
        ws_cfg: dict = {"path": unquote(params.get("path", "/") or "/")}
        ws_host = unquote(params.get("host", "") or "")
        if ws_host:
            ws_cfg["headers"] = {"Host": ws_host}
        stream["wsSettings"] = ws_cfg
    elif net == "grpc":
        grpc_cfg: dict = {"serviceName": unquote(params.get("serviceName", "") or "")}
        if params.get("mode") == "multi":
            grpc_cfg["multiMode"] = True
        stream["grpcSettings"] = grpc_cfg
    elif net == "httpupgrade":
        hu_cfg: dict = {"path": unquote(params.get("path", "/") or "/")}
        hu_host = unquote(params.get("host", "") or "")
        if hu_host:
            hu_cfg["host"] = hu_host
        stream["httpupgradeSettings"] = hu_cfg
    elif net == "xhttp":
        xh_cfg: dict = {"path": unquote(params.get("path", "/") or "/")}
        xh_host = unquote(params.get("host", "") or "")
        if xh_host:
            xh_cfg["host"] = xh_host
        if params.get("mode"):
            xh_cfg["mode"] = params.get("mode")
        stream["xhttpSettings"] = xh_cfg
    elif net == "tcp":
        if params.get("headerType") == "http":
            host_hdr = [h.strip() for h in unquote(params.get("host", "")).split(",") if h.strip()]
            path_hdr = unquote(params.get("path", "/") or "/")
            req_cfg: dict = {"path": [path_hdr]}
            if host_hdr:
                req_cfg["headers"] = {"Host": host_hdr}
            stream["tcpSettings"] = {"header": {"type": "http", "request": req_cfg}}
    else:
        return {}

    return stream


def node_to_xray_outbound(node: ProxyNode, tag: str) -> dict | None:
    """Convert a ProxyNode into an Xray outbound dictionary. Returns None if unsupported."""
    try:
        if node.protocol == "vless":
            if not UUID_RE.match(node.credential):
                return None
            parsed = urlparse(node.raw_uri)
            qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            stream = _build_stream_settings(node.network, node.security, qs, default_sni=node.host)
            if not stream:
                return None
            user: dict = {
                "id": node.credential,
                "encryption": qs.get("encryption", "none") or "none",
            }
            flow = qs.get("flow", "")
            if flow in ("xtls-rprx-vision", "xtls-rprx-vision-udp443"):
                user["flow"] = flow
            return {
                "tag": tag,
                "protocol": "vless",
                "settings": {"vnext": [{"address": node.host, "port": node.port, "users": [user]}]},
                "streamSettings": stream,
            }

        if node.protocol == "trojan":
            parsed = urlparse(node.raw_uri)
            qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            stream = _build_stream_settings(node.network, node.security or "tls", qs, default_sni=node.host)
            if not stream:
                return None
            return {
                "tag": tag,
                "protocol": "trojan",
                "settings": {
                    "servers": [{"address": node.host, "port": node.port, "password": node.credential}]
                },
                "streamSettings": stream,
            }

        if node.protocol == "vmess":
            if not UUID_RE.match(node.credential):
                return None
            data = node.extra
            if not data:
                return None
            params = {
                "sni": str(data.get("sni") or data.get("host") or ""),
                "host": str(data.get("host") or ""),
                "path": str(data.get("path") or "/"),
                "serviceName": str(data.get("path") or ""),
                "fp": str(data.get("fp") or "chrome"),
                "alpn": str(data.get("alpn") or ""),
                "headerType": str(data.get("type") or ""),
                "allowInsecure": "1" if str(data.get("insecure", "0")) in ("1", "true") else "0",
            }
            stream = _build_stream_settings(node.network, node.security, params, default_sni=node.host)
            if not stream:
                return None
            try:
                alter_id = int(data.get("aid", 0) or 0)
            except ValueError:
                alter_id = 0
            scy = str(data.get("scy") or "auto").lower()
            if scy not in VMESS_SECURITY:
                scy = "auto"
            return {
                "tag": tag,
                "protocol": "vmess",
                "settings": {
                    "vnext": [
                        {
                            "address": node.host,
                            "port": node.port,
                            "users": [
                                {
                                    "id": node.credential,
                                    "alterId": alter_id,
                                    "security": scy,
                                }
                            ],
                        }
                    ]
                },
                "streamSettings": stream,
            }

        if node.protocol == "ss":
            method = node.extra.get("method", "").lower()
            password = node.extra.get("password", "")
            if not method or not password or method not in SS_METHODS:
                return None
            return {
                "tag": tag,
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [
                        {
                            "address": node.host,
                            "port": node.port,
                            "method": method,
                            "password": password,
                        }
                    ]
                },
            }
    except Exception:
        return None
    return None


def _socks5_http_probe(local_port: int, test_url: str, timeout: float = 6.0) -> float | None:
    """Make an HTTP/HTTPS GET through a local SOCKS5 proxy and return RTT in ms."""
    parsed = urlparse(test_url)
    use_tls = parsed.scheme.lower() == "https"
    target_host = parsed.hostname or "www.gstatic.com"
    target_port = parsed.port or (443 if use_tls else 80)
    target_path = parsed.path or "/"
    if parsed.query:
        target_path += f"?{parsed.query}"

    host_bytes = target_host.encode("idna")
    if len(host_bytes) > 255:
        return None

    start = time.perf_counter()
    sock = None
    try:
        sock = socket.create_connection(("127.0.0.1", local_port), timeout=timeout)
        sock.settimeout(timeout)

        # SOCKS5 greeting: version 5, 1 auth method, no-auth (0x00).
        sock.sendall(b"\x05\x01\x00")
        greeting = sock.recv(2)
        if greeting != b"\x05\x00":
            return None

        # SOCKS5 CONNECT with domain name (ATYP=0x03).
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + target_port.to_bytes(2, "big")
        sock.sendall(req)
        resp = sock.recv(4)
        if len(resp) < 4 or resp[0] != 5 or resp[1] != 0:
            return None
        atyp = resp[3]
        if atyp == 1:  # IPv4
            sock.recv(4 + 2)
        elif atyp == 3:  # Domain
            ln = sock.recv(1)[0]
            sock.recv(ln + 2)
        elif atyp == 4:  # IPv6
            sock.recv(16 + 2)
        else:
            return None

        conn: socket.socket = sock
        if use_tls:
            ctx = ssl.create_default_context()
            conn = ctx.wrap_socket(sock, server_hostname=target_host)
            conn.settimeout(timeout)

        http_req = (
            f"GET {target_path} HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            f"User-Agent: Mozilla/5.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        conn.sendall(http_req)
        first_chunk = conn.recv(256)
        if not first_chunk.startswith(b"HTTP/"):
            return None
        status_line = first_chunk.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
        parts = status_line.split()
        if len(parts) < 2 or not parts[1].isdigit():
            return None
        code = int(parts[1])
        if 200 <= code < 400:
            return round((time.perf_counter() - start) * 1000.0, 1)
        return None
    except Exception:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _find_free_ports(count: int) -> list[int]:
    ports: list[int] = []
    sockets: list[socket.socket] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            sockets.append(s)
    finally:
        for s in sockets:
            try:
                s.close()
            except Exception:
                pass
    return ports


def _run_single_xray_batch(
    batch: list[tuple[ProxyNode, dict]],
    xray_path: str,
    test_url: str,
    timeout: float,
    max_latency_ms: float,
    verbose: bool,
    depth: int = 0,
) -> list[ProxyNode]:
    """Run a batch of outbounds in one Xray process; bisect automatically if Xray rejects a bad entry."""
    if not batch:
        return []
    ports = _find_free_ports(len(batch))

    inbounds = []
    outbounds = []
    rules = []
    port_node_map: list[tuple[int, ProxyNode]] = []

    for i, ((node, outbound), port) in enumerate(zip(batch, ports)):
        in_tag = f"in_{i}"
        out_tag = f"out_{i}"
        ob_copy = dict(outbound)
        ob_copy["tag"] = out_tag
        inbounds.append(
            {
                "tag": in_tag,
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"udp": False, "auth": "noauth"},
            }
        )
        outbounds.append(ob_copy)
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})
        port_node_map.append((port, node))

    cfg = {
        "log": {"loglevel": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }

    cfg_path = ""
    proc = None
    stderr_file = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False
        ) as tmp:
            json.dump(cfg, tmp)
            cfg_path = tmp.name

        stderr_file = tempfile.TemporaryFile()
        proc = subprocess.Popen(
            [xray_path, "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=stderr_file,
        )
        # Wait briefly for xray to bind local SOCKS5 ports.
        ready_deadline = time.perf_counter() + 4.0
        first_port = ports[0]
        while time.perf_counter() < ready_deadline:
            if proc.poll() is not None:
                break
            try:
                with socket.create_connection(("127.0.0.1", first_port), timeout=0.2):
                    break
            except Exception:
                time.sleep(0.1)

        if proc.poll() is not None:
            err_text = ""
            try:
                stderr_file.seek(0)
                err_text = stderr_file.read(4096).decode("utf-8", errors="ignore").strip()
            except Exception:
                pass
            if len(batch) == 1:
                if verbose:
                    short_err = err_text.splitlines()[-1][:140] if err_text else "unknown"
                    print(f"    - dropped invalid {batch[0][0].protocol} node: {short_err}")
                return []
            if depth == 0 and verbose and err_text:
                last_line = err_text.splitlines()[-1][:160]
                print(f"  ! Batch rejected by Xray ({last_line}); isolating bad nodes...")
            mid = len(batch) // 2
            left = _run_single_xray_batch(batch[:mid], xray_path, test_url, timeout, max_latency_ms, verbose, depth + 1)
            right = _run_single_xray_batch(batch[mid:], xray_path, test_url, timeout, max_latency_ms, verbose, depth + 1)
            return left + right

        working: list[ProxyNode] = []
        with ThreadPoolExecutor(max_workers=len(port_node_map)) as pool:
            futs = {
                pool.submit(_socks5_http_probe, port, test_url, timeout): node
                for port, node in port_node_map
            }
            for fut in as_completed(futs):
                node = futs[fut]
                try:
                    rtt = fut.result()
                except Exception:
                    rtt = None
                if rtt is not None and rtt <= max_latency_ms:
                    node.real_latency_ms = rtt
                    node.alive = True
                    node.test_method = "xray"
                    working.append(node)
        return working
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        if stderr_file is not None:
            try:
                stderr_file.close()
            except Exception:
                pass
        if cfg_path and os.path.exists(cfg_path):
            try:
                os.remove(cfg_path)
            except Exception:
                pass


def run_xray_stage(
    nodes: list[ProxyNode],
    xray_path: str,
    test_url: str = "https://www.gstatic.com/generate_204",
    timeout: float = 6.0,
    batch_size: int = 25,
    max_candidates: int = 150,
    max_latency_ms: float = 4000.0,
    verbose: bool = True,
) -> list[ProxyNode]:
    """Verify nodes end-to-end through Xray SOCKS5 local ports in batches."""
    eligible: list[tuple[ProxyNode, dict]] = []
    for node in nodes:
        if node.protocol not in XRAY_SUPPORTED:
            continue
        outbound = node_to_xray_outbound(node, tag=f"out_{len(eligible)}")
        if outbound is not None:
            eligible.append((node, outbound))
        if len(eligible) >= max_candidates:
            break

    if not eligible:
        if verbose:
            print("[xray] No Xray-compatible candidates to verify.")
        return []

    if verbose:
        print(f"[xray] Running real proxy test on {len(eligible)} nodes via {xray_path} (batch={batch_size})...")

    verified: list[ProxyNode] = []
    for start_idx in range(0, len(eligible), batch_size):
        batch = eligible[start_idx : start_idx + batch_size]
        verified.extend(
            _run_single_xray_batch(
                batch=batch,
                xray_path=xray_path,
                test_url=test_url,
                timeout=timeout,
                max_latency_ms=max_latency_ms,
                verbose=verbose,
            )
        )
        if verbose:
            done = min(start_idx + batch_size, len(eligible))
            print(f"  ... checked {done}/{len(eligible)} | working so far: {len(verified)}")

    verified.sort(key=lambda n: n.score)
    if verbose:
        print(f"[xray] Real working configs: {len(verified)} / {len(eligible)}")
    return verified
