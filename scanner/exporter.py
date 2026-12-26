"""Export verified proxy nodes into Base64 subscriptions, plain URIs, and stats."""

from __future__ import annotations

import base64
import json
import os
from collections import Counter
from datetime import datetime, timezone, timedelta

from .parser import ProxyNode

TEHRAN_TZ = timezone(timedelta(hours=3, minutes=30))


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def format_node_uri(node: ProxyNode, rank: int) -> str:
    lat = int(round(node.display_latency_ms))
    badge = "XRAY" if node.test_method == "xray" else "TCP"
    remark = f"#{rank:02d} {node.short_label()} | {lat}ms | {badge}"
    return node.with_remark(remark)


def export_results(
    nodes: list[ProxyNode],
    output_dir: str,
    top_n: int = 50,
    test_mode: str = "tcp",
    raw_count: int = 0,
    dedup_count: int = 0,
    source_stats: dict[str, int] | None = None,
    duration_sec: float = 0.0,
) -> dict:
    """Write subscription files and metadata into output_dir and return stats dict."""
    os.makedirs(output_dir, exist_ok=True)
    proto_dir = os.path.join(output_dir, "by_protocol")
    os.makedirs(proto_dir, exist_ok=True)

    now_utc = datetime.now(timezone.utc)
    now_ir = now_utc.astimezone(TEHRAN_TZ)

    formatted = [format_node_uri(node, i + 1) for i, node in enumerate(nodes)]
    plain_all = "\n".join(formatted)
    b64_all = _b64(plain_all) if plain_all else ""

    top_formatted = formatted[:top_n]
    plain_top = "\n".join(top_formatted)
    b64_top = _b64(plain_top) if plain_top else ""

    with open(os.path.join(output_dir, "sub.txt"), "w", encoding="utf-8") as f:
        f.write(plain_all + ("\n" if plain_all else ""))

    with open(os.path.join(output_dir, "sub_base64.txt"), "w", encoding="utf-8") as f:
        f.write(b64_all)

    with open(os.path.join(output_dir, f"top{top_n}.txt"), "w", encoding="utf-8") as f:
        f.write(plain_top + ("\n" if plain_top else ""))

    with open(os.path.join(output_dir, f"top{top_n}_base64.txt"), "w", encoding="utf-8") as f:
        f.write(b64_top)

    # Also write stable alias top_base64.txt so sublinks don't break if top_n changes.
    with open(os.path.join(output_dir, "top_base64.txt"), "w", encoding="utf-8") as f:
        f.write(b64_top)

    # Export per-protocol subscriptions.
    by_proto: dict[str, list[str]] = {}
    for node, uri in zip(nodes, formatted):
        by_proto.setdefault(node.protocol, []).append(uri)

    for proto in ("vless", "vmess", "trojan", "ss", "hy2", "tuic"):
        lines = by_proto.get(proto, [])
        content = _b64("\n".join(lines)) if lines else ""
        with open(os.path.join(proto_dir, f"{proto}.txt"), "w", encoding="utf-8") as f:
            f.write(content)

    proto_counts = dict(Counter(n.protocol for n in nodes))
    latencies = [n.display_latency_ms for n in nodes]
    avg_lat = round(sum(latencies) / len(latencies), 1) if latencies else None
    best_lat = round(min(latencies), 1) if latencies else None

    stats = {
        "updated_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "updated_tehran": now_ir.strftime("%Y-%m-%d %H:%M:%S +03:30"),
        "test_mode": test_mode,
        "duration_sec": round(duration_sec, 1),
        "raw_uris_found": raw_count,
        "unique_valid_nodes": dedup_count,
        "working_nodes": len(nodes),
        "best_latency_ms": best_lat,
        "avg_latency_ms": avg_lat,
        "protocols": proto_counts,
        "active_sources": len(source_stats or {}),
        "top_sources": sorted(
            (source_stats or {}).items(), key=lambda kv: kv[1], reverse=True
        )[:10],
    }

    with open(os.path.join(output_dir, "stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)

    md_lines = [
        "# Latest Scan Status",
        "",
        f"- **Updated (Tehran):** `{stats['updated_tehran']}`",
        f"- **Updated (UTC):** `{stats['updated_utc']}`",
        f"- **Test mode:** `{test_mode}`",
        f"- **Working servers:** **{len(nodes)}** (from {dedup_count} unique / {raw_count} raw)",
        f"- **Best / Avg latency:** `{best_lat} ms` / `{avg_lat} ms`" if best_lat is not None else "- **Best / Avg latency:** N/A",
        f"- **Scan duration:** `{stats['duration_sec']}s`",
        "",
        "## Protocols",
        "",
        "| Protocol | Count |",
        "| --- | ---: |",
    ]
    for proto, cnt in sorted(proto_counts.items(), key=lambda kv: kv[1], reverse=True):
        md_lines.append(f"| `{proto}` | {cnt} |")
    if not proto_counts:
        md_lines.append("| (none) | 0 |")
    md_lines.append("")

    with open(os.path.join(output_dir, "latest_status.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines))

    return stats
