"""Unit tests for parser, exporter, and Xray outbound conversion."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest

from scanner.exporter import export_results
from scanner.parser import (
    extract_uris_from_text,
    is_valid_public_host,
    parse_and_deduplicate,
    parse_uri,
)
from scanner.tester import node_to_xray_outbound


def _make_vmess(host: str, port: int = 443, uid: str = "11111111-1111-1111-1111-111111111111", tls: str = "tls") -> str:
    payload = {
        "v": "2",
        "ps": "orig",
        "add": host,
        "port": str(port),
        "id": uid,
        "aid": "0",
        "net": "ws",
        "type": "none",
        "host": "cdn.example.com",
        "path": "/ws",
        "tls": tls,
    }
    encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return f"vmess://{encoded}"


class TestParser(unittest.TestCase):
    def test_valid_public_host(self):
        self.assertTrue(is_valid_public_host("1.1.1.1"))
        self.assertTrue(is_valid_public_host("node.myvpn.site"))
        self.assertFalse(is_valid_public_host("127.0.0.1"))
        self.assertFalse(is_valid_public_host("192.168.1.10"))
        self.assertFalse(is_valid_public_host("10.0.0.1"))
        self.assertFalse(is_valid_public_host("localhost"))
        self.assertFalse(is_valid_public_host("example.com"))
        self.assertFalse(is_valid_public_host("invalid"))

    def test_parse_vless_reality(self):
        fake_pbk = "A" * 43
        uri = (
            "vless://11111111-1111-1111-1111-111111111111@45.67.89.10:443"
            f"?type=tcp&security=reality&sni=www.microsoft.com&pbk={fake_pbk}&sid=a1b2&fp=chrome#old"
        )
        node = parse_uri(uri, source="tg:test")
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node.protocol, "vless")
        self.assertEqual(node.host, "45.67.89.10")
        self.assertEqual(node.port, 443)
        self.assertEqual(node.security, "reality")
        self.assertEqual(node.short_label(), "VL-REALITY")

        outbound = node_to_xray_outbound(node, "out_0")
        self.assertIsNotNone(outbound)
        assert outbound is not None
        self.assertEqual(outbound["protocol"], "vless")
        self.assertEqual(outbound["streamSettings"]["security"], "reality")
        self.assertEqual(outbound["streamSettings"]["realitySettings"]["publicKey"], fake_pbk)

    def test_parse_vmess_and_rewrite_remark(self):
        uri = _make_vmess("8.8.4.4")
        node = parse_uri(uri, source="gh:test")
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node.protocol, "vmess")
        self.assertEqual(node.security, "tls")

        rewritten = node.with_remark("#01 VM-TLS | 120ms | XRAY")
        self.assertTrue(rewritten.startswith("vmess://"))
        decoded = json.loads(base64.b64decode(rewritten[8:]).decode("utf-8"))
        self.assertEqual(decoded["ps"], "#01 VM-TLS | 120ms | XRAY")

        outbound = node_to_xray_outbound(node, "out_1")
        self.assertIsNotNone(outbound)
        assert outbound is not None
        self.assertEqual(outbound["streamSettings"]["network"], "ws")

    def test_parse_ss_legacy_and_sip002(self):
        legacy_cred = base64.b64encode(b"aes-256-gcm:secretpass@45.67.89.20:8388").decode("ascii")
        n1 = parse_uri(f"ss://{legacy_cred}#a")
        self.assertIsNotNone(n1)
        assert n1 is not None
        self.assertEqual(n1.protocol, "ss")
        self.assertEqual(n1.port, 8388)

        sip_cred = base64.b64encode(b"aes-256-gcm:secretpass").decode("ascii")
        n2 = parse_uri(f"ss://{sip_cred}@45.67.89.20:8388#b")
        self.assertIsNotNone(n2)
        assert n2 is not None
        self.assertEqual(n1.canonical_key, n2.canonical_key)

    def test_parse_hy2_and_tuic_and_trojan(self):
        hy2 = parse_uri("hysteria2://pw123@45.67.89.5:8443?sni=hy.myvpn.net#hy")
        self.assertIsNotNone(hy2)
        assert hy2 is not None
        self.assertEqual(hy2.protocol, "hy2")

        tuic = parse_uri("tuic://uuid:pass@45.67.89.6:443?sni=t.myvpn.net#tuic")
        self.assertIsNotNone(tuic)
        assert tuic is not None
        self.assertEqual(tuic.protocol, "tuic")

        tr = parse_uri("trojan://mypw@45.67.89.7:443?security=tls&sni=tr.myvpn.net#tr")
        self.assertIsNotNone(tr)
        assert tr is not None
        self.assertEqual(tr.protocol, "trojan")
        self.assertIsNotNone(node_to_xray_outbound(tr, "out_2"))

    def test_extract_from_html_and_base64_sub(self):
        u1 = "vless://11111111-1111-1111-1111-111111111111@45.67.89.10:443?security=tls#one"
        u2 = "trojan://pass123@203.0.113.7:443?sni=node.myvpn.org#two"
        html_blob = f'<div><code>{u1}</code><br/><span>{u2}.</span></div>'
        extracted = extract_uris_from_text(html_blob)
        self.assertEqual(len(extracted), 2)
        self.assertTrue(extracted[1].endswith("#two"))

        b64_blob = base64.b64encode(f"{u1}\n{u2}\n".encode("utf-8")).decode("ascii")
        decoded_extracted = extract_uris_from_text(b64_blob)
        self.assertEqual(len(decoded_extracted), 2)

    def test_deduplication_ignores_remark(self):
        u1 = "vless://11111111-1111-1111-1111-111111111111@45.67.89.10:443?security=tls#nameA"
        u2 = "vless://11111111-1111-1111-1111-111111111111@45.67.89.10:443?security=tls#nameB"
        nodes = parse_and_deduplicate([(u1, "s1"), (u2, "s2")])
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].source, "s1")

    def test_export_results(self):
        u1 = "vless://11111111-1111-1111-1111-111111111111@45.67.89.10:443?security=tls#orig"
        node = parse_uri(u1, source="tg:chan")
        assert node is not None
        node.real_latency_ms = 142.4
        node.alive = True
        node.test_method = "xray"

        with tempfile.TemporaryDirectory() as tmp:
            stats = export_results(
                nodes=[node],
                output_dir=tmp,
                top_n=50,
                test_mode="xray",
                raw_count=10,
                dedup_count=5,
                source_stats={"tg:chan": 10},
                duration_sec=2.3,
            )
            self.assertEqual(stats["working_nodes"], 1)
            self.assertEqual(stats["best_latency_ms"], 142.4)
            b64_path = os.path.join(tmp, "sub_base64.txt")
            self.assertTrue(os.path.isfile(b64_path))
            with open(b64_path, encoding="utf-8") as f:
                decoded = base64.b64decode(f.read()).decode("utf-8")
            self.assertIn("VL-TLS%20|%20142ms%20|%20XRAY", decoded)
            self.assertTrue(os.path.isfile(os.path.join(tmp, "by_protocol", "vless.txt")))
            self.assertTrue(os.path.isfile(os.path.join(tmp, "stats.json")))


if __name__ == "__main__":
    unittest.main()
