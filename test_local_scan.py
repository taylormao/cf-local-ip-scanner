#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_local_scan.py - offline unit tests for local_scan.py (no network)."""

import ipaddress
import random
import tempfile
import unittest
from pathlib import Path

import local_scan as ls


def make_row(ip, port=443, colo="HKG", tcp=100.0, tls=200.0, down=20.0,
             source="pool", **kw):
    row = {
        "ip": ip, "port": port, "source": source, "tag": "", "sources": [source],
        "tcp_min_ms": tcp * 0.9, "tcp_avg_ms": tcp, "tcp_jitter_ms": 5.0,
        "loss_pct": 0.0, "tls_ms": tls, "colo": colo, "cf_ip": ip, "city": "X",
        "region": "亚太", "preferred": colo in ls.PREFERRED_COLOS, "down_mbps": down,
        "score": 0.0, "grade": "C", "warn_tls": ls.is_tls_slow(tcp, tls),
    }
    row["score"] = ls.calc_score(tcp, 5.0, 0.0, down)
    row["grade"] = ls.calc_grade(down, tcp)
    row.update(kw)
    return row


class TestParsing(unittest.TestCase):
    def test_parse_pool_text(self):
        text = ("# comment\n1.2.3.4:8443#SG\n5.6.7.8#HK\nbad line\n9.9.9.9:2053\n"
                "1.2.3.4:8443#SG\n7.7.7.7:99999#US\n2001:db8::1\n")
        out = ls.parse_pool_text(text)
        got = [(c["ip"], c["port"], c["tag"]) for c in out]
        self.assertEqual(got, [("1.2.3.4", 8443, "SG"), ("5.6.7.8", 443, "HK"), ("9.9.9.9", 2053, "")])
        self.assertTrue(all(c["source"] == "pool" for c in out))

    def test_parse_official_ranges(self):
        nets = ls.parse_official_ranges("104.16.0.0/13\n# c\n173.245.48.0/20\nnope\n")
        self.assertEqual(nets, ["104.16.0.0/13", "173.245.48.0/20"])

    def test_validate_domain(self):
        self.assertEqual(ls.validate_domain("EDGE.Example.COM."), "edge.example.com")
        for bad in ("", "localhost", "http://a.com", "a b.com", "-a.com"):
            with self.assertRaises(ls.ScanError):
                ls.validate_domain(bad)

    def test_sample_official(self):
        rng = random.Random(1)
        ips = ls.sample_official(["104.16.0.0/13", "173.245.48.0/20"], 5, rng)
        self.assertEqual(len(ips), 10)
        allowed = [ipaddress.IPv4Network("104.16.0.0/13"), ipaddress.IPv4Network("173.245.48.0/20")]
        for ip in ips:
            addr = ipaddress.IPv4Address(ip)
            self.assertTrue(any(addr in n for n in allowed))
            self.assertFalse(ip.endswith((".0", ".255")))

    def test_neighbors(self):
        self.assertEqual(ls.neighbors_of("1.2.3.4", 2), ["1.2.3.2", "1.2.3.3", "1.2.3.5", "1.2.3.6"])
        self.assertIn("1.2.3.254", ls.neighbors_of("1.2.3.255", 1))

    def test_ipportcolo_format(self):
        lines = ls.format_ipportcolo([
            {"ip": "103.167.151.85", "port": 8443, "colo": "sg"},
            {"ip": "1.2.3.4", "port": 443, "colo": "HKG"},
        ])
        self.assertEqual(lines, ["103.167.151.85:8443#SG", "1.2.3.4:443#HKG"])
        self.assertTrue(all(ls.is_valid_ipportcolo(x) for x in lines))
        self.assertFalse(ls.is_valid_ipportcolo("1.2.3.4:443"))

    def test_tls_slow(self):
        self.assertTrue(ls.is_tls_slow(504.0, 2463.0))
        self.assertFalse(ls.is_tls_slow(170.0, 300.0))
        self.assertFalse(ls.is_tls_slow(700.0, 900.0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
