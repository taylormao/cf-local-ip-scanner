#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_local_scan_store.py - pick / store / reports tests (offline)."""

import tempfile
import unittest
from pathlib import Path

import local_scan as ls
from test_local_scan import make_row


class TestPick(unittest.TestCase):
    def test_constraints_and_roles(self):
        rows = [make_row(f"104.21.0.{i}", colo="HKG", tcp=80.0 - i, down=40.0 + i, tls=100.0)
                for i in (1, 2, 3, 4)]
        rows.append(make_row("104.22.0.1", colo="SEA", tcp=90.0, down=30.0))
        rows.append(make_row("104.22.1.1", colo="LAX", tcp=95.0, down=25.0))
        rows.append(make_row("8.8.8.8", colo="HKG", tcp=50.0, down=1.0))
        picked = ls.pick_recommendations(rows, count=6, min_mbps=8.0)
        colos = [r["colo"] for r in picked]
        self.assertLessEqual(colos.count("HKG"), 2)
        nets = [ls._s24(r["ip"]) for r in picked]
        for net in set(nets):
            self.assertLessEqual(nets.count(net), 2)
        self.assertEqual(picked[0]["role"], "主用")
        self.assertTrue(all(r["role"] == "备用" for r in picked[1:]))
        self.assertTrue(all(r["down_mbps"] >= 8.0 for r in picked))

    def test_policies(self):
        rows = [
            make_row("104.21.0.1", colo="SJC", tcp=50.0, down=10.0, tls=400.0),
            make_row("104.22.0.1", colo="LAX", tcp=250.0, down=45.0, tls=200.0),
        ]
        self.assertEqual(ls.pick_recommendations(rows, 1, "latency")[0]["ip"], "104.21.0.1")
        self.assertEqual(ls.pick_recommendations(rows, 1, "bandwidth")[0]["ip"], "104.22.0.1")


class TestStoreAndReports(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = str(Path(self.tmp.name) / "history.json")
        self.report = str(Path(self.tmp.name) / "report")

    def test_store_merge(self):
        store = ls.load_local_store(self.store)
        r1 = make_row("1.2.3.4", port=8443, down=20.0)
        ls.update_local_store(store, [r1], "edge.example.com")
        ls.save_local_store(store, self.store)
        data = ls.load_local_store(self.store)
        key = "1.2.3.4:8443"
        self.assertIn(key, data["ips"])
        rec = data["ips"][key]
        self.assertEqual(rec["runs"], 1)
        self.assertEqual(rec["port"], 8443)
        self.assertEqual(rec["last"]["down_mbps"], 20.0)
        r2 = make_row("1.2.3.4", port=8443, down=5.0)
        ls.update_local_store(data, [r2], "edge.example.com")
        rec = data["ips"][key]
        self.assertEqual(rec["runs"], 2)
        self.assertEqual(rec["best"]["down_mbps"], 20.0)
        self.assertEqual(rec["last"]["down_mbps"], 5.0)
        self.assertIsNotNone(rec["stability"])
        self.assertEqual(len(rec["history"]), 2)
        r3 = make_row("1.2.3.4", port=8443, colo="SIN", down=15.0)
        ls.update_local_store(data, [r3], "edge.example.com")
        self.assertEqual(r3.get("colo_changed_from"), "HKG")
        rec = data["ips"][key]
        self.assertEqual(rec["colo"], "SIN")
        self.assertEqual(rec["colo_changes"][-1]["from"], "HKG")
        self.assertEqual(rec["colo_changes"][-1]["to"], "SIN")

    def test_local_score_penalizes_slow_tls(self):
        fast_tls = ls.calc_local_score(80.0, 5.0, 0.0, 50.0, 100.0)
        slow_tls = ls.calc_local_score(80.0, 5.0, 0.0, 50.0, 2000.0)
        self.assertGreater(fast_tls, slow_tls)
        self.assertGreater(fast_tls, 90.0)

    def test_sample_pool_stratified(self):
        entries = [{"ip": f"10.0.{i}.1", "port": 443} for i in range(80)]
        entries += [{"ip": f"10.1.{i}.1", "port": 8443} for i in range(80)]
        out = ls.sample_pool(entries, 100, __import__("random").Random(3))
        self.assertEqual(len(out), 100)
        self.assertEqual(len({(e["ip"], e["port"]) for e in out}), 100)
        n443 = sum(1 for e in out if e["port"] == 443)
        self.assertEqual(n443, 60)

    def test_sample_pool_multi_keeps_small_sources(self):
        big = [{"ip": f"10.0.{i}.1", "port": 443} for i in range(400)]
        small = [{"ip": f"10.1.{i}.1", "port": 443} for i in range(18)]
        tiny = [{"ip": f"10.2.{i}.1", "port": 443} for i in range(5)]
        out = ls.sample_pool_multi([big, small, tiny], 120, __import__("random").Random(5))
        self.assertEqual(len(out), 120)
        keys = {(e["ip"], e["port"]) for e in out}
        self.assertEqual(len(keys), 120)
        ips = {e["ip"] for e in out}
        self.assertTrue(all(f"10.1.{i}.1" in ips for i in range(18)))
        self.assertTrue(all(f"10.2.{i}.1" in ips for i in range(5)))

    def test_default_pool_urls_include_zip_and_extras(self):
        self.assertTrue(any("zip.cm.edu.kg/all.txt" in u for u in ls.DEFAULT_POOL_URLS))
        self.assertGreaterEqual(len(ls.DEFAULT_POOL_URLS), 2)
        s = ls.load_settings("__nonexistent_settings__.json")
        self.assertEqual(s["pool_urls"], ls.DEFAULT_POOL_URLS)

    def test_reports(self):
        rows = [make_row("1.1.1.1", colo="HKG", tcp=80.0, down=40.0),
                make_row("2.2.2.2", colo="SEA", tcp=150.0, down=20.0)]
        picked = ls.pick_recommendations(rows)
        meta = {
            "generated": "2026-12-15T23:00:00+08:00", "sni": "edge.example.com",
            "profile": "quick", "profile_label": "快速档", "elapsed_s": 12.3,
            "counts": {"candidates": 10, "l0": 5, "l1": 3, "l3": 2, "blocked_1034": 1},
            "policy": "balanced", "min_mbps": 8.0, "cancelled": False,
        }
        files = ls.write_reports(meta, rows, picked, self.report)
        for key in ("all", "recommended", "clash", "summary"):
            self.assertTrue(Path(files[key]).exists(), key)
        self.assertTrue(Path(files["snapshot"]).is_dir())
        self.assertTrue((Path(files["snapshot"]) / "all-ipportcolo.txt").exists())
        all_lines = Path(files["all"]).read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(all_lines, ["1.1.1.1:443#HKG", "2.2.2.2:443#SEA"])
        self.assertTrue(all(ls.is_valid_ipportcolo(x) for x in all_lines))
        rec_lines = Path(files["recommended"]).read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(rec_lines[0], "1.1.1.1:443#HKG")
        self.assertIn("主用", Path(files["summary"]).read_text(encoding="utf-8"))

    def test_reports_empty_pick(self):
        rows = [make_row("1.1.1.1", colo="HKG", tcp=80.0, down=2.0)]
        meta = {"generated": "x", "sni": "edge.example.com", "profile": "quick",
                "profile_label": "快速档", "elapsed_s": 1.0, "counts": {},
                "policy": "balanced", "min_mbps": 8.0, "cancelled": False}
        files = ls.write_reports(meta, rows, [], self.report)
        self.assertEqual(Path(files["recommended"]).read_text(encoding="utf-8"), "")
        self.assertIn("没有 IP 达到", Path(files["summary"]).read_text(encoding="utf-8"))


    def test_merge_watch_ttl_cleanup(self):
        from datetime import datetime, timedelta
        now = datetime.now().astimezone()
        old = (now - timedelta(days=10)).replace(microsecond=0).isoformat()
        fresh = (now - timedelta(days=1)).replace(microsecond=0).isoformat()
        watch = {"entries": {
            "9.9.9.9:443": {"ip": "9.9.9.9", "port": 443, "seen": 1, "last_seen": old,
                            "tcp_avg_ms": 10.0, "tls_ms": 10.0},
            "8.8.8.8:443": {"ip": "8.8.8.8", "port": 443, "seen": 1, "last_seen": fresh,
                            "tcp_avg_ms": 20.0, "tls_ms": 20.0},
        }}
        valid = [{"ip": "1.2.3.4", "port": 443, "source": "pool", "origin": "pool",
                  "tcp_avg_ms": 50.0, "tls_ms": 100.0, "tls_res": {"colo": "HKG", "tls_ms": 100.0}}]
        ls.merge_watch(watch, valid, "edge.example.com", ttl_days=7, now=now)
        self.assertNotIn("9.9.9.9:443", watch["entries"])
        self.assertIn("8.8.8.8:443", watch["entries"])
        self.assertIn("1.2.3.4:443", watch["entries"])
        self.assertEqual(watch["entries"]["1.2.3.4:443"]["last_seen"], now.replace(microsecond=0).isoformat())
        self.assertEqual(watch["ttl_days"], 7)

    def test_merge_watch_keeps_fresh_on_rerun(self):
        from datetime import datetime, timedelta
        now = datetime.now().astimezone()
        fresh = (now - timedelta(days=3)).replace(microsecond=0).isoformat()
        watch = {"entries": {"8.8.8.8:443": {"ip": "8.8.8.8", "port": 443, "seen": 1,
                                              "last_seen": fresh, "tcp_avg_ms": 20.0, "tls_ms": 20.0}}}
        ls.merge_watch(watch, [], "edge.example.com", ttl_days=7, now=now)
        self.assertIn("8.8.8.8:443", watch["entries"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
