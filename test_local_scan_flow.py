#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_local_scan_flow.py - Scanner flow tests with fake probes (offline)."""

import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import local_scan as ls

SNI = "edge.example.com"
POOL_TEXT = ("1.1.1.1:443#HK\n2.2.2.2:8443#JP\n3.3.3.3:443#HK\n"
             "4.4.4.4:2053#SG\n5.5.5.5:443#US\n6.6.6.6:443#US\n")


def fake_getaddrinfo(host, port, *a, **kw):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.21.84.162", port))]


def make_probes(state, speed_override=None):
    lat = {("1.1.1.1", 443): 80.0, ("2.2.2.2", 8443): 150.0,
           ("3.3.3.3", 443): 170.0, ("4.4.4.4", 2053): 60.0, ("5.5.5.5", 443): 120.0}
    tls_map = {
        ("1.1.1.1", 443): ("HKG", 100.0),
        ("2.2.2.2", 8443): ("NRT", 300.0),
        ("3.3.3.3", 443): ("HKG", 400.0),
        ("4.4.4.4", 2053): ("SIN", 100.0),
        ("5.5.5.5", 443): ("SJC", 50.0),
    }
    speed_map = {("1.1.1.1", 443): 50.0, ("2.2.2.2", 8443): 20.0,
                 ("3.3.3.3", 443): 10.0, ("4.4.4.4", 2053): 2.0}
    if speed_override:
        speed_map.update(speed_override)

    def tcp(ip, port, rounds, timeout, interval):
        if ip.startswith("104.16."):
            return True, 180.0, 200.0, 5.0, 0.0, []
        if (ip, port) in lat:
            return True, lat[(ip, port)] * 0.9, lat[(ip, port)], 2.0, 0.0, []
        return False, 0.0, 0.0, 0.0, 100.0, []

    def tls(ip, port, sni, timeout):
        assert sni == SNI
        state["tls_calls"].append((ip, port))
        if ip.startswith("104.16."):
            return {"ok": True, "tls_ms": 500.0, "colo": "LAX", "cf_ip": ip}
        if (ip, port) == ("5.5.5.5", 443):
            return {"ok": False, "err": "edge-1034", "tls_ms": 50.0}
        if (ip, port) in tls_map:
            colo, tls_ms = tls_map[(ip, port)]
            return {"ok": True, "tls_ms": tls_ms, "colo": colo, "cf_ip": ip}
        return {"ok": False, "err": "tls:SSLError"}

    def speed(ip, port, sni, threads, seconds, chunk, timeout, host=None, path=None):
        assert sni == "speed.cloudflare.com" and host == "speed.cloudflare.com"
        with state["lock"]:
            state["active"] += 1
            state["max_active"] = max(state["max_active"], state["active"])
        try:
            time.sleep(0.003)
            state["speed_calls"].append((ip, port))
            if ip.startswith("104.16."):
                return 6.0, 1
            return speed_map.get((ip, port), 0.0), 1
        finally:
            with state["lock"]:
                state["active"] -= 1

    return {"tcp": tcp, "tls": tls, "speed": speed}


class TestScannerFlow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = os.path.join(tmp.name, "history.json")
        self.report = os.path.join(tmp.name, "report")
        self.logs = os.path.join(tmp.name, "logs")
        self.patch = mock.patch.object(ls.socket, "getaddrinfo", fake_getaddrinfo)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def _scanner(self, state, **kw):
        params = dict(sni=SNI, profile="quick", port=443, pool_urls=[], min_mbps=8.0,
                      store_path=self.store, report_dir=self.report, log_dir=self.logs,
                      probes=make_probes(state), pool_text=POOL_TEXT,
                      cidrs=["104.16.0.0/20"], seed=7, callback=kw.pop("callback", None))
        params.update(kw)
        return ls.Scanner(**params)

    def test_full_flow(self):
        state = {"lock": threading.Lock(), "active": 0, "max_active": 0,
                 "tls_calls": [], "speed_calls": []}
        events = []
        sc = self._scanner(state, callback=events.append)
        res = sc.run()
        self.assertFalse(res["cancelled"])
        self.assertEqual(res["counts"]["candidates"], 16)
        self.assertEqual(res["counts"]["l0"], 15)
        self.assertEqual(res["counts"]["blocked_1034"], 1)
        self.assertEqual(res["counts"]["l1"], 14)
        self.assertEqual(res["counts"]["l3"], 14)
        self.assertEqual(len(res["rows"]), 14)
        self.assertEqual(state["max_active"], 1)
        ips = [r["ip"] for r in res["rows"]]
        self.assertNotIn("5.5.5.5", ips)
        self.assertNotIn("6.6.6.6", ips)
        self.assertEqual(res["rows"][0]["ip"], "1.1.1.1")
        self.assertEqual(res["rows"][0]["grade"], "S")
        picked = res["pick"]
        self.assertEqual([r["ip"] for r in picked], ["1.1.1.1", "2.2.2.2", "3.3.3.3"])
        self.assertTrue(all(r["down_mbps"] >= 8.0 for r in picked))
        files = res["files"]
        all_lines = Path(files["all"]).read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(all_lines), 14)
        self.assertTrue(all(ls.is_valid_ipportcolo(x) for x in all_lines))
        self.assertIn("2.2.2.2:8443#NRT", all_lines)
        rec = Path(files["recommended"]).read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(rec, ["1.1.1.1:443#HKG", "2.2.2.2:8443#NRT", "3.3.3.3:443#HKG"])
        self.assertIn("snapshot", files)
        self.assertTrue(Path(files["snapshot"]).exists())
        watch = ls.load_watch(os.path.join(os.path.dirname(self.store), "local_scan_watch.json"))
        self.assertIn("1.1.1.1:443", watch["entries"])
        self.assertEqual(watch["entries"]["2.2.2.2:8443"]["origin"], "pool")
        self.assertTrue(res["log_file"])
        log_text = Path(res["log_file"]).read_text(encoding="utf-8")
        self.assertIn("候选来源", log_text)
        self.assertIn("观察名单已更新", log_text)
        self.assertIn("完成：测速", log_text)
        self.assertIn("日志已保存", log_text)
        self.assertEqual(res["meta"]["log_file"], res["log_file"])
        store = ls.load_local_store(self.store)
        self.assertIn("1.1.1.1:443", store["ips"])
        self.assertIn("2.2.2.2:8443", store["ips"])
        types = [e["type"] for e in events]
        self.assertIn("row", types)
        self.assertIn("done", types)
        self.assertIn("funnel", types)

    def test_cancel_before_l0(self):
        state = {"lock": threading.Lock(), "active": 0, "max_active": 0,
                 "tls_calls": [], "speed_calls": []}
        holder = {}

        def cb(ev):
            if ev.get("type") == "start":
                holder["sc"].cancel()

        sc = self._scanner(state, callback=cb)
        holder["sc"] = sc
        res = sc.run()
        self.assertTrue(res["cancelled"])
        self.assertEqual(res["rows"], [])
        self.assertEqual(state["speed_calls"], [])

    def test_fatal_when_no_tcp(self):
        state = {"lock": threading.Lock(), "active": 0, "max_active": 0,
                 "tls_calls": [], "speed_calls": []}

        def dead_tcp(ip, port, rounds, timeout, interval):
            return False, 0.0, 0.0, 0.0, 100.0, []

        sc = self._scanner(state)
        sc._tcp = dead_tcp
        with self.assertRaises(ls.ScanError):
            sc.run()

    def test_neighbor_rounds(self):
        state = {"lock": threading.Lock(), "active": 0, "max_active": 0,
                 "tls_calls": [], "speed_calls": []}
        sc = self._scanner(state)
        sc.prof = dict(sc.prof, neighbor_rounds=1, neighbor_l1_limit=10, neighbor_l3=2)
        res = sc.run()
        self.assertGreater(res["counts"].get("neighbors", 0), 0)
        nb = [r for r in res["rows"] if r["source"] == "neighbors"]
        self.assertGreaterEqual(len(nb), 1)
        self.assertTrue(all(r["source"] == "neighbors" for r in nb))
        self.assertGreater(len(res["rows"]), 14)


    def test_adaptive_prescreen(self):
        state = {"lock": threading.Lock(), "active": 0, "max_active": 0,
                 "tls_calls": [], "speed_calls": []}
        probes = make_probes(state, {("4.4.4.4", 2053): 0.3})
        sc = self._scanner(state, probes=probes)
        res = sc.run()
        by = {(r["ip"], r["port"]): r for r in res["rows"]}
        slow = by[("4.4.4.4", 2053)]
        self.assertTrue(slow["short"])
        self.assertEqual(slow["down_mbps"], 0.3)
        self.assertEqual(slow["prescreen_mbps"], 0.3)
        self.assertFalse(by[("1.1.1.1", 443)]["short"])
        self.assertEqual(res["counts"]["prescreen_drop"], 1)
        self.assertEqual(state["speed_calls"].count(("4.4.4.4", 2053)), 1)
        self.assertEqual(state["speed_calls"].count(("1.1.1.1", 443)), 2)

    def test_quota_selection(self):
        state = {"lock": threading.Lock(), "active": 0, "max_active": 0,
                 "tls_calls": [], "speed_calls": []}
        sc = self._scanner(state)
        valid = []
        for i in range(30):
            valid.append({"ip": f"1.1.{i}.1", "port": 443, "source": "pool",
                          "origin": "pool", "tcp_avg_ms": 50.0 + i, "loss_pct": 0.0,
                          "tcp_jitter_ms": 0.0,
                          "tls_res": {"colo": ["HKG", "SIN", "NRT"][i % 3], "tls_ms": 100.0}})
        for i in range(30):
            valid.append({"ip": f"104.16.{i}.1", "port": 443, "source": "official",
                          "origin": "official", "tcp_avg_ms": 200.0 + i, "loss_pct": 0.0,
                          "tcp_jitter_ms": 0.0,
                          "tls_res": {"colo": ["LAX", "SJC"][i % 2], "tls_ms": 300.0}})
        targets = sc._select_l3_targets(valid, sc.prof)
        self.assertEqual(len(targets), 24)
        n_off = sum(1 for r in targets if r["origin"] == "official")
        n_pool = sum(1 for r in targets if r["origin"] == "pool")
        self.assertEqual(n_pool, 10)
        self.assertEqual(n_off, 14)
        cols = {r["tls_res"]["colo"] for r in targets if r["origin"] == "official"}
        self.assertEqual(cols, {"LAX", "SJC"})

    def test_l3_fallback_prioritizes_official_and_caps_pool(self):
        state = {"lock": threading.Lock(), "active": 0, "max_active": 0,
                 "tls_calls": [], "speed_calls": []}
        sc = self._scanner(state)
        valid = []
        for i in range(2):
            valid.append({"ip": f"104.16.{i}.1", "port": 443, "origin": "official",
                          "source": "official", "tcp_avg_ms": 200.0 + i,
                          "tls_res": {"colo": "LAX", "tls_ms": 300.0}})
        for i in range(40):
            valid.append({"ip": f"1.1.{i}.1", "port": 443, "origin": "pool",
                          "source": "pool", "tcp_avg_ms": 50.0 + i,
                          "tls_res": {"colo": ["HKG", "SIN"][i % 2], "tls_ms": 100.0}})
        targets = sc._select_l3_targets(valid, sc.prof)
        n_off = sum(1 for r in targets if r["origin"] == "official")
        n_pool = sum(1 for r in targets if r["origin"] == "pool")
        self.assertEqual(n_off, 2)
        self.assertEqual(n_pool, 12)   # 池配额 10，补位上限 ceil(10*1.2)=12
        self.assertEqual(len(targets), 14)

    def test_l1_official_reserve(self):
        state = {"lock": threading.Lock(), "active": 0, "max_active": 0,
                 "tls_calls": [], "speed_calls": []}
        sc = self._scanner(state)
        prof = dict(sc.prof, l1_limit=100, l1_official_ratio=0.5)
        pool_alive = [{"ip": f"1.1.{i // 250}.{i % 250 + 1}", "port": 443, "origin": "pool",
                       "tcp_avg_ms": 10.0 + i * 0.01, "loss_pct": 0.0, "tcp_jitter_ms": 0.0}
                      for i in range(150)]
        off_alive = [{"ip": f"104.16.{i // 250}.{i % 250 + 1}", "port": 443, "origin": "official",
                      "tcp_avg_ms": 200.0 + i, "loss_pct": 0.0, "tcp_jitter_ms": 0.0}
                     for i in range(20)]
        items = sc._select_l1_targets(pool_alive + off_alive, prof)
        self.assertEqual(len(items), 100)
        self.assertEqual(sum(1 for r in items if r["origin"] == "official"), 20)
        self.assertEqual(sum(1 for r in items if r["origin"] == "pool"), 80)

        off_more = [{"ip": f"104.17.{i // 250}.{i % 250 + 1}", "port": 443, "origin": "official",
                     "tcp_avg_ms": 210.0 + i, "loss_pct": 0.0, "tcp_jitter_ms": 0.0}
                    for i in range(60)]
        items2 = sc._select_l1_targets(pool_alive + off_alive + off_more, prof)
        self.assertEqual(len(items2), 100)
        self.assertEqual(sum(1 for r in items2 if r["origin"] == "official"), 50)
        self.assertEqual(sum(1 for r in items2 if r["origin"] == "pool"), 50)

        items3 = sc._select_l1_targets(pool_alive + off_alive[:5], prof)
        self.assertEqual(len(items3), 100)
        self.assertEqual(sum(1 for r in items3 if r["origin"] == "official"), 5)

    def test_watch_reuse_next_run(self):
        state = {"lock": threading.Lock(), "active": 0, "max_active": 0,
                 "tls_calls": [], "speed_calls": []}
        sc = self._scanner(state)
        sc.prof = dict(sc.prof, l3_limit=2, l3_quota={"pool": 1, "official": 1, "other": 0})
        res1 = sc.run()
        self.assertEqual(len(res1["rows"]), 2)
        watch_path = os.path.join(os.path.dirname(self.store), "local_scan_watch.json")
        watch = ls.load_watch(watch_path)
        self.assertGreater(len(watch["entries"]), 2)
        events2 = []
        sc2 = self._scanner(state, pool_text="", cidrs=[], callback=events2.append)
        res2 = sc2.run()
        logs = "\n".join(e.get("msg", "") for e in events2 if e.get("type") == "log")
        self.assertIn("观察", logs)
        self.assertEqual(res2["counts"]["candidates"], 14)
        self.assertEqual(len(res2["rows"]), 14)


if __name__ == "__main__":
    unittest.main(verbosity=2)
