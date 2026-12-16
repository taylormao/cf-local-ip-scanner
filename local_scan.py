#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
local_scan.py — 本机优选 IP 扫描引擎（GUI / CLI 共用，纯标准库）

设计见 REQUIREMENTS-本机优选IP扫描器.md (v0.2)：
  候选 = 官方段(按/24采样) + 第三方反代池(默认 zip.cm.edu.kg/all.txt) + 历史库
  L0  TCP 握手（高并发粗筛）
  L1  TLS 握手（真实 SNI = 你的 Worker 节点域名）
  L2  /cdn-cgi/trace 读 colo，剔除 1034 Edge IP Restricted
  L3  下载测速（speed.cloudflare.com，**串行**：同一时间只测 1 个 IP，避免互抢带宽）
  邻域：对官方段胜出者同 /24 扩散复测（深度档最多 2 轮）
  归档：data/local_scan_history.json（按 ip:port 为键）+ report/local/*

探测函数可在构造时注入（probes=...），方便单元测试离线运行。
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import random
import re
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from cf_node_test import SPEED_HOST, speed_probe, tcp_probe, tls_probe  # noqa: E402
from cfip import (CF_V4_RANGES, PREFERRED_COLOS, calc_grade, calc_score,  # noqa: E402
                  classify_colo, classify_range)

# ------------------------------------------------------------------ 常量

DEFAULT_SNI = os.environ.get("CF_SCANNER_SNI", "")
BACKUP_SNI = os.environ.get("CF_SCANNER_BACKUP_SNI", "")
DEFAULT_POOL_URLS = [
    "https://zip.cm.edu.kg/all.txt",
    "https://ipdb.api.030101.xyz/?type=bestproxy&country=true",
    "https://ipdb.api.030101.xyz/?type=bestcf&country=true",
]
DEFAULT_PORT = 443
MIN_MBPS_DEFAULT = 8.0

DEFAULT_STORE = HERE / "data" / "local_scan_history.json"
DEFAULT_SETTINGS = HERE / "data" / "local_scan_settings.json"
DEFAULT_REPORT_DIR = HERE / "report" / "local"
DEFAULT_LOG_DIR = HERE / "logs"

DEFAULT_SETTINGS_DICT = {
    "sni": DEFAULT_SNI,
    "port": DEFAULT_PORT,
    "profile": "deep",
    "pool_urls": list(DEFAULT_POOL_URLS),
    "min_mbps": MIN_MBPS_DEFAULT,
    "prescreen_mbps": 1.2,
    "policy": "balanced",
    "pick_count": 5,
}

PROFILES = {
    "quick": {
        "label": "快速档（约2~3分钟）",
        "sample_per_cidr": 10, "pool_limit": 1500, "history_limit": 60, "watch_limit": 25,
        "l0_rounds": 3, "l0_timeout": 1.0, "l0_concurrency": 200,
        "l1_limit": 120, "l1_concurrency": 40, "l1_timeout": 4.0, "l1_official_ratio": 0.5,
        "l3_limit": 24, "l3_seconds": 5.0, "l3_prescreen_seconds": 2.0,
        "l3_prescreen_mbps": 1.2, "l3_threads": 4, "chunk": 2 * 1024 * 1024,
        "l3_quota": {"pool": 10, "official": 14}, "l3_pool_cap_ratio": 1.2,
        "neighbor_rounds": 0, "neighbor_span": 4, "neighbor_l1_limit": 40, "neighbor_l3": 0,
    },
    "standard": {
        "label": "标准档（约6~9分钟）",
        "sample_per_cidr": 55, "pool_limit": 3000, "history_limit": 80, "watch_limit": 50,
        "l0_rounds": 3, "l0_timeout": 1.2, "l0_concurrency": 200,
        "l1_limit": 220, "l1_concurrency": 40, "l1_timeout": 4.0, "l1_official_ratio": 0.5,
        "l3_limit": 45, "l3_seconds": 6.0, "l3_prescreen_seconds": 2.0,
        "l3_prescreen_mbps": 1.2, "l3_threads": 4, "chunk": 5 * 1024 * 1024,
        "l3_quota": {"pool": 19, "official": 26}, "l3_pool_cap_ratio": 1.2,
        "neighbor_rounds": 1, "neighbor_span": 6, "neighbor_l1_limit": 60, "neighbor_l3": 12,
    },
    "deep": {
        "label": "深度档（10分钟+）",
        "sample_per_cidr": 140, "pool_limit": 9000, "history_limit": 120, "watch_limit": 100,
        "l0_rounds": 4, "l0_timeout": 1.5, "l0_concurrency": 200,
        "l1_limit": 420, "l1_concurrency": 48, "l1_timeout": 4.0, "l1_official_ratio": 0.5,
        "l3_limit": 80, "l3_seconds": 8.0, "l3_prescreen_seconds": 2.0,
        "l3_prescreen_mbps": 1.2, "l3_threads": 4, "chunk": 5 * 1024 * 1024,
        "l3_quota": {"pool": 35, "official": 45}, "l3_pool_cap_ratio": 1.2,
        "neighbor_rounds": 2, "neighbor_span": 6, "neighbor_l1_limit": 80, "neighbor_l3": 30,
    },
}

_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_IPPORTCOLO_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}#[A-Z]{2,4}$")


class ScanError(Exception):
    """可预期的致命错误（参数、网络、无候选等），由 GUI 显示给用户。"""


# ------------------------------------------------------------------ 基础工具

def now_iso():
    return datetime.now().astimezone().replace(microsecond=0).isoformat()


def validate_domain(domain):
    d = (domain or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(d):
        raise ScanError(f"域名格式不正确：{domain!r}")
    return d


def _s24(ip):
    parts = str(ip).split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else str(ip)


def infer_origin(ip, rec=None):
    """判断 IP 的来源大类：official（CF 自有段）/ pool（第三方反代池）。"""
    origin = (rec or {}).get("origin")
    if origin in ("official", "pool"):
        return origin
    try:
        return "official" if classify_range(ip) != "段外" else "pool"
    except Exception:
        return "pool"


def is_valid_ipportcolo(line):
    return bool(_IPPORTCOLO_RE.match(line.strip()))


def is_tls_slow(tcp_avg_ms, tls_ms):
    """TLS 握手明显慢于 TCP：首连会卡（如 TCP 504ms / TLS 2463ms）。"""
    try:
        return tls_ms >= 800 and tls_ms >= max(600.0, 2.5 * tcp_avg_ms)
    except TypeError:
        return False


def calc_local_score(tcp_avg_ms, tcp_jitter_ms, loss_pct, down_mbps, tls_ms=0.0):
    """本地综合评分：在 cfip.calc_score 基础上把 TLS 握手计入延迟项（权重 0.25），
    避免 TCP 很快但 TLS 要 2 秒的 IP 评分虚高。"""
    eff_lat = (tcp_avg_ms or 0.0) + 0.25 * (tls_ms or 0.0)
    s = (min((down_mbps or 0.0) / 50.0, 1.2) * 70
         + max(0.0, 1 - eff_lat / 500) * 15
         + max(0.0, 1 - (tcp_jitter_ms or 0.0) / 100) * 10
         + max(0.0, 1 - (loss_pct or 0.0) / 100) * 5)
    return round(s, 2)


# ------------------------------------------------------------------ 设置 / 历史库

def load_settings(path=DEFAULT_SETTINGS):
    p = Path(path)
    data = dict(DEFAULT_SETTINGS_DICT)
    data["pool_urls"] = list(DEFAULT_POOL_URLS)
    if p.exists():
        try:
            with open(p, encoding="utf-8") as fh:
                saved = json.load(fh)
            if isinstance(saved, dict):
                for k in data:
                    if k in saved:
                        data[k] = saved[k]
        except (OSError, ValueError):
            pass
    if not isinstance(data.get("pool_urls"), list) or not data["pool_urls"]:
        data["pool_urls"] = list(DEFAULT_POOL_URLS)
    if data.get("profile") not in PROFILES:
        data["profile"] = "deep"
    return data


def save_settings(settings, path=DEFAULT_SETTINGS):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(settings, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, p)


def load_local_store(path=DEFAULT_STORE):
    p = Path(path)
    if not p.exists():
        return {"updated": None, "sni": None, "ips": {}}
    try:
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
        data.setdefault("ips", {})
        return data
    except (OSError, ValueError):
        return {"updated": None, "sni": None, "ips": {}}


def save_local_store(store, path=DEFAULT_STORE):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.exists():
        backup = p.with_name("local_scan_history.backup.json")
        try:
            shutil.copy2(p, backup)
        except OSError:
            pass
    tmp = p.with_suffix(p.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(store, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, p)


def default_watch_path(store_path=None):
    p = Path(store_path or DEFAULT_STORE)
    return p.with_name("local_scan_watch.json")


def load_watch(path=None):
    p = Path(path) if path else default_watch_path()
    if not p.exists():
        return {"updated": None, "sni": None, "entries": {}}
    try:
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
        data.setdefault("entries", {})
        return data
    except (OSError, ValueError):
        return {"updated": None, "sni": None, "entries": {}}


def save_watch(watch, path=None):
    p = Path(path) if path else default_watch_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(watch, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, p)


def merge_watch(watch, valid_items, sni, limit=2500, ttl_days=7, now=None):
    """把本轮通过 L1/L2 的条目并入观察名单（供下一轮优先送 L3）。
    - 超过 ttl_days 天没有被任何一轮重新验证通过的旧条目会被清理，避免过期条目占名额；
    - 本轮校验通过的条目刷新 last_seen / 指标；
    - 总数超过 limit 时按 tcp_avg + 0.3*tls 保留最优的 limit 条。"""
    entries = watch.setdefault("entries", {})
    now_dt = now or datetime.now().astimezone()
    ts = now_dt.replace(microsecond=0).isoformat()
    if ttl_days and float(ttl_days) > 0:
        cutoff = (now_dt - timedelta(days=float(ttl_days))).timestamp()
        stale = []
        for key, rec in entries.items():
            try:
                old_ts = datetime.fromisoformat(str(rec.get("last_seen") or "")).timestamp()
            except ValueError:
                old_ts = 0.0
            if old_ts < cutoff:
                stale.append(key)
        for key in stale:
            entries.pop(key, None)
    for v in valid_items:
        key = _rec_key(v["ip"], v["port"])
        tr = v.get("tls_res") or {}
        rec = entries.setdefault(key, {"ip": v["ip"], "port": int(v["port"]), "seen": 0})
        rec["source"] = v.get("source", "")
        rec["origin"] = v.get("origin", "")
        rec["tag"] = v.get("tag", "")
        rec["sources"] = list(v.get("sources") or [])
        rec["tcp_min_ms"] = v.get("tcp_min_ms", 0.0)
        rec["tcp_avg_ms"] = v.get("tcp_avg_ms", 0.0)
        rec["tcp_jitter_ms"] = v.get("tcp_jitter_ms", 0.0)
        rec["loss_pct"] = v.get("loss_pct", 0.0)
        rec["tls_ms"] = round(float(tr.get("tls_ms") or 0.0), 1)
        rec["colo"] = str(tr.get("colo", "?")).upper()
        rec["last_seen"] = ts
        rec["seen"] = rec.get("seen", 0) + 1
    if len(entries) > limit:
        ranked = sorted(entries.items(), key=lambda kv: (
            kv[1].get("tcp_avg_ms", 9999) + 0.3 * kv[1].get("tls_ms", 9999),
            kv[1].get("last_seen", "")), reverse=False)
        keep = dict(ranked[:limit])
        watch["entries"] = entries = keep
    watch["updated"] = ts
    watch["sni"] = sni
    watch["ttl_days"] = ttl_days
    return watch


def _rec_key(ip, port):
    return f"{ip}:{port}"


def update_local_store(store, rows, sni):
    """把本轮 L3 测过的行增量合并进历史库（键 = ip:port）。"""
    ips = store.setdefault("ips", {})
    ts = now_iso()
    for r in rows:
        key = _rec_key(r["ip"], r["port"])
        rec = ips.setdefault(key, {
            "ip": r["ip"], "port": r["port"], "runs": 0,
            "first_seen": ts, "history": [],
        })
        rec["ip"], rec["port"] = r["ip"], r["port"]
        rec["source"] = r.get("source", "")
        rec["origin"] = r.get("origin", "") or rec.get("origin", "")
        rec["tag"] = r.get("tag", "")
        rec["sources"] = list(r.get("sources") or [])
        new_colo = str(r.get("colo", "?")).upper()
        old_colo = rec.get("colo") if rec.get("runs", 0) > 0 else None
        if old_colo and old_colo not in ("", "?") and old_colo != new_colo:
            r["colo_changed_from"] = old_colo
            changes = rec.setdefault("colo_changes", [])
            changes.append({"ts": ts, "from": old_colo, "to": new_colo})
            rec["colo_changes"] = changes[-10:]
        rec["colo"] = new_colo
        rec["city"], rec["region"] = classify_colo(rec["colo"])
        rec["cf_range"] = classify_range(r["ip"])
        rec["grade"] = r.get("grade", "F")
        rec["preferred"] = rec["colo"] in PREFERRED_COLOS
        rec["last"] = {
            "tcp_avg_ms": r.get("tcp_avg_ms"),
            "tcp_jitter_ms": r.get("tcp_jitter_ms"),
            "loss_pct": r.get("loss_pct"),
            "tls_ms": r.get("tls_ms"),
            "down_mbps": r.get("down_mbps", 0.0),
            "score": r.get("score", 0.0),
        }
        old_best = rec.get("best") or {}
        if r.get("score", 0) >= old_best.get("score", -1):
            rec["best"] = dict(rec["last"])
        rec["runs"] = rec.get("runs", 0) + 1
        rec["last_seen"] = ts
        rec["history"] = (rec.get("history", []) + [{
            "ts": ts, "score": r.get("score", 0.0),
            "down_mbps": r.get("down_mbps", 0.0),
            "tcp_avg_ms": r.get("tcp_avg_ms"),
            "colo": r.get("colo", "?"),
        }])[-30:]
        scores = [h["score"] for h in rec["history"]]
        if len(scores) >= 2 and statistics.mean(scores) > 0:
            rec["stability"] = round(
                max(0.0, 1 - statistics.pstdev(scores) / statistics.mean(scores)), 3)
        else:
            rec["stability"] = None
    store["updated"] = ts
    store["sni"] = sni
    return store


# ------------------------------------------------------------------ 数据抓取

def fetch_text(url, timeout=15.0):
    """直连抓取（显式绕过系统代理），返回解码文本。"""
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "cf-local-scan/1.0"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(4 * 1024 * 1024)
    return raw.decode("utf-8", "ignore")


def parse_official_ranges(text):
    nets = []
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or ":" in s:
            continue
        try:
            net = ipaddress.IPv4Network(s, strict=False)
        except ValueError:
            continue
        if net.prefixlen >= 8:
            nets.append(str(net))
    return nets


def get_official_ranges(timeout=10.0, fallback=True):
    """CF 官方 IPv4 段；失败时用内置静态表兜底。"""
    try:
        txt = fetch_text("https://www.cloudflare.com/ips-v4", timeout=timeout)
        nets = parse_official_ranges(txt)
        if len(nets) >= 5:
            return nets, "online"
    except Exception:
        pass
    if fallback:
        return list(CF_V4_RANGES), "static"
    return [], "failed"


def default_pool_urls():
    return list(DEFAULT_POOL_URLS)


# ------------------------------------------------------------------ 候选生成

def parse_pool_text(text, default_port=DEFAULT_PORT):
    """解析第三方反代池：每行 `ip[:port][#CC]`，返回候选 dict 列表（已去重）。"""
    out, seen = [], set()
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tag = ""
        if "#" in line:
            line, tag = line.split("#", 1)
            tag = tag.strip().upper()[:8]
            line = line.strip()
        if not line:
            continue
        ip_part, port = line, default_port
        if line.count(":") == 1:
            ip_part, _, port_s = line.partition(":")
            try:
                port = int(port_s)
            except ValueError:
                continue
        if not (1 <= port <= 65535):
            continue
        try:
            ip = str(ipaddress.IPv4Address(ip_part.strip()))
        except ValueError:
            continue
        key = _rec_key(ip, port)
        if key in seen:
            continue
        seen.add(key)
        out.append({"ip": ip, "port": port, "source": "pool", "tag": tag, "sources": ["pool"]})
    return out


def sample_pool(entries, limit, rng):
    """反代池抽样：按端口分层，443 优先（约占 60%），其余端口补足；不足则全取。"""
    if not limit or len(entries) <= limit:
        return list(entries)
    p443 = [e for e in entries if int(e.get("port", 443)) == 443]
    others = [e for e in entries if int(e.get("port", 443)) != 443]
    q443 = min(len(p443), max(0, int(round(limit * 0.6))))
    picked = rng.sample(p443, q443)
    rest = limit - len(picked)
    if rest > 0:
        need_other = min(len(others), rest)
        picked += rng.sample(others, need_other)
        rest = limit - len(picked)
    if rest > 0:
        leftovers = [e for e in p443 if e not in picked]
        picked += rng.sample(leftovers, min(rest, len(leftovers)))
    rng.shuffle(picked)
    return picked


def sample_pool_multi(source_lists, limit, rng):
    """多源反代池合并抽样：
    1) 去重（按 ip:port）；
    2) 先用一半名额在各源间均分（每源内部仍按端口分层 443 优先），保证小源不被大源淹没；
    3) 剩余名额从全部剩余条目里按端口分层补足。
    """
    all_entries, seen = [], set()
    uniq_sources = []
    for lst in (source_lists or []):
        cur = []
        for e in lst or []:
            key = (e["ip"], int(e["port"]))
            if key in seen:
                continue
            seen.add(key)
            cur.append(e)
            all_entries.append(e)
        if cur:
            uniq_sources.append(cur)
    if not limit or len(all_entries) <= limit:
        return all_entries
    n = len(uniq_sources)
    base = max(1, (int(limit) // 2) // n) if n else 0
    picked, picked_keys = [], set()
    for cur in uniq_sources:
        for e in sample_pool(cur, base, rng):
            key = (e["ip"], int(e["port"]))
            if key not in picked_keys:
                picked_keys.add(key)
                picked.append(e)
    picked = picked[:limit]
    need = limit - len(picked)
    if need > 0:
        rest = [e for e in all_entries if (e["ip"], int(e["port"])) not in picked_keys]
        if rest:
            picked += sample_pool(rest, need, rng)[:need]
    rng.shuffle(picked)
    return picked[:limit]


def sample_official(cidrs, per_cidr, rng):
    """官方段按 /24 采样：优先让候选分散在不同 /24，避免扎堆。"""
    out = []
    for c in cidrs:
        try:
            net = ipaddress.IPv4Network(c, strict=False)
        except ValueError:
            continue
        if net.num_addresses < 4:
            continue
        n24 = net.num_addresses // 256 if net.prefixlen <= 24 else 0
        for _ in range(per_cidr):
            if n24 and int(net.network_address) % 256 == 0:
                idx = rng.randrange(n24)
                base = int(net.network_address) + idx * 256
                addr = ipaddress.IPv4Address(base + rng.randint(1, 254))
            else:
                addr = net.network_address + rng.randint(1, net.num_addresses - 2)
            out.append(str(addr))
    return out


def neighbors_of(ip, span):
    """同 /24 邻近 IP（不含自身）。"""
    try:
        parts = [int(x) for x in str(ip).split(".")]
    except ValueError:
        return []
    if len(parts) != 4:
        return []
    last = parts[3]
    out = []
    for d in range(1, span + 1):
        for cand in (last - d, last + d):
            if 1 <= cand <= 254:
                out.append(f"{parts[0]}.{parts[1]}.{parts[2]}.{cand}")
    out.sort(key=lambda s: int(s.rsplit(".", 1)[1]))
    return out


# ------------------------------------------------------------------ 环境自检（只读）

def check_environment():
    """只读检测系统代理 / 默认路由是否被 TUN 接管；不修改任何系统设置。"""
    info = {
        "platform": sys.platform,
        "proxy_enabled": False,
        "proxy_server": "",
        "tun_suspected": False,
        "default_gateway": "",
        "default_iface_ip": "",
        "default_metric": None,
        "notes": [],
    }
    if sys.platform != "win32":
        return info
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            for name, key in (("ProxyEnable", "proxy_enabled"), ("ProxyServer", "proxy_server")):
                try:
                    val, _ = winreg.QueryValueEx(k, name)
                except OSError:
                    continue
                if key == "proxy_enabled":
                    info[key] = bool(val)
                else:
                    info[key] = str(val)
    except OSError:
        pass
    try:
        r = subprocess.run(["route", "print", "-4"], capture_output=True, timeout=6)
        text = r.stdout.decode("utf-8", "ignore")
        best = None
        for line in text.splitlines():
            m = re.match(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\S+)\s+(\S+)\s+(\d+)\s*$", line)
            if not m:
                continue
            gw, iface_ip, metric = m.group(1), m.group(2), int(m.group(3))
            if best is None or metric < best[2]:
                best = (gw, iface_ip, metric)
        if best:
            gw, iface_ip, metric = best
            info["default_gateway"], info["default_iface_ip"], info["default_metric"] = gw, iface_ip, metric
            for probe in (gw, iface_ip):
                try:
                    if ipaddress.IPv4Address(probe) in ipaddress.IPv4Network("198.18.0.0/15"):
                        info["tun_suspected"] = True
                except ValueError:
                    pass
            if gw == "0.0.0.0":
                info["tun_suspected"] = True
    except Exception:
        pass
    return info


def check_sni(sni, timeout=4.0, port=443):
    """解析域名并做一次真实 SNI 的 TLS + trace 校验（启动前自检用）。"""
    try:
        infos = socket.getaddrinfo(sni, port, socket.AF_INET)
    except OSError as e:
        return {"ok": False, "ip": "", "err": f"dns:{type(e).__name__}"}
    ips = []
    for it in infos:
        a = it[4][0]
        if a not in ips:
            ips.append(a)
    ip = ips[0]
    try:
        res = tls_probe(ip, port, sni, timeout)
    except Exception as e:
        return {"ok": False, "ip": ip, "err": type(e).__name__}
    if not res.get("ok"):
        return {"ok": False, "ip": ip, "err": res.get("err", "?")}
    return {"ok": True, "ip": ip, "colo": res.get("colo", "?"),
            "tls_ms": round(res.get("tls_ms") or 0.0)}


# ------------------------------------------------------------------ 推荐与导出

def _latency_score(r):
    return (r.get("tcp_avg_ms") or 0.0) + 0.3 * (r.get("tls_ms") or 0.0)


def rank_rows(rows, policy="balanced"):
    rows = list(rows)
    if policy == "latency":
        rows.sort(key=lambda r: (_latency_score(r), -(r.get("down_mbps") or 0.0)))
    elif policy == "bandwidth":
        rows.sort(key=lambda r: (-(r.get("down_mbps") or 0.0), _latency_score(r)))
    else:
        rows.sort(key=lambda r: (-(r.get("score") or 0.0), _latency_score(r)))
    return rows


def pick_recommendations(rows, count=5, policy="balanced", min_mbps=MIN_MBPS_DEFAULT,
                         max_per_colo=2, max_per_24=2):
    """筛选 1 主 + (count-1) 备；约束同机房、同 /24 数量上限。"""
    eligible = [r for r in rows
                if (r.get("down_mbps") or 0.0) >= min_mbps and r.get("colo") not in (None, "", "?")]
    picked, by_colo, by_24 = [], Counter(), Counter()
    for r in rank_rows(eligible, policy):
        colo = r.get("colo", "?")
        net = _s24(r.get("ip", ""))
        if by_colo[colo] >= max_per_colo or by_24[net] >= max_per_24:
            continue
        item = dict(r)
        item["role"] = "主用" if not picked else "备用"
        item["warn_tls"] = bool(r.get("warn_tls"))
        picked.append(item)
        by_colo[colo] += 1
        by_24[net] += 1
        if len(picked) >= count:
            break
    return picked


def format_ipportcolo(rows):
    lines = []
    for r in rows:
        colo = str(r.get("colo") or "???").upper()
        if not re.match(r"^[A-Z0-9]{2,4}$", colo):
            colo = "UNK"
        lines.append(f"{r['ip']}:{int(r['port'])}#{colo}")
    return lines


def write_reports(meta, rows, picked, report_dir=DEFAULT_REPORT_DIR, snapshot=True):
    """写全部/推荐/CSV/总览四类产物；同时存一份带时间戳的快照（保留最近 15 份）。"""
    d = Path(report_dir)
    d.mkdir(parents=True, exist_ok=True)
    ordered = rank_rows(rows)
    all_lines = format_ipportcolo(ordered)
    pick_lines = format_ipportcolo(picked)
    files = {
        "all": d / "all-ipportcolo.txt",
        "recommended": d / "recommended.txt",
        "clash": d / "clash-ips.txt",
        "summary": d / "summary.md",
    }
    files["all"].write_text("\n".join(all_lines) + ("\n" if all_lines else ""), encoding="utf-8")
    files["recommended"].write_text("\n".join(pick_lines) + ("\n" if pick_lines else ""), encoding="utf-8")

    clash_ips = []
    for r in picked or ordered[:20]:
        if r["ip"] not in clash_ips:
            clash_ips.append(r["ip"])
    files["clash"].write_text("\n".join(clash_ips) + ("\n" if clash_ips else ""), encoding="utf-8")

    counts = meta.get("counts", {}) or {}
    grades = Counter(r.get("grade", "?") for r in rows)
    regions = Counter(r.get("region", "未知") for r in rows)
    cols = ["# 本机优选 IP 扫描报告", "",
            f"- 生成时间：`{meta.get('generated', now_iso())}`",
            f"- 校验 SNI：`{meta.get('sni', '')}`",
            f"- 档位：{meta.get('profile_label', meta.get('profile', ''))}",
            f"- 耗时：{meta.get('elapsed_s', 0):.0f} s" + ("（已手动停止）" if meta.get("cancelled") else ""),
            f"- 候选：{counts.get('candidates', 0)} → TCP {counts.get('l0', 0)} → TLS+trace {counts.get('l1', 0)}"
            f"（1034×{counts.get('blocked_1034', 0)}）→ 测速 {counts.get('l3', 0)}"
            f"（预筛淘汰 {counts.get('prescreen_drop', 0)}）→ 邻域新增候选 {counts.get('neighbors', 0)}",
            f"- 推荐口径：策略 `{meta.get('policy')}`，下限 {meta.get('min_mbps')} Mbps，"
            f"主备 {len(picked)} 条", "",
            "## 等级分布", "", "| 等级 | 数量 |", "|---|---|"]
    for g in ("S", "A", "B", "C"):
        cols.append(f"| {g} | {grades.get(g, 0)} |")
    cols += ["", "## 大区分布", "", "| 大区 | 数量 |", "|---|---|"]
    for reg, n in regions.most_common():
        cols.append(f"| {reg} | {n} |")
    cols += ["", "## 主用 + 备用推荐", ""]
    if picked:
        cols += ["| 序 | 角色 | IP:PORT#COLO | colo | 延迟 ms | 下载 Mbps | 等级 | 标记 |",
                 "|---|---|---|---|---|---|---|---|"]
        for i, r in enumerate(picked, 1):
            mark = "⚠ TLS慢" if r.get("warn_tls") else ""
            cols.append(f"| {i} | {r['role']} | `{r['ip']}:{r['port']}#{r['colo']}` | "
                        f"{r.get('city', '')} | {r.get('tcp_avg_ms', 0):.1f} | "
                        f"{r.get('down_mbps', 0):.2f} | {r.get('grade', '')} | {mark} |")
    else:
        cols.append(f"> 没有 IP 达到 {meta.get('min_mbps')} Mbps 下限，无法给出推荐；请查看全量表或换时段重扫。")
    cols += ["", "## 排行榜（前 20）", "",
             "| # | IP:PORT#COLO | colo | 延迟 ms | TLS ms | 下载 Mbps | 评分 | 等级 | 来源 |",
             "|---|---|---|---|---|---|---|---|---|"]
    for i, r in enumerate(ordered[:20], 1):
        line = f"{r['ip']}:{r['port']}#{r['colo']}"
        cols.append(f"| {i} | `{line}` | {r['colo']} | {r.get('tcp_avg_ms', 0):.1f} | "
                    f"{r.get('tls_ms', 0):.0f} | {r.get('down_mbps', 0):.2f} | "
                    f"{r.get('score', 0):.2f} | {r.get('grade', '')} | {r.get('source', '')} |")
    changed = [r for r in rank_rows([r for r in rows if r.get("colo_changed_from")])[:15]]
    if changed:
        cols += ["", "## 机房变化（对比历史库）", ""]
        for r in changed:
            cols.append(f"- `{r['ip']}:{r['port']}`：{r['colo_changed_from']} → {r['colo']}")
    warnings = [r for r in rows if r.get("warn_tls")]
    if warnings:
        cols += ["", "## TLS 握手异常（首连可能卡顿）", ""]
        for r in rank_rows(warnings)[:10]:
            cols.append(f"- `{r['ip']}:{r['port']}#{r['colo']}`：TCP {r['tcp_avg_ms']:.0f} ms / TLS {r['tls_ms']:.0f} ms")
    cols += ["", "---", "结果半衰期 3~7 天；请关闭代理/TUN 后在晚高峰重扫。", ""]
    files["summary"].write_text("\n".join(cols), encoding="utf-8")

    if snapshot:
        try:
            snap = d / "snapshots" / datetime.now().strftime("%Y%m%d-%H%M%S")
            snap.mkdir(parents=True, exist_ok=True)
            for key in ("all", "recommended", "clash", "summary"):
                shutil.copy2(files[key], snap / files[key].name)
            snaps_root = d / "snapshots"
            dirs = sorted([x for x in snaps_root.iterdir() if x.is_dir()])
            for old in dirs[:-15]:
                shutil.rmtree(old, ignore_errors=True)
            files["snapshot"] = str(snap)
        except OSError:
            pass
    return {k: str(v) for k, v in files.items()}


# ------------------------------------------------------------------ 扫描引擎

class Scanner:
    def __init__(self, sni=DEFAULT_SNI, profile="deep", port=DEFAULT_PORT,
                 pool_urls=None, min_mbps=MIN_MBPS_DEFAULT, policy="balanced",
                 store_path=DEFAULT_STORE, report_dir=DEFAULT_REPORT_DIR,
                 callback=None, probes=None, pool_text=None, cidrs=None,
                 seed=None, watch_path=None, prescreen_mbps=None, pick_count=5,
                 log_dir=None, watch_ttl_days=7):
        if profile not in PROFILES:
            raise ScanError(f"未知档位：{profile}")
        self.sni = validate_domain(sni)
        self.profile = profile
        self.prof = PROFILES[profile]
        self.port = int(port)
        if not (1 <= self.port <= 65535):
            raise ScanError(f"端口不合法：{port}")
        self.pool_urls = list(pool_urls) if pool_urls else []
        self.min_mbps = float(min_mbps)
        self.policy = policy if policy in ("balanced", "latency", "bandwidth") else "balanced"
        try:
            self.pick_count = max(1, min(20, int(pick_count)))
        except (TypeError, ValueError):
            self.pick_count = 5
        self.prescreen_mbps = None if prescreen_mbps is None else max(0.0, float(prescreen_mbps))
        self.store_path = Path(store_path)
        self.report_dir = Path(report_dir)
        self.watch_path = Path(watch_path) if watch_path else default_watch_path(self.store_path)
        self.watch_ttl_days = float(watch_ttl_days) if watch_ttl_days is not None else 7.0
        self.log_dir = Path(log_dir) if log_dir else DEFAULT_LOG_DIR
        self._log_fp = None
        self._log_path = None
        self._watch = {"updated": None, "sni": None, "entries": {}}
        self.callback = callback
        self.cancel_event = threading.Event()
        p = probes or {}
        self._tcp = p.get("tcp", tcp_probe)
        self._tls = p.get("tls", tls_probe)
        self._speed = p.get("speed", speed_probe)
        self._pool_text = pool_text
        self._cidrs = cidrs
        self._rng = random.Random(seed)
        self._all_keys = set()
        self.rows = []
        self.counts = Counter()
        self._closed = False

    # ---- 事件
    def _emit(self, ev):
        if self.callback:
            try:
                self.callback(ev)
            except Exception:
                pass

    def _log(self, level, msg):
        if self._log_fp is not None:
            try:
                self._log_fp.write(f"[{datetime.now().strftime('%H:%M:%S')}] [{level}] {msg}\n")
                self._log_fp.flush()
            except OSError:
                pass
        self._emit({"type": "log", "level": level, "msg": msg})

    def _open_log(self):
        """每轮扫描写一份 logs/scan-YYYYMMDD-HHMMSS.log（保留最近 100 份）。"""
        self._log_fp = None
        self._log_path = None
        try:
            d = Path(self.log_dir)
            d.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            p = d / f"scan-{stamp}.log"
            n = 2
            while p.exists():
                p = d / f"scan-{stamp}-{n}.log"
                n += 1
            self._log_fp = open(p, "w", encoding="utf-8")
            self._log_path = p
            logs = sorted(d.glob("scan-*.log"))
            for old in logs[:-100]:
                try:
                    old.unlink()
                except OSError:
                    pass
        except OSError:
            self._log_fp = None
            self._log_path = None

    def _close_log(self):
        fp, self._log_fp = self._log_fp, None
        if fp is not None:
            try:
                fp.close()
            except OSError:
                pass

    def _funnel(self):
        self._emit({"type": "funnel", "counts": dict(self.counts)})

    def _stage(self, stage, done, total, label=""):
        self._emit({"type": "stage", "stage": stage, "done": int(done),
                    "total": int(total), "label": label})

    def cancel(self):
        self.cancel_event.set()

    # ---- 候选
    def _gather_candidates(self):
        prof = self.prof
        rng = self._rng
        store = load_local_store(self.store_path)
        self._watch = load_watch(self.watch_path)
        cands, seen = [], {}

        def add(c):
            key = _rec_key(c["ip"], c["port"])
            if key in seen:
                ex = seen[key]
                for s in c.get("sources", [c.get("source")]):
                    if s and s not in ex["sources"]:
                        ex["sources"].append(s)
                if not ex.get("tag") and c.get("tag"):
                    ex["tag"] = c["tag"]
                if not ex.get("origin") and c.get("origin"):
                    ex["origin"] = c["origin"]
                return False
            c = dict(c)
            c.setdefault("tag", "")
            c.setdefault("sources", [c.get("source", "?")])
            if not c.get("origin"):
                c["origin"] = infer_origin(c["ip"], c)
            seen[key] = c
            cands.append(c)
            self._all_keys.add(key)
            return True

        def parse_key(key):
            try:
                ip, port = key.rsplit(":", 1)
                port = int(port)
                ipaddress.IPv4Address(ip)
                return ip, port
            except ValueError:
                return None

        # 1) 历史高分优先复用（端口保留）
        hist_items = sorted(store.get("ips", {}).items(),
                            key=lambda kv: (kv[1].get("best") or {}).get("score", 0.0),
                            reverse=True)
        n_hist = 0
        for key, rec in hist_items[:prof["history_limit"]]:
            parsed = parse_key(key)
            if not parsed:
                continue
            ip, port = parsed
            if add({"ip": ip, "port": port, "source": "history", "tag": rec.get("tag", ""),
                    "origin": infer_origin(ip, rec)}):
                n_hist += 1

        # 2) 观察名单：通过过真实 SNI 校验、但可能还没轮到测速的 IP
        #    近 48 小时内验证过的优先，超过 48 小时的排后（仍可用，但降权）
        def _watch_sort_key(kv):
            rec = kv[1]
            fresh = 1
            try:
                age = (datetime.now().astimezone()
                       - datetime.fromisoformat(str(rec.get("last_seen") or ""))).total_seconds()
                fresh = 0 if age <= 48 * 3600 else 1
            except ValueError:
                pass
            return (fresh, rec.get("tcp_avg_ms", 9999.0) + 0.3 * rec.get("tls_ms", 9999.0))

        watch_items = sorted(self._watch.get("entries", {}).items(), key=_watch_sort_key)
        n_watch = 0
        for key, rec in watch_items[:int(prof.get("watch_limit") or 0)]:
            parsed = parse_key(key)
            if not parsed:
                continue
            ip, port = parsed
            if add({"ip": ip, "port": port, "source": "watch", "tag": rec.get("tag", ""),
                    "origin": infer_origin(ip, rec)}):
                n_watch += 1

        # 3) 官方段采样
        if self._cidrs is not None:
            cidrs, range_src = list(self._cidrs), "injected"
        else:
            cidrs, range_src = get_official_ranges()
        ips = sample_official(cidrs, prof["sample_per_cidr"], rng)
        n_off = sum(1 for ip in ips if add({"ip": ip, "port": self.port,
                                            "source": "official", "origin": "official"}))
        if range_src == "static":
            self._log("warn", "官方段在线拉取失败，已用内置 15 段静态表兜底")

        # 4) 第三方反代池（多源抓取 + 每源内部按端口分层抽样：443 优先）
        n_pool_raw = 0
        n_pool = 0
        source_lists = []
        if self._pool_text is not None:
            parsed = parse_pool_text(self._pool_text)
            if parsed:
                source_lists.append(parsed)
        elif self.pool_urls:
            for url in self.pool_urls:
                try:
                    text = fetch_text(url, timeout=15.0)
                except Exception as e:
                    self._log("warn", f"反代池源拉取失败 {url}：{type(e).__name__}")
                    continue
                parsed = parse_pool_text(text)
                if parsed:
                    source_lists.append(parsed)
                    self._log("info", f"  反代池源 {url} → {len(parsed)} 条")
                else:
                    self._log("warn", f"  反代池源 {url} 无有效条目（格式不识别或为空）")
        n_src = len(source_lists)
        n_pool_raw = sum(len(lst) for lst in source_lists)
        if n_pool_raw:
            limit = int(prof.get("pool_limit") or 0)
            if limit and n_pool_raw > limit:
                pool_entries = sample_pool_multi(source_lists, limit, rng)
            else:
                pool_entries = sample_pool_multi(source_lists, n_pool_raw * 2, rng)
            for c in pool_entries:
                c = dict(c)
                c["origin"] = "pool"
                if add(c):
                    n_pool += 1
        elif self.pool_urls or self._pool_text is not None:
            self._log("warn", "反代池没有可用条目，本轮仅用官方段 + 历史 + 观察名单")

        self.counts["candidates"] = len(cands)
        self._log("ok", f"候选来源：历史 {n_hist} + 观察 {n_watch} + 官方段 {n_off}（{range_src}）"
                        f" + 反代池 {n_pool}（{n_src} 源 / 池内 {n_pool_raw} 条）→ 去重后 {len(cands)}")
        self._funnel()
        return cands

    # ---- 批量执行（支持进度与取消）
    def _map_batched(self, items, fn, workers, stage, label=""):
        results = []
        total = len(items)
        if not total:
            return results
        done = 0
        self._stage(stage, 0, total, label)
        ex = ThreadPoolExecutor(max_workers=max(1, int(workers)))
        try:
            idx = 0
            step = max(1, int(workers) * 2)
            while idx < total and not self.cancel_event.is_set():
                batch = items[idx:idx + step]
                idx += len(batch)
                futs = {ex.submit(fn, it): it for it in batch}
                for fut in as_completed(futs):
                    it = futs[fut]
                    try:
                        results.append(fut.result())
                    except Exception as e:  # 单点异常不得拖垮整轮
                        results.append({"__error__": f"{type(e).__name__}", "__item__": it})
                    done += 1
                    self._stage(stage, done, total, label)
                    if self.cancel_event.is_set():
                        break
        finally:
            ex.shutdown(wait=True, cancel_futures=True)
        return results

    def _job_l0(self, c, prof):
        try:
            ok, mn, avg, jit, loss, _ = self._tcp(
                c["ip"], c["port"], prof["l0_rounds"], prof["l0_timeout"], 0.02)
        except Exception:
            ok, mn, avg, jit, loss = False, 0.0, 0.0, 0.0, 100.0
        d = dict(c)
        d.update(ok=bool(ok), tcp_min_ms=round(mn, 1), tcp_avg_ms=round(avg, 1),
                 tcp_jitter_ms=round(jit, 1), loss_pct=round(loss, 1))
        return d

    def _l0(self, cands, prof, label="L0"):
        res = self._map_batched(cands, lambda c: self._job_l0(c, prof),
                                prof["l0_concurrency"], "L0", label)
        alive = [r for r in res if r.get("ok")]
        alive.sort(key=lambda r: (r["loss_pct"], r["tcp_avg_ms"], r["tcp_jitter_ms"]))
        self._log("ok" if alive else "warn",
                  f"[{label}] TCP 通过 {len(alive)}/{len(cands)}")
        return alive

    def _l12(self, items, prof, label="L1/L2"):
        def job(c):
            d = dict(c)
            try:
                d["tls_res"] = self._tls(c["ip"], c["port"], self.sni, prof["l1_timeout"])
            except Exception as e:
                d["tls_res"] = {"ok": False, "err": f"exc:{type(e).__name__}"}
            return d

        res = self._map_batched(items, job, prof["l1_concurrency"], "L1", label)
        valid, errs = [], Counter()
        for d in res:
            tr = d.get("tls_res") or {}
            if tr.get("ok"):
                valid.append(d)
            else:
                errs[tr.get("err", "?")] += 1
        valid.sort(key=lambda r: (r["loss_pct"], r["tcp_avg_ms"] + r["tls_res"].get("tls_ms", 0) * 0.3))
        self.counts["blocked_1034"] += errs.get("edge-1034", 0)
        detail = ("，剔除：" + "、".join(f"{k}×{v}" for k, v in errs.items())) if errs else ""
        self._log("ok" if valid else "warn",
                  f"[{label}] TLS + trace 通过 {len(valid)}/{len(items)}{detail}")
        if errs.get("edge-1034"):
            self._log("warn", f"其中 {errs['edge-1034']} 个被 CF 拒绝（1034 = Edge IP Restricted），"
                              f"该边缘 IP 不允许承载 {self.sni}，已剔除")
        return valid

    def _make_row(self, c):
        res = c["tls_res"]
        city, region = classify_colo(res.get("colo"))
        tls_ms = round(float(res.get("tls_ms") or 0.0), 1)
        return {
            "ip": c["ip"], "port": int(c["port"]),
            "source": c.get("source", ""), "origin": c.get("origin", ""),
            "tag": c.get("tag", ""),
            "sources": list(c.get("sources") or []),
            "tcp_min_ms": c.get("tcp_min_ms", 0.0),
            "tcp_avg_ms": c.get("tcp_avg_ms", 0.0),
            "tcp_jitter_ms": c.get("tcp_jitter_ms", 0.0),
            "loss_pct": c.get("loss_pct", 0.0),
            "tls_ms": tls_ms,
            "colo": str(res.get("colo", "?")).upper(),
            "cf_ip": res.get("cf_ip", ""),
            "city": city, "region": region,
            "preferred": str(res.get("colo", "")).upper() in PREFERRED_COLOS,
            "down_mbps": 0.0, "score": 0.0, "grade": "C",
            "prescreen_mbps": None, "short": False,
            "warn_tls": is_tls_slow(c.get("tcp_avg_ms", 0.0), tls_ms),
        }

    def _score_row(self, r):
        r["score"] = calc_local_score(r["tcp_avg_ms"], r["tcp_jitter_ms"],
                                      r["loss_pct"], r["down_mbps"], r.get("tls_ms", 0.0))
        r["grade"] = calc_grade(r["down_mbps"], r["tcp_avg_ms"])
        return r

    @staticmethod
    def _interleave_by_colo(items):
        """按 colo 轮转取候选，避免单一机房占满名额；同机房内已知可用（历史/观察）优先、再按延迟。"""
        by_colo = defaultdict(list)
        for r in sorted(items, key=lambda r: (
                0 if r.get("source") in ("history", "watch") else 1,
                r.get("tcp_avg_ms", 0.0) + 0.3 * (r.get("tls_res") or {}).get("tls_ms", 0.0))):
            by_colo[str((r.get("tls_res") or {}).get("colo", "?")).upper()].append(r)
        out, cols = [], deque(sorted(by_colo.keys()))
        while any(by_colo[c] for c in cols):
            for c in list(cols):
                if by_colo[c]:
                    out.append(by_colo[c].pop(0))
        return out

    def _select_l1_targets(self, alive, prof):
        """L1/L2 校验名额分配：官方段保底 l1_official_ratio（默认 50%），其余按延迟给其它来源；
        官方不足让位给其它，其它不足由官方补满。alive 需已按延迟/丢包排序。"""
        limit = int(prof.get("l1_limit") or 0)
        if limit <= 0:
            return []
        if len(alive) <= limit:
            return list(alive)
        ratio = float(prof.get("l1_official_ratio", 0.5))
        official, others = [], []
        for r in alive:
            origin = r.get("origin") or infer_origin(r.get("ip", ""), r)
            (official if origin == "official" else others).append(r)
        off_quota = int(round(limit * ratio))
        picked = official[:off_quota]
        picked += others[:limit - len(picked)]
        if len(picked) < limit:
            picked += official[off_quota:off_quota + (limit - len(picked))]
        return picked[:limit]

    def _select_l3_targets(self, valid, prof, limit=None, quota=None):
        """L3 名额分配：
        1) 先按来源配额（官方 / 池）在各自桶内按机房轮转选；
        2) 剩余名额优先补给官方段；
        3) 仍有余量才让池补位，且池总量不超过 配额 × l3_pool_cap_ratio（宁缺毋滥）。"""
        if limit is None:
            limit = int(prof.get("l3_limit") or 0)
        limit = max(0, min(int(limit), len(valid)))
        if quota is None:
            quota = prof.get("l3_quota") or {}
        pool_q = int(quota.get("pool", 0))
        official_q = int(quota.get("official", 0)) + int(quota.get("other", 0))
        buckets = {"pool": [], "official": []}
        for r in valid:
            origin = r.get("origin") or infer_origin(r.get("ip", ""), r)
            buckets["official" if origin == "official" else "pool"].append(r)
        selected, chosen = [], set()

        def take(cat, cap):
            n = 0
            for r in self._interleave_by_colo(buckets[cat]):
                if n >= cap or len(selected) >= limit:
                    break
                key = _rec_key(r["ip"], r["port"])
                if key in chosen:
                    continue
                chosen.add(key)
                selected.append(r)
                n += 1
            return n

        n_pool = take("pool", pool_q)
        take("official", official_q)
        if len(selected) < limit:
            take("official", limit)
        if len(selected) < limit:
            ratio = float(prof.get("l3_pool_cap_ratio", 1.2))
            pool_cap = int(math.ceil(pool_q * ratio))
            extra = min(max(0, pool_cap - n_pool), limit - len(selected))
            if extra > 0:
                take("pool", extra)
        return selected[:limit]

    def _remember_valid(self, valid):
        """把通过 L1/L2 的 IP 并入观察名单（即使本轮没轮到测速，下一轮优先测）。"""
        if not valid:
            return
        try:
            merge_watch(self._watch, valid, self.sni, ttl_days=self.watch_ttl_days)
            after = len(self._watch.get("entries", {}))
            self._log("info", f"观察名单已更新：本轮校验 {len(valid)} 个 → 名单共 {after} 条"
                              f"（过期阈值 {self.watch_ttl_days:g} 天，>48h 未复验降权排序）")
        except Exception as e:
            self._log("warn", f"观察名单更新失败：{type(e).__name__}")

    def _l3(self, items, prof, label="L3"):
        """**串行**两段式下载测速：同一时间只测 1 个 IP。
        先预筛 ps_sec 秒，低于 prescreen_mbps 直接淘汰；存活者再跑满 l3_seconds。"""
        tested = []
        total = len(items)
        ps_sec = float(prof.get("l3_prescreen_seconds") or 0.0)
        ps_min = (self.prescreen_mbps if self.prescreen_mbps is not None
                  else float(prof.get("l3_prescreen_mbps", 1.2)))
        n_off_items = sum(1 for c in items
                          if (c.get("origin") or infer_origin(c.get("ip", ""), c)) == "official")
        self._log("ok", f"[{label}] 开始两段串行测速 {total} 个 IP（官方 {n_off_items} / 池 {total - n_off_items}）"
                        f"（预筛 {ps_sec}s/≥{ps_min} Mbps → 满时长 "
                        f"{prof['l3_seconds']}s；SNI/Host={SPEED_HOST}；同一时间仅 1 个 IP）")
        for i, cand in enumerate(items, 1):
            if self.cancel_event.is_set():
                break
            row = self._make_row(cand)
            pre = 0.0
            if ps_sec > 0:
                try:
                    pre_mbps, _ = self._speed(row["ip"], row["port"], SPEED_HOST,
                                              prof["l3_threads"], ps_sec,
                                              min(prof["chunk"], 2 * 1024 * 1024), 8.0,
                                              host=SPEED_HOST, path=None)
                    pre = round(float(pre_mbps), 2)
                except Exception as e:
                    self._log("warn", f"  {row['ip']}:{row['port']} 预筛失败：{type(e).__name__}")
                    pre = 0.0
            row["prescreen_mbps"] = pre
            if ps_sec > 0 and pre < ps_min:
                row["short"] = True
                row["down_mbps"] = pre
                self.counts["prescreen_drop"] = self.counts.get("prescreen_drop", 0) + 1
            else:
                try:
                    mbps, _ = self._speed(row["ip"], row["port"], SPEED_HOST,
                                          prof["l3_threads"], prof["l3_seconds"],
                                          prof["chunk"], 8.0, host=SPEED_HOST, path=None)
                    row["down_mbps"] = round(float(mbps), 2)
                except Exception as e:
                    self._log("warn", f"  {row['ip']}:{row['port']} 测速失败：{type(e).__name__}")
                    row["down_mbps"] = 0.0
            self._score_row(row)
            tested.append(row)
            self.rows.append(row)
            self.counts["l3"] = self.counts.get("l3", 0) + 1
            self._funnel()
            self._stage("L3", i, total, label)
            self._emit({"type": "row", "row": dict(row)})
        return tested

    def _neighbor_rounds(self, prof):
        for rnd in range(1, int(prof["neighbor_rounds"]) + 1):
            if self.cancel_event.is_set():
                break
            off = [r for r in self.rows if r.get("origin") == "official"]
            if not off:
                break
            seeds = [r for r in off if r["down_mbps"] >= self.min_mbps]
            if not seeds:
                seeds = rank_rows(off)[:3]
            seeds = rank_rows(seeds)[:6]
            new = []
            for s in seeds:
                for nip in neighbors_of(s["ip"], prof["neighbor_span"]):
                    key = _rec_key(nip, self.port)
                    if key in self._all_keys:
                        continue
                    self._all_keys.add(key)
                    new.append({"ip": nip, "port": self.port, "source": "neighbors",
                                "origin": "official", "tag": "", "sources": ["neighbors"]})
            if not new:
                break
            self.counts["neighbors"] = self.counts.get("neighbors", 0) + len(new)
            self._funnel()
            self._log("ok", f"[邻域第 {rnd} 轮] 以 {len(seeds)} 个官方段胜出 IP 为中心，"
                            f"生成 {len(new)} 个同 /24 邻居")
            alive = self._l0(new, prof, label=f"邻域{rnd}-L0")
            if not alive:
                continue
            valid = self._l12(alive[:prof["neighbor_l1_limit"]], prof, label=f"邻域{rnd}-L1/L2")
            if not valid:
                continue
            self._remember_valid(valid)
            nb_limit = int(prof.get("neighbor_l3") or 0)
            if nb_limit <= 0:
                continue
            targets = self._select_l3_targets(valid, prof, limit=nb_limit,
                                              quota={"pool": 0, "official": nb_limit})
            self._l3(targets, prof, label=f"邻域{rnd}-L3")

    # ---- 主流程
    def run(self):
        self._open_log()
        try:
            return self._run()
        finally:
            self._close_log()

    def _run(self):
        t0 = time.time()
        prof = self.prof
        self.rows, self.counts, self._all_keys = [], Counter(), set()
        self.cancel_event.clear()
        self._emit({"type": "start", "sni": self.sni, "profile": self.profile})
        if self._log_path:
            self._log("info", f"日志文件：{self._log_path}")
        self._log("info", f"档位：{prof['label']}｜SNI={self.sni}｜端口={self.port}｜"
                          f"最低带宽={self.min_mbps} Mbps｜策略={self.policy}｜主备条数={self.pick_count}｜"
                          f"预筛下限={self.prescreen_mbps if self.prescreen_mbps is not None else prof.get('l3_prescreen_mbps')} Mbps｜"
                          f"反代池源={len(self.pool_urls)} 个｜观察名单 TTL={self.watch_ttl_days:g} 天")
        self._log("warn", "测速前请关闭系统代理与代理软件 TUN，否则结果无效（程序不会自动修改系统设置）")

        # SNI 域名可解析性自检（失败则拒绝启动严格模式）
        try:
            socket.getaddrinfo(self.sni, self.port, socket.AF_INET)
        except OSError as e:
            msg = f"SNI 域名无法解析：{self.sni}（{type(e).__name__}），请检查域名或网络"
            self._log("bad", msg)
            raise ScanError(msg)

        cands = self._gather_candidates()
        if not cands:
            msg = "没有任何候选 IP：请检查反代池 URL / 官方段网络是否可用"
            self._log("bad", msg)
            raise ScanError(msg)
        if self.cancel_event.is_set():
            return self._finish(t0, {}, cancelled=True)

        # L0
        alive = self._l0(cands, prof)
        self.counts["l0"] = len(alive)
        self._funnel()
        if not alive:
            msg = "L0：没有任何候选 IP 通过 TCP 握手。请确认已关闭代理/TUN 后重试，或检查网络是否可用"
            self._log("bad", msg)
            raise ScanError(msg)
        if self.cancel_event.is_set():
            return self._finish(t0, {}, cancelled=True)

        # L1/L2（名额给官方段保底比例，避免低延迟反代池把校验名额占满）
        l1_items = self._select_l1_targets(alive, prof)
        n_off_l1 = sum(1 for r in l1_items
                       if (r.get("origin") or infer_origin(r.get("ip", ""), r)) == "official")
        self._log("info", f"[L1/L2] 校验名额分配：官方段 {n_off_l1} + 其它 {len(l1_items) - n_off_l1}"
                          f"（共 {len(l1_items)}，官方保底比例 {prof.get('l1_official_ratio', 0.5):.0%}）")
        valid = self._l12(l1_items, prof)
        self.counts["l1"] = len(valid)
        self._funnel()
        if not valid:
            msg = (f"L1/L2：没有 IP 通过真实域名 {self.sni} 的 TLS/trace 校验。"
                   f"请确认域名当前可用（可能在维护）或已关闭代理/TUN")
            self._log("bad", msg)
            raise ScanError(msg)
        self._remember_valid(valid)
        if self.cancel_event.is_set():
            return self._finish(t0, {}, cancelled=True)

        # L3（串行）
        targets = self._select_l3_targets(valid, prof)
        self._l3(targets, prof)

        # 邻域扩散
        if prof["neighbor_rounds"] > 0 and not self.cancel_event.is_set():
            self._neighbor_rounds(prof)

        # 汇总排序（passed_min 在 _finish 内统计，取消时也准确）
        for r in self.rows:
            self._score_row(r)
        self.rows.sort(key=lambda r: (-r["score"], _latency_score(r)))
        self._funnel()
        return self._finish(t0, {}, cancelled=self.cancel_event.is_set())

    def _finish(self, t0, _unused, cancelled=False):
        elapsed = time.time() - t0
        rows = self.rows
        ordered = rank_rows(rows)
        picked = pick_recommendations(ordered, count=self.pick_count,
                                      policy=self.policy, min_mbps=self.min_mbps)
        counts = dict(self.counts)
        counts["passed_min"] = sum(1 for r in rows if (r.get("down_mbps") or 0.0) >= self.min_mbps)
        meta = {
            "generated": now_iso(), "sni": self.sni, "profile": self.profile,
            "profile_label": self.prof["label"], "elapsed_s": elapsed,
            "counts": counts, "policy": self.policy, "min_mbps": self.min_mbps,
            "pick_count": self.pick_count,
            "prescreen_mbps": self.prescreen_mbps if self.prescreen_mbps is not None
            else self.prof.get("l3_prescreen_mbps"),
            "log_file": str(self._log_path) if self._log_path else "",
            "cancelled": bool(cancelled),
        }
        files = {}
        if rows:
            try:
                store = load_local_store(self.store_path)
                update_local_store(store, rows, self.sni)
                save_local_store(store, self.store_path)
            except Exception as e:
                self._log("warn", f"历史库写入失败：{type(e).__name__}: {e}")
            try:
                files = write_reports(meta, ordered, picked, self.report_dir)
            except Exception as e:
                self._log("warn", f"报表写入失败：{type(e).__name__}: {e}")
        if self._watch.get("updated"):
            try:
                save_watch(self._watch, self.watch_path)
            except Exception as e:
                self._log("warn", f"观察名单写入失败：{type(e).__name__}: {e}")
        msg = f"完成：测速 {len(rows)} 个（预筛淘汰 {counts.get('prescreen_drop', 0)}），" \
              f"达 {self.min_mbps} Mbps {counts.get('passed_min', 0)} 个，" \
              f"推荐 {len(picked)} 条，耗时 {elapsed:.0f}s" + ("（已手动停止）" if cancelled else "")
        self._log("ok" if rows else "warn", msg)
        if self._log_path:
            self._log("info", f"日志已保存 → {self._log_path}")
        result = {
            "rows": ordered, "pick": picked, "counts": counts,
            "elapsed": round(elapsed, 1), "cancelled": bool(cancelled),
            "files": files, "meta": meta,
            "log_file": str(self._log_path) if self._log_path else "",
        }
        self._emit({"type": "done", "result": result})
        return result


# ------------------------------------------------------------------ 命令行入口（无界面冒烟用）

def _cli():
    ap = argparse.ArgumentParser(description="本机优选 IP 扫描器（引擎 CLI）")
    ap.add_argument("--sni", default=DEFAULT_SNI)
    ap.add_argument("--profile", choices=list(PROFILES), default="quick")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--pool-url", action="append", help="反代池 URL，可多次指定；传空字符串表示不抓池")
    ap.add_argument("--no-pool", action="store_true")
    ap.add_argument("--min-mbps", type=float, default=MIN_MBPS_DEFAULT)
    ap.add_argument("--prescreen-min", type=float, default=None,
                    help="L3 预筛下限 Mbps（默认用档位值 1.2）")
    ap.add_argument("--pick-count", type=int, default=5, help="主备推荐条数，默认 5")
    ap.add_argument("--policy", choices=["balanced", "latency", "bandwidth"], default="balanced")
    ap.add_argument("--store", default=str(DEFAULT_STORE))
    ap.add_argument("--report-dir", default=str(DEFAULT_REPORT_DIR))
    ap.add_argument("--log-dir", default=str(DEFAULT_LOG_DIR))
    ap.add_argument("--watch-ttl-days", type=float, default=7.0)
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()
    if not (args.sni or "").strip():
        ap.error("必须提供 --sni（你的 Worker 节点对外域名），或设置环境变量 CF_SCANNER_SNI")

    def cb(ev):
        t = ev.get("type")
        if t == "log":
            print(f"[{ev['level']}] {ev['msg']}", flush=True)
        elif t == "stage" and ev.get("total"):
            if ev["done"] in (1, ev["total"]) or ev["done"] % max(1, ev["total"] // 10) == 0:
                print(f"  {ev['stage']} {ev['done']}/{ev['total']} {ev.get('label', '')}", flush=True)

    pool_urls = [] if args.no_pool else (args.pool_url or default_pool_urls())
    sc = Scanner(sni=args.sni, profile=args.profile, port=args.port, pool_urls=pool_urls,
                 min_mbps=args.min_mbps, policy=args.policy, store_path=args.store,
                 report_dir=args.report_dir, callback=cb, seed=args.seed,
                 prescreen_mbps=args.prescreen_min, pick_count=args.pick_count,
                 log_dir=args.log_dir, watch_ttl_days=args.watch_ttl_days)
    try:
        res = sc.run()
    except ScanError as e:
        print(f"[bad] {e}")
        return 1
    except KeyboardInterrupt:
        sc.cancel()
        print("\n已中断")
        return 130
    print("\n--- 推荐（ip:port#colo）---")
    for r in res["pick"]:
        print(f"  {r['role']}  {r['ip']}:{r['port']}#{r['colo']}  {r['tcp_avg_ms']}ms  {r['down_mbps']}Mbps  {r['grade']}")
    print("\n--- 全部 ---")
    for line in format_ipportcolo(res["rows"][:30]):
        print("  " + line)
    if res["files"]:
        print("\n产物：" + " | ".join(res["files"].values()))
    return 0


if __name__ == "__main__":
    sys.exit(_cli())
