#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cfip.py — Cloudflare 优选 IP 一条龙：采集 → 测速 → 地理分类 → 归档 → 报表

设计要点
--------
1. 探测内核直接复用 cf_node_test.py（四阶段漏斗），不重复造轮子。
2. 「地理分类」采用【双索引】：
     · 动态索引 = colo（实测落地机房）—— 这才是真正有意义的"地理位置"
     · 静态索引 = IP 所属 CF 官方段 —— 用于邻域扩散与归属追踪
   注意：Anycast IP 的 IP 库(whois/MaxMind)地理归属是【误导性】的，
   同一 IP 全球共用，注册地 ≠ 落地地。因此本方案一律以 colo 为准。
3. 结果落盘为 JSON 历史库，支持稳定性追踪与增量优选。
4. 候选 IP 四路来源：official / seed / history / neighbors。

⚠️ 使用铁律：关代理测、高峰(20:00-23:00)测、用节点真实 SNI 测。

命令
----
  # 全量扫描（推荐每晚高峰跑）
  python cfip.py scan --source official,seed,history --sni your.domain.com

  # 演进式优选（每周一次，从高分 IP 向同 /24 扩散）
  python cfip.py scan --source neighbors --sni your.domain.com

  # 从文件读候选
  python cfip.py scan -f ips.txt --sni your.domain.com

  # 查看当前结果
  python cfip.py report
  python cfip.py show --colo HKG
  python cfip.py show --region 亚太 --min-grade A
"""

import argparse
import csv
import datetime
import ipaddress
import json
import os
import random
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cf_node_test import (  # noqa: E402  复用已验证的探测内核
    tcp_probe,
    tls_probe,
    speed_probe,
    SEED_IPS,
    DEFAULT_PORT,
    DEFAULT_SNI,
    SPEED_HOST,
)

HERE = Path(__file__).resolve().parent
DEFAULT_STORE = HERE / "data" / "cfip_history.json"
DEFAULT_REPORT_DIR = HERE / "report"

C_OK, C_WARN, C_BAD, C_DIM, C_RST = "\033[32m", "\033[33m", "\033[31m", "\033[2m", "\033[0m"


def log(level, msg):
    tag = {"ok": f"{C_OK}✓{C_RST}", "warn": f"{C_WARN}!{C_RST}", "bad": f"{C_BAD}✗{C_RST}"}.get(level, "·")
    print(f"{tag} {msg}", flush=True)


def now_iso():
    return datetime.datetime.now().astimezone().replace(microsecond=0).isoformat()


# ============================================================ 地理分类数据

REGION_ORDER = ["亚太", "北美", "欧洲", "中东/非洲", "南美", "未知"]

# 对大陆用户延迟最优的机房（"近大陆带"）
PREFERRED_COLOS = {"HKG", "MFM", "TPE", "KHH", "NRT", "KIX", "ICN", "SIN"}

COLO_MAP = {
    # ---- 亚太
    "HKG": ("中国香港", "亚太"), "MFM": ("中国澳门", "亚太"),
    "TPE": ("中国台湾台北", "亚太"), "KHH": ("中国台湾高雄", "亚太"),
    "NRT": ("日本东京", "亚太"), "KIX": ("日本大阪", "亚太"),
    "ICN": ("韩国首尔", "亚太"), "SIN": ("新加坡", "亚太"),
    "MNL": ("菲律宾马尼拉", "亚太"), "BKK": ("泰国曼谷", "亚太"),
    "SGN": ("越南胡志明市", "亚太"), "HAN": ("越南河内", "亚太"),
    "KUL": ("马来西亚吉隆坡", "亚太"), "CGK": ("印尼雅加达", "亚太"),
    "DPS": ("印尼巴厘岛", "亚太"), "DEL": ("印度德里", "亚太"),
    "BOM": ("印度孟买", "亚太"), "BLR": ("印度班加罗尔", "亚太"),
    "MAA": ("印度金奈", "亚太"), "CCU": ("印度加尔各答", "亚太"),
    "SYD": ("澳大利亚悉尼", "亚太"), "MEL": ("澳大利亚墨尔本", "亚太"),
    "BNE": ("澳大利亚布里斯班", "亚太"), "PER": ("澳大利亚珀斯", "亚太"),
    "AKL": ("新西兰奥克兰", "亚太"), "NOU": ("新喀里多尼亚努美阿", "亚太"),
    "PNH": ("柬埔寨金边", "亚太"), "RGN": ("缅甸仰光", "亚太"),
    "CMB": ("斯里兰卡科伦坡", "亚太"), "KTM": ("尼泊尔加德满都", "亚太"),
    "TAS": ("乌兹别克斯坦塔什干", "亚太"), "ALA": ("哈萨克斯坦阿拉木图", "亚太"),
    # ---- 北美
    "LAX": ("美国洛杉矶", "北美"), "SJC": ("美国圣何塞", "北美"),
    "SFO": ("美国旧金山", "北美"), "SEA": ("美国西雅图", "北美"),
    "PDX": ("美国波特兰", "北美"), "DEN": ("美国丹佛", "北美"),
    "DFW": ("美国达拉斯", "北美"), "IAH": ("美国休斯顿", "北美"),
    "ORD": ("美国芝加哥", "北美"), "ATL": ("美国亚特兰大", "北美"),
    "MIA": ("美国迈阿密", "北美"), "IAD": ("美国华盛顿", "北美"),
    "EWR": ("美国纽瓦克", "北美"), "JFK": ("美国纽约", "北美"),
    "BOS": ("美国波士顿", "北美"), "PHX": ("美国凤凰城", "北美"),
    "LAS": ("美国拉斯维加斯", "北美"), "MSP": ("美国明尼阿波利斯", "北美"),
    "DTW": ("美国底特律", "北美"), "CLT": ("美国夏洛特", "北美"),
    "SAN": ("美国圣迭戈", "北美"), "SLC": ("美国盐湖城", "北美"),
    "STL": ("美国圣路易斯", "北美"), "CMH": ("美国哥伦布", "北美"),
    "IND": ("美国印第安纳波利斯", "北美"), "PHL": ("美国费城", "北美"),
    "YYZ": ("加拿大多伦多", "北美"), "YVR": ("加拿大温哥华", "北美"),
    "YUL": ("加拿大蒙特利尔", "北美"), "MEX": ("墨西哥墨西哥城", "北美"),
    "PTY": ("巴拿马巴拿马城", "北美"),
    # ---- 欧洲
    "LHR": ("英国伦敦", "欧洲"), "MAN": ("英国曼彻斯特", "欧洲"),
    "EDI": ("英国爱丁堡", "欧洲"), "CDG": ("法国巴黎", "欧洲"),
    "MRS": ("法国马赛", "欧洲"), "AMS": ("荷兰阿姆斯特丹", "欧洲"),
    "FRA": ("德国法兰克福", "欧洲"), "DUS": ("德国杜塞尔多夫", "欧洲"),
    "MUC": ("德国慕尼黑", "欧洲"), "BER": ("德国柏林", "欧洲"),
    "HAM": ("德国汉堡", "欧洲"), "MAD": ("西班牙马德里", "欧洲"),
    "BCN": ("西班牙巴塞罗那", "欧洲"), "LIS": ("葡萄牙里斯本", "欧洲"),
    "MXP": ("意大利米兰", "欧洲"), "FCO": ("意大利罗马", "欧洲"),
    "ZRH": ("瑞士苏黎世", "欧洲"), "GVA": ("瑞士日内瓦", "欧洲"),
    "VIE": ("奥地利维也纳", "欧洲"), "BRU": ("比利时布鲁塞尔", "欧洲"),
    "CPH": ("丹麦哥本哈根", "欧洲"), "ARN": ("瑞典斯德哥尔摩", "欧洲"),
    "OSL": ("挪威奥斯陆", "欧洲"), "HEL": ("芬兰赫尔辛基", "欧洲"),
    "WAW": ("波兰华沙", "欧洲"), "PRG": ("捷克布拉格", "欧洲"),
    "BUD": ("匈牙利布达佩斯", "欧洲"), "OTP": ("罗马尼亚布加勒斯特", "欧洲"),
    "SOF": ("保加利亚索非亚", "欧洲"), "ATH": ("希腊雅典", "欧洲"),
    "DUB": ("爱尔兰都柏林", "欧洲"), "SVO": ("俄罗斯莫斯科", "欧洲"),
    "LED": ("俄罗斯圣彼得堡", "欧洲"), "IST": ("土耳其伊斯坦布尔", "欧洲"),
    "KIV": ("摩尔多瓦基希讷乌", "欧洲"), "RIX": ("拉脱维亚里加", "欧洲"),
    "TLL": ("爱沙尼亚塔林", "欧洲"), "VNO": ("立陶宛维尔纽斯", "欧洲"),
    "KBP": ("乌克兰基辅", "欧洲"),
    # ---- 中东 / 非洲
    "TLV": ("以色列特拉维夫", "中东/非洲"), "DXB": ("阿联酋迪拜", "中东/非洲"),
    "AUH": ("阿联酋阿布扎比", "中东/非洲"), "DOH": ("卡塔尔多哈", "中东/非洲"),
    "BAH": ("巴林麦纳麦", "中东/非洲"), "KWI": ("科威特科威特城", "中东/非洲"),
    "RUH": ("沙特利雅得", "中东/非洲"), "JED": ("沙特吉达", "中东/非洲"),
    "AMM": ("约旦安曼", "中东/非洲"), "BEY": ("黎巴嫩贝鲁特", "中东/非洲"),
    "MCT": ("阿曼马斯喀特", "中东/非洲"), "BGW": ("伊拉克巴格达", "中东/非洲"),
    "JNB": ("南非约翰内斯堡", "中东/非洲"), "CPT": ("南非开普敦", "中东/非洲"),
    "DUR": ("南非德班", "中东/非洲"), "NBO": ("肯尼亚内罗毕", "中东/非洲"),
    "LOS": ("尼日利亚拉各斯", "中东/非洲"), "CAI": ("埃及开罗", "中东/非洲"),
    "CMN": ("摩洛哥卡萨布兰卡", "中东/非洲"), "TUN": ("突尼斯突尼斯城", "中东/非洲"),
    "ACC": ("加纳阿克拉", "中东/非洲"), "DAR": ("坦桑尼亚达累斯萨拉姆", "中东/非洲"),
    "MRU": ("毛里求斯路易港", "中东/非洲"), "LAD": ("安哥拉罗安达", "中东/非洲"),
    "MBA": ("肯尼亚蒙巴萨", "中东/非洲"), "KGL": ("卢旺达基加利", "中东/非洲"),
    # ---- 南美
    "GRU": ("巴西圣保罗", "南美"), "GIG": ("巴西里约热内卢", "南美"),
    "EZE": ("阿根廷布宜诺斯艾利斯", "南美"), "SCL": ("智利圣地亚哥", "南美"),
    "BOG": ("哥伦比亚波哥大", "南美"), "LIM": ("秘鲁利马", "南美"),
    "UIO": ("厄瓜多尔基多", "南美"), "MDE": ("哥伦比亚麦德林", "南美"),
    "CWB": ("巴西库里蒂巴", "南美"), "POA": ("巴西阿雷格里港", "南美"),
    "FOR": ("巴西福塔莱萨", "南美"), "BSB": ("巴西巴西利亚", "南美"),
    "VCP": ("巴西坎皮纳斯", "南美"), "MVD": ("乌拉圭蒙得维的亚", "南美"),
    "ASU": ("巴拉圭亚松森", "南美"),
}

# CF 官方 IPv4 段（静态索引用；可用 --refresh-ranges 联网更新）
CF_V4_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
_RANGES = [ipaddress.ip_network(c) for c in CF_V4_RANGES]


# ============================================================ 分类 / 打分

def classify_colo(colo):
    """colo 三字码 → (城市, 大区)"""
    if not colo or colo in ("?", ""):
        return ("未知", "未知")
    return COLO_MAP.get(colo.upper(), (f"未知机房({colo})", "未知"))


def classify_range(ip):
    """IP → 命中的 CF 官方段（静态索引）"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    for net in _RANGES:
        if addr in net:
            return str(net)
    return "段外"


def calc_score(tcp_avg_ms, tcp_jitter_ms, loss_pct, down_mbps):
    """综合评分：带宽 70% + 延迟/抖动/丢包 30%"""
    s = (min(down_mbps / 50.0, 1.2) * 70
         + max(0.0, 1 - tcp_avg_ms / 500) * 15
         + max(0.0, 1 - tcp_jitter_ms / 100) * 10
         + max(0.0, 1 - loss_pct / 100) * 5)
    return round(s, 2)


def calc_grade(down_mbps, tcp_avg_ms):
    if down_mbps >= 30 and tcp_avg_ms <= 100:
        return "S"
    if down_mbps >= 15 and tcp_avg_ms <= 200:
        return "A"
    if down_mbps >= 5:
        return "B"
    return "C"


GRADE_ORDER = {"S": 0, "A": 1, "B": 2, "C": 3}


# ============================================================ 候选来源

def source_official(sample_per_cidr):
    """从 CF 官方段随机采样"""
    out = []
    for net in _RANGES:
        if net.num_addresses < 4:
            continue
        for _ in range(sample_per_cidr):
            n = random.randint(1, net.num_addresses - 2)
            out.append(str(net.network_address + n))
    return out


def source_seed():
    return list(SEED_IPS)


def source_history(store):
    """从历史库取高分 IP 复测"""
    ips = store.get("ips", {})
    ranked = sorted(ips.items(),
                    key=lambda kv: kv[1].get("best", {}).get("score", 0),
                    reverse=True)
    return [ip for ip, _ in ranked]


def source_neighbors(store, span=3, per_ip=6):
    """演进式优选：从高分 IP 向同 /24 扩散"""
    base = source_history(store)[:20]
    out = []
    for ip in base:
        try:
            parts = [int(x) for x in ip.split(".")]
        except ValueError:
            continue
        last = parts[3]
        for d in range(1, span + 1):
            for cand in (last - d, last + d):
                if 1 <= cand <= 254:
                    out.append(f"{parts[0]}.{parts[1]}.{parts[2]}.{cand}")
        # 同 /16 随机采样
        if per_ip:
            seed_net = f"{parts[0]}.{parts[1]}"
            for _ in range(per_ip):
                out.append(f"{seed_net}.{random.randint(1, 254)}.{random.randint(1, 254)}")
    return out


def source_file(path):
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            out.append(line.split("#")[0].strip())
    return out


def build_candidates(args, store):
    picks, names = [], []
    want = [s.strip() for s in args.source.split(",") if s.strip()]

    if args.file:
        picks += source_file(args.file)
        names.append("file")

    for name in want:
        if name == "official":
            picks += source_official(args.sample_per_cidr)
        elif name == "seed":
            picks += source_seed()
        elif name == "history":
            picks += source_history(store)
        elif name == "neighbors":
            picks += source_neighbors(store, args.span)
        else:
            log("warn", f"未知来源: {name}")
            continue
        names.append(name)

    # 去重（保序）
    seen, uniq = set(), []
    for item in picks:
        ip = item.split(":")[0].strip()
        if ip and ip not in seen:
            seen.add(ip)
            uniq.append(item.strip())

    if args.max_candidates and len(uniq) > args.max_candidates:
        random.shuffle(uniq)
        uniq = uniq[:args.max_candidates]

    log("ok", f"候选来源 [{', '.join(names)}] → 去重后 {len(uniq)} 个")
    return uniq


# ============================================================ 历史库

def load_store(path):
    p = Path(path)
    if not p.exists():
        return {"updated": None, "sni": None, "ips": {}}
    try:
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
        data.setdefault("ips", {})
        return data
    except (json.JSONDecodeError, OSError) as e:
        log("bad", f"历史库读取失败({type(e).__name__}), 以空库继续")
        return {"updated": None, "sni": None, "ips": {}}


def save_store(store, path):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(store, fh, ensure_ascii=False, indent=2)


def update_store(store, rows, sni):
    """把本轮结果增量合并进历史库"""
    ips = store.setdefault("ips", {})
    ts = now_iso()
    for r in rows:
        rec = ips.setdefault(r["ip"], {
            "port": r["port"], "runs": 0,
            "first_seen": ts, "history": [],
        })
        rec["port"] = r["port"]
        rec["colo"] = r.get("colo", "?")
        city, region = classify_colo(r.get("colo"))
        rec["city"], rec["region"] = city, region
        rec["cf_range"] = classify_range(r["ip"])
        rec["grade"] = r.get("grade", "F")
        rec["preferred"] = r.get("colo", "") in PREFERRED_COLOS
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
        # 稳定性：历次 score 的波动（越小越稳）
        scores = [h["score"] for h in rec["history"]]
        if len(scores) >= 2 and statistics.mean(scores) > 0:
            rec["stability"] = round(
                max(0.0, 1 - statistics.pstdev(scores) / statistics.mean(scores)), 3)
        else:
            rec["stability"] = None
    store["updated"] = ts
    store["sni"] = sni
    return store


# ============================================================ 报表

def _region_rank(rec):
    c = rec.get("colo", "?")
    return 0 if c in PREFERRED_COLOS else 1


def write_reports(store, report_dir, top_per_colo):
    d = Path(report_dir)
    d.mkdir(parents=True, exist_ok=True)
    ips = store.get("ips", {})
    if not ips:
        log("warn", "历史库为空, 跳过报表生成")
        return

    items = []
    for ip, rec in ips.items():
        b = rec.get("best", {}) or {}
        items.append({
            "ip": ip, "port": rec.get("port", 443),
            "colo": rec.get("colo", "?"), "city": rec.get("city", "未知"),
            "region": rec.get("region", "未知"),
            "grade": rec.get("grade", "F"),
            "tcp_avg_ms": b.get("tcp_avg_ms") or 0,
            "tls_ms": b.get("tls_ms") or 0,
            "down_mbps": b.get("down_mbps") or 0,
            "score": b.get("score") or 0,
            "stability": rec.get("stability"),
            "runs": rec.get("runs", 1),
        })
    items.sort(key=lambda x: x["score"], reverse=True)

    # ---- best_by_colo.csv（每机房 Top N）
    by_colo = {}
    for it in items:
        by_colo.setdefault(it["colo"], []).append(it)
    csv_path = d / "best_by_colo.csv"
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["colo", "city", "region", "rank", "ip", "port",
                    "tcp_avg_ms", "tls_ms", "down_mbps", "score", "grade", "stability"])
        for colo, lst in sorted(by_colo.items(),
                                key=lambda kv: (0 if kv[0] in PREFERRED_COLOS else 1, kv[0])):
            for i, it in enumerate(lst[:top_per_colo], 1):
                w.writerow([it["colo"], it["city"], it["region"], i, it["ip"], it["port"],
                            it["tcp_avg_ms"], it["tls_ms"], it["down_mbps"],
                            it["score"], it["grade"],
                            "" if it["stability"] is None else it["stability"]])

    # ---- clash-ips.txt（纯 IP，喂客户端 address 字段）
    with open(d / "clash-ips.txt", "w", encoding="utf-8") as fh:
        for it in items:
            if it["grade"] in ("S", "A", "B"):
                fh.write(it["ip"] + "\n")

    # ---- ip-port-colo.txt（IP:port#colo 格式，# 后为备注）
    with open(d / "ip-port-colo.txt", "w", encoding="utf-8") as fh:
        for it in items:
            fh.write(f"{it['ip']}:{it['port']}#{it['colo']}\n")

    # ---- best_by_region.md
    md = [f"# Cloudflare 优选 IP 按大区报表", "",
          f"- 生成时间：`{store.get('updated')}`",
          f"- 测试 SNI：`{store.get('sni')}`",
          f"- 收录总数：**{len(items)}** 个（累计观测）", ""]
    for region in REGION_ORDER:
        lst = [it for it in items if it["region"] == region]
        if not lst:
            continue
        md += [f"## {region}（{len(lst)} 个）", "",
               "| # | IP | colo | 机房城市 | 延迟 ms | 下载 Mbps | 评分 | 等级 | 稳定性 |",
               "|---|---|---|---|---|---|---|---|---|"]
        for i, it in enumerate(lst[:15], 1):
            st = "—" if it["stability"] is None else f"{it['stability']:.2f}"
            md.append(f"| {i} | `{it['ip']}` | {it['colo']} | {it['city']} | "
                      f"{it['tcp_avg_ms']:.1f} | {it['down_mbps']:.2f} | "
                      f"{it['score']:.2f} | {it['grade']} | {st} |")
        md.append("")
    (d / "best_by_region.md").write_text("\n".join(md), encoding="utf-8")

    # ---- summary.md
    grade_cnt = {}
    for it in items:
        grade_cnt[it["grade"]] = grade_cnt.get(it["grade"], 0) + 1
    region_cnt = {}
    for it in items:
        region_cnt[it["region"]] = region_cnt.get(it["region"], 0) + 1

    sm = ["# 优选 IP 总览", "",
          f"- 生成时间：`{store.get('updated')}`",
          f"- 测试 SNI：`{store.get('sni')}`",
          f"- 收录总数：**{len(items)}**", "",
          "## 等级分布", "", "| 等级 | 数量 |", "|---|---|"]
    for g in ("S", "A", "B", "C"):
        sm.append(f"| {g} | {grade_cnt.get(g, 0)} |")
    sm += ["", "## 大区分布", "", "| 大区 | 数量 |", "|---|---|"]
    for r in REGION_ORDER:
        if region_cnt.get(r):
            sm.append(f"| {r} | {region_cnt[r]} |")
    sm += ["", "## 各机房最佳", "", "| colo | 机房城市 | 最佳 IP | 延迟 ms | 下载 Mbps | 等级 |",
           "|---|---|---|---|---|---|"]
    for colo, lst in sorted(by_colo.items(),
                            key=lambda kv: kv[1][0]["score"], reverse=True):
        b = lst[0]
        star = " ⭐" if colo in PREFERRED_COLOS else ""
        sm.append(f"| {colo}{star} | {b['city']} | `{b['ip']}` | "
                  f"{b['tcp_avg_ms']:.1f} | {b['down_mbps']:.2f} | {b['grade']} |")
    sm += ["", "> ⭐ = 近大陆低延迟带机房（HKG/NRT/KIX/ICN/TPE/SIN 等）", ""]
    (d / "summary.md").write_text("\n".join(sm), encoding="utf-8")

    log("ok", f"报表已写入 {d}/  →  summary.md / best_by_colo.csv / best_by_region.md / "
              f"clash-ips.txt / ip-port-colo.txt")


# ============================================================ scan

def cmd_scan(args):
    store = load_store(args.store)
    candidates = build_candidates(args, store)
    if not candidates:
        log("bad", "没有候选 IP，退出")
        return 1

    log("warn", f"参数: port={args.port} sni={args.sni} rounds={args.rounds} "
                f"concurrency={args.concurrency} top={args.top}")
    log("warn", "确保已关闭系统代理与代理软件 TUN，否则结果无效")
    print()

    # 归一化 ip/port
    pairs = []
    for item in candidates:
        if ":" in item:
            ip, _, pt = item.partition(":")
            pairs.append((ip.strip(), int(pt)))
        else:
            pairs.append((item.strip(), args.port))

    t0 = time.time()
    # ---- L0
    log("ok", f"[L0] TCP 握手 {len(pairs)} 个 × {args.rounds} 次 ...")

    def job_l0(p):
        ip, port = p
        try:
            ok, mn, avg, jit, loss, _ = tcp_probe(ip, port, args.rounds, args.timeout, 0.02)
        except Exception:                       # 单点异常不得拖垮整轮扫描
            return ip, port, False, 0, 0, 0, 100.0
        return ip, port, ok, mn, avg, jit, loss

    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        l0 = list(ex.map(job_l0, pairs))
    alive = [r for r in l0 if r[2]]
    log("ok" if alive else "bad", f"[L0] 通过 {len(alive)}/{len(l0)}")
    if not alive:
        return 1

    # ---- L1 + L2
    log("ok", "[L1/L2] TLS 握手 + /cdn-cgi/trace ...")

    def job_l1(r):
        try:
            res = tls_probe(r[0], r[1], args.sni, args.timeout)
        except Exception as e:                  # 单点异常不得拖垮整轮扫描
            res = {"ok": False, "err": f"exc:{type(e).__name__}"}
        return r[0], r[1], res

    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        l1 = list(ex.map(job_l1, alive))
    good = [(ip, port, res) for ip, port, res in l1 if res.get("ok")]
    errs = {}
    for _, _, res in l1:
        if not res.get("ok"):
            k = res.get("err", "?")
            errs[k] = errs.get(k, 0) + 1
    detail = ("  剔除: " + ", ".join(f"{k}×{v}" for k, v in errs.items())) if errs else ""
    log("ok" if good else "bad",
        f"[L1/L2] TLS + trace 通过 {len(good)}/{len(alive)}{detail}")
    if errs.get("edge-1034"):
        log("warn", f"其中 {errs['edge-1034']} 个被 CF 拒绝(错误码 1034 = Edge IP Restricted)，"
                    f"即该边缘 IP 不允许承载 {args.sni} —— 这类 IP 必须剔除")
    if not good:
        log("bad", "无 IP 通过 TLS，检查 SNI / 端口 / 是否真的关了代理")
        return 1

    l0map = {a[0]: a for a in alive}
    rows = []
    for ip, port, res in good:
        _, _, _, mn, avg, jit, loss = l0map[ip]
        city, region = classify_colo(res["colo"])
        rows.append({
            "ip": ip, "port": port,
            "tcp_min_ms": round(mn, 1), "tcp_avg_ms": round(avg, 1),
            "tcp_jitter_ms": round(jit, 1), "loss_pct": round(loss, 1),
            "tls_ms": round(res["tls_ms"], 1),
            "colo": res["colo"], "cf_ip": res["cf_ip"],
            "city": city, "region": region,
            "preferred": res["colo"] in PREFERRED_COLOS,
            "down_mbps": 0.0, "score": 0.0, "grade": "C",
        })

    rows.sort(key=lambda r: (r["loss_pct"],
                             r["tcp_avg_ms"] + r["tcp_jitter_ms"] * 2 + r["tls_ms"] * 0.5))

    # ---- L3
    top = rows[:args.top]
    sp_host = args.speed_host or SPEED_HOST
    if args.dt > 0:
        log("ok", f"[L3] 对前 {len(top)} 名下载测速 (SNI/Host={sp_host}, "
                  f"每 IP {args.dt}s × {args.threads} 线程) ...")
        for r in top:
            try:
                mbps, _ = speed_probe(r["ip"], r["port"], sp_host, args.threads,
                                      args.dt, args.chunk, args.timeout * 2,
                                      host=sp_host, path=args.speed_path)
                r["down_mbps"] = round(mbps, 2)
            except Exception as e:
                log("warn", f"  {r['ip']} 测速失败: {type(e).__name__}")

    for r in rows:
        r["score"] = calc_score(r["tcp_avg_ms"], r["tcp_jitter_ms"],
                                r["loss_pct"], r["down_mbps"])
        r["grade"] = calc_grade(r["down_mbps"], r["tcp_avg_ms"])
    rows.sort(key=lambda r: r["score"], reverse=True)

    # ---- 归档
    update_store(store, rows, args.sni)
    save_store(store, args.store)
    log("ok", f"历史库已更新 → {args.store}")

    # ---- 控制台输出
    print()
    hdr = (f"{'#':>3} {'IP':<16} {'COLO':<6} {'城市':<14} {'延迟ms':>7} "
           f"{'下载Mbps':>9} {'评分':>6} {'等级':>4}")
    print(hdr)
    print("-" * 78)
    for i, r in enumerate(rows[:20], 1):
        star = "⭐" if r["preferred"] else "  "
        print(f"{i:>3} {r['ip']:<16} {r['colo']:<6} {r['city']:<14} "
              f"{r['tcp_avg_ms']:>7.1f} {r['down_mbps']:>9.2f} "
              f"{r['score']:>6.2f} {r['grade']:>3} {star}")
    print()

    if not args.no_report:
        write_reports(store, args.report_dir, args.top_per_colo)

    log("ok", f"耗时 {time.time()-t0:.1f}s")
    log("warn", "优选结果半衰期 3~7 天，建议每晚高峰重跑一次")
    return 0


# ============================================================ report / show

def _load_items(store):
    items = []
    for ip, rec in store.get("ips", {}).items():
        b = rec.get("best", {}) or {}
        items.append({
            "ip": ip, "port": rec.get("port", 443),
            "colo": rec.get("colo", "?"),
            "city": rec.get("city", "未知"), "region": rec.get("region", "未知"),
            "grade": rec.get("grade", "F"),
            "tcp_avg_ms": b.get("tcp_avg_ms") or 0,
            "tls_ms": b.get("tls_ms") or 0,
            "down_mbps": b.get("down_mbps") or 0,
            "score": b.get("score") or 0,
            "stability": rec.get("stability"),
            "runs": rec.get("runs", 1),
            "cf_range": rec.get("cf_range", ""),
            "preferred": rec.get("colo", "") in PREFERRED_COLOS,
        })
    items.sort(key=lambda x: x["score"], reverse=True)
    return items


def cmd_report(args):
    store = load_store(args.store)
    items = _load_items(store)
    if not items:
        log("bad", "历史库为空，先跑一次 scan")
        return 1
    write_reports(store, args.report_dir, args.top_per_colo)
    print()
    print(f"{C_DIM}历史库总览: {len(items)} 个 IP, 最后更新 {store.get('updated')}{C_RST}")
    return 0


def cmd_show(args):
    store = load_store(args.store)
    items = _load_items(store)
    if not items:
        log("bad", "历史库为空，先跑一次 scan")
        return 1
    sel = items
    if args.colo:
        sel = [x for x in sel if x["colo"].upper() == args.colo.upper()]
    if args.region:
        sel = [x for x in sel if x["region"] == args.region]
    if args.min_grade:
        lim = GRADE_ORDER.get(args.min_grade.upper(), 9)
        sel = [x for x in sel if GRADE_ORDER.get(x["grade"], 9) <= lim]
    if args.preferred:
        sel = [x for x in sel if x["preferred"]]
    if not sel:
        log("warn", "没有匹配的记录")
        return 1
    hdr = (f"{'#':>3} {'IP':<16} {'COLO':<6} {'城市':<14} {'延迟ms':>7} "
           f"{'下载Mbps':>9} {'评分':>6} {'等级':>4} {'稳定':>6} {'次数':>4}")
    print(hdr)
    print("-" * 84)
    for i, it in enumerate(sel[:args.top], 1):
        st = "  —  " if it["stability"] is None else f"{it['stability']:.2f}"
        print(f"{i:>3} {it['ip']:<16} {it['colo']:<6} {it['city']:<14} "
              f"{it['tcp_avg_ms']:>7.1f} {it['down_mbps']:>9.2f} "
              f"{it['score']:>6.2f} {it['grade']:>3} {st:>6} {it['runs']:>4}")
    return 0


# ============================================================ pick 推荐清单

def _s24(ip):
    return ".".join(ip.split(".")[:3])


def cmd_pick(args):
    """从历史库挑出一份可直接用的「主用 + 备用」有序清单"""
    store = load_store(args.store)
    items = _load_items(store)
    if not items:
        log("bad", "历史库为空，先跑一次 scan")
        return 1

    pool = [x for x in items if x["down_mbps"] >= args.min_mbps]
    if args.only_preferred:
        pool = [x for x in pool if x["preferred"]]
    if args.only_colo:
        want = {c.strip().upper() for c in args.only_colo.split(",") if c.strip()}
        pool = [x for x in pool if x["colo"].upper() in want]

    if args.policy == "latency":
        pool.sort(key=lambda x: (x["tcp_avg_ms"], -x["down_mbps"]))
        policy_cn = "延迟优先（网页/交互体感最好）"
    elif args.policy == "bandwidth":
        pool.sort(key=lambda x: (-x["down_mbps"], x["tcp_avg_ms"]))
        policy_cn = "带宽优先（4K 视频/大文件）"
    else:
        pool.sort(key=lambda x: -x["score"])
        policy_cn = "综合评分（延迟+带宽+抖动平衡）"

    if not pool:
        log("bad", f"没有满足条件的 IP（min_mbps={args.min_mbps}）")
        return 1

    picked, per_colo, per_24 = [], {}, {}
    for it in pool:
        if per_colo.get(it["colo"], 0) >= args.max_per_colo:
            continue
        if per_24.get(_s24(it["ip"]), 0) >= args.max_per_24:
            continue
        per_colo[it["colo"]] = per_colo.get(it["colo"], 0) + 1
        per_24[_s24(it["ip"])] = per_24.get(_s24(it["ip"]), 0) + 1
        picked.append(it)
        if len(picked) >= args.count:
            break

    # ---- 输出
    print()
    print(f"{C_DIM}策略: {policy_cn}  |  池内候选 {len(pool)} 个  |  "
          f"约束: 同机房≤{args.max_per_colo} 同/24≤{args.max_per_24}{C_RST}")
    print()
    hdr = (f"{'序':>2} {'角色':<4} {'IP':<16} {'COLO':<5} {'延迟ms':>7} "
           f"{'下载Mbps':>9} {'等级':>4} {'同/24':<16}")
    print(hdr)
    print("-" * 78)
    for i, it in enumerate(picked, 1):
        role = "主用" if i == 1 else "备用"
        print(f"{i:>2} {role:<4} {it['ip']:<16} {it['colo']:<5} "
              f"{it['tcp_avg_ms']:>7.1f} {it['down_mbps']:>9.2f} "
              f"{it['grade']:>3}  {_s24(it['ip']):<16}")
    print()

    # ---- 风险提示
    dup24 = {}
    for it in picked:
        dup24.setdefault(_s24(it["ip"]), []).append(it["ip"])
    corr = {k: v for k, v in dup24.items() if len(v) > 1}
    if corr:
        log("warn", "以下推荐项属于同一 /24 —— 路由同源，可能同时失效，"
                    "风险不独立：")
        for k, v in corr.items():
            print(f"      {k}.0/24 → {', '.join(v)}")
    slow_tls = [it for it in picked if it["tls_ms"] and it["tls_ms"] > 800]
    if slow_tls:
        log("warn", "以下 IP 的 TLS 握手 >800ms，首连可能明显卡顿，建议再测一轮确认：")
        for it in slow_tls:
            print(f"      {it['ip']}  tls_ms={it['tls_ms']:.0f}  但 TCP={it['tcp_avg_ms']:.0f}ms")
    if all(it["runs"] < 2 for it in picked):
        log("warn", "全部只观测过 1 轮 —— 尚无法区分「稳定高分」与「偶发高分」，"
                    "建议用 --source history 再跑 2~3 轮")

    # ---- 可直接粘贴的清单
    out_lines = [it["ip"] for it in picked]
    print()
    print(f"{C_DIM}可直接粘贴（按优先级从上到下）:{C_RST}")
    for ip in out_lines:
        print(f"  {ip}")

    if args.export:
        Path(args.report_dir).mkdir(parents=True, exist_ok=True)
        p = Path(args.report_dir) / "recommended.txt"
        head = [f"# Cloudflare 优选 IP 推荐清单",
                f"# 策略: {policy_cn}   生成: {now_iso()}",
                f"# 第 1 行为主用，其余为备用（按优先级）",
                f"# 注意: 完整节点配置还需 SNI/Host=你的 Worker 域名"]
        p.write_text("\n".join(head + out_lines) + "\n", encoding="utf-8")
        log("ok", f"已导出 → {p}")

    return 0


# ============================================================ export

EXPORT_FORMATS = {
    "ipportcolo": lambda it: f"{it['ip']}:{it['port']}#{it['colo']}",
    "ipport": lambda it: f"{it['ip']}:{it['port']}",
    "ip": lambda it: it["ip"],
    "full": lambda it: (f"{it['ip']}:{it['port']}#{it['colo']}"
                        f"|{it['city']}|{it['tcp_avg_ms']:.0f}ms|"
                        f"{it['down_mbps']:.2f}Mbps|{it['grade']}"),
}


def cmd_export(args):
    """按指定格式导出 IP 清单"""
    store = load_store(args.store)
    items = _load_items(store)
    if not items:
        log("bad", "历史库为空，先跑一次 scan")
        return 1

    sel = [x for x in items if x["down_mbps"] >= args.min_mbps]
    if args.only_preferred:
        sel = [x for x in sel if x["preferred"]]
    if args.only_colo:
        want = {c.strip().upper() for c in args.only_colo.split(",") if c.strip()}
        sel = [x for x in sel if x["colo"].upper() in want]
    if args.top:
        sel = sel[:args.top]
    if not sel:
        log("bad", f"没有满足条件的记录（min-mbps={args.min_mbps}）")
        return 1

    fmt = EXPORT_FORMATS[args.format]
    lines = [fmt(it) for it in sel]
    text = "\n".join(lines)

    if args.out:
        p = Path(args.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text + "\n", encoding="utf-8")
        log("ok", f"已导出 {len(lines)} 行 → {p}")
    print(text)
    return 0


# ============================================================ CLI

def build_parser():
    ap = argparse.ArgumentParser(
        description="Cloudflare 优选 IP 一条龙：采集 / 测速 / 地理分类 / 归档 / 报表",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("命令\n----")[-1] if "命令" in __doc__ else None)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="采集候选 → 测速 → 分类 → 归档 → 报表")
    s.add_argument("-f", "--file", help="IP 列表文件（每行一个）")
    s.add_argument("--source", default="official,seed,history",
                   help="候选来源，逗号分隔：official / seed / history / neighbors")
    s.add_argument("--sample-per-cidr", type=int, default=3,
                   help="official 来源每个段采样个数，默认 3")
    s.add_argument("--span", type=int, default=3, help="neighbors 扩散半径，默认 3")
    s.add_argument("--max-candidates", type=int, default=400, help="候选上限，默认 400")
    s.add_argument("--sni", default=DEFAULT_SNI, help="L1/L2 用的真实 SNI/Host —— 必须填你自己的域名")
    s.add_argument("--speed-host", default=SPEED_HOST,
                   help=f"L3 测速用的 Host/SNI，默认 {SPEED_HOST}。"
                        f"刻意与 --sni 分开：L1/L2 验可用性（真实域名），L3 测带宽（测速站）")
    s.add_argument("--speed-path", default=None, help="L3 测速路径，默认 /__down?bytes={n}")
    s.add_argument("-p", "--port", type=int, default=DEFAULT_PORT)
    s.add_argument("-n", "--rounds", type=int, default=10, help="L0 采样次数，默认 10")
    s.add_argument("-t", "--timeout", type=float, default=3.0)
    s.add_argument("-c", "--concurrency", type=int, default=32)
    s.add_argument("--top", type=int, default=30, help="进入 L3 下载测速的名额，默认 30")
    s.add_argument("--top-per-colo", type=int, default=5, help="每机房保留条数，默认 5")
    s.add_argument("--dt", type=float, default=6.0, help="L3 每 IP 时长秒，默认 6（0=跳过测速）")
    s.add_argument("--threads", type=int, default=4, help="L3 每 IP 并发，默认 4")
    s.add_argument("--chunk", type=int, default=5 * 1024 * 1024)
    s.add_argument("--store", default=str(DEFAULT_STORE))
    s.add_argument("--report-dir", default=str(DEFAULT_REPORT_DIR))
    s.add_argument("--no-report", action="store_true")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("report", help="从历史库重新生成全部报表")
    r.add_argument("--store", default=str(DEFAULT_STORE))
    r.add_argument("--report-dir", default=str(DEFAULT_REPORT_DIR))
    r.add_argument("--top-per-colo", type=int, default=5)
    r.set_defaults(func=cmd_report)

    w = sub.add_parser("show", help="按机房 / 大区 / 等级查看历史库")
    w.add_argument("--colo", help="只看指定机房，如 HKG")
    w.add_argument("--region", help="只看指定大区，如 亚太")
    w.add_argument("--min-grade", help="最低等级 S/A/B/C")
    w.add_argument("--preferred", action="store_true", help="只看近大陆低延迟带机房")
    w.add_argument("--top", type=int, default=30)
    w.add_argument("--store", default=str(DEFAULT_STORE))
    w.set_defaults(func=cmd_show)

    k = sub.add_parser("pick", help="从历史库挑出「主用+备用」有序推荐清单")
    k.add_argument("--policy", choices=["balanced", "latency", "bandwidth"],
                   default="balanced", help="挑选策略，默认 balanced")
    k.add_argument("--count", type=int, default=6, help="选几个，默认 6")
    k.add_argument("--min-mbps", type=float, default=8.0,
                   help="带宽下限 Mbps，默认 8（低于此值实际体验不可用，会被排除）")
    k.add_argument("--max-per-colo", type=int, default=2, help="同机房最多几个，默认 2")
    k.add_argument("--max-per-24", type=int, default=2, help="同 /24 最多几个，默认 2")
    k.add_argument("--only-preferred", action="store_true",
                   help="只从近大陆低延迟带机房挑选")
    k.add_argument("--only-colo", help="只从指定机房挑选，如 HKG,NRT")
    k.add_argument("--export", action="store_true", help="导出 report/recommended.txt")
    k.add_argument("--store", default=str(DEFAULT_STORE))
    k.add_argument("--report-dir", default=str(DEFAULT_REPORT_DIR))
    k.set_defaults(func=cmd_pick)

    e = sub.add_parser("export", help="按指定格式导出清单（默认 IP:port#colo）")
    e.add_argument("--format", choices=list(EXPORT_FORMATS), default="ipportcolo",
                   help="输出格式，默认 ipportcolo = IP:port#colo")
    e.add_argument("--min-mbps", type=float, default=0.0,
                   help="带宽下限 Mbps，默认 0（不过滤）")
    e.add_argument("--only-preferred", action="store_true",
                   help="只导出近大陆低延迟带机房")
    e.add_argument("--only-colo", help="只导出指定机房，如 HKG,NRT")
    e.add_argument("--top", type=int, default=0, help="只取前 N 条，默认全部")
    e.add_argument("--out", help="输出到文件；不给则只打印到屏幕")
    e.add_argument("--store", default=str(DEFAULT_STORE))
    e.set_defaults(func=cmd_export)

    return ap


def main():
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    try:
        sys.exit(main() or 0)
    except KeyboardInterrupt:
        print("\n中断")
        sys.exit(130)
