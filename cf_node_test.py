#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cf_node_test.py — Cloudflare 边缘节点(优选 IP)准确测试工具
纯标准库实现, 无第三方依赖。Python 3.8+。

四阶段漏斗式筛选 (每一层都在淘汰上一层"看起来还行"的 IP):
  L0  TCP 握手    —— 可达性 + 握手延迟(min/avg/jitter/loss)
  L1  TLS 握手    —— 用真实 SNI 握手, 剔除能 TCP 但被 RST / 劫持的 IP
  L2  CF 边缘识别 —— GET /cdn-cgi/trace, 读 colo(落地机房)/warp/ip, 确认真的到了 CF
  L3  吞吐测速    —— 多线程下载, 算 Mbps(这才是访问体验的决定性指标)

输出: result.csv (按综合评分降序) + 控制台表格

⚠️ 使用铁律 (不遵守测出来的数就是假的):
  1. 测之前【关闭系统代理 / 关闭代理软件的 TUN / 关掉 Clash 的系统代理开关】。
     否则你测的是"你代理服务器的速度", 不是"你本地线路到 CF 的速度"。
  2. 必须在【晚间高峰 20:00-23:00】测, 凌晨的漂亮数据毫无意义。
  3. SNI 必须用【你节点真实对外暴露的域名】(自建 Worker/自选域名的域名),
     用 example.com 测出来的 colo 和路由跟真实情况可能不同。
  4. 优选结果半衰期约 3~7 天, 需要定期重测, 不是一次定终身。

用法:
  python cf_node_test.py                                  # 内置候选 IP 跑一轮
  python cf_node_test.py -f ips.txt                       # 从文件读 IP(每行一个)
  python cf_node_test.py -f ips.txt --sni your.domain.com # 指定真实 SNI
  python cf_node_test.py -f ips.txt -p 8443 -n 30         # 换端口 / 每 IP 采样 30 次
  python cf_node_test.py -f ips.txt --top 20 --stage all  # 只对前 20 名做下载测速
  python cf_node_test.py --from-official                  # 联网拉取 CF 官方 ipv4 段再采样

CSV 列: ip, port, tcp_min_ms, tcp_avg_ms, tcp_jitter_ms, loss_pct,
        tls_ms, colo, cf_ip, down_mbps, score
"""

import argparse
import csv
import ipaddress
import random
import socket
import ssl
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# ---------------------------------------------------------------- 默认参数

DEFAULT_PORT = 443
DEFAULT_SNI = "speed.cloudflare.com"       # 用于 TLS 握手 / trace / 下载的默认 Host
TRACE_PATH = "/cdn-cgi/trace"
SPEED_HOST = "speed.cloudflare.com"
SPEED_PATH = "/__down?bytes={n}"

# 内置候选: 覆盖 CF 主要 IPv4 段的锚点 IP (仅作种子, 实测为准)
SEED_IPS = [
    "104.16.0.1", "104.17.0.1", "104.18.0.1", "104.19.0.1", "104.20.0.1",
    "104.21.0.1", "104.22.0.1", "104.23.0.1", "104.24.0.1", "104.25.0.1",
    "104.26.0.1", "104.27.0.1", "104.28.0.1",
    "172.64.0.1", "172.65.0.1", "172.66.0.1", "172.67.0.1", "172.68.0.1",
    "172.69.0.1", "172.70.0.1", "172.71.0.1",
    "162.158.0.1", "162.159.0.1", "162.160.0.1",
    "188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1",
    "103.21.244.1", "103.22.200.1", "103.31.4.1",
    "108.162.192.1", "131.0.72.1",
    "141.101.64.1", "141.101.72.1", "141.101.96.1", "141.101.104.1",
    "141.101.112.1", "141.101.120.1",
    "173.245.48.1", "173.245.56.1",
    "190.93.240.1", "197.234.240.1",
    "198.41.128.1", "198.41.192.1", "198.41.200.1", "198.41.208.1",
    "198.41.224.1", "198.41.232.1", "198.41.240.1",
]

C_OK = "\033[32m"; C_WARN = "\033[33m"; C_BAD = "\033[31m"
C_DIM = "\033[2m"; C_RST = "\033[0m"


def log(level, msg):
    tag = {"ok": f"{C_OK}✓{C_RST}", "warn": f"{C_WARN}!{C_RST}", "bad": f"{C_BAD}✗{C_RST}"}.get(level, "-")
    print(f"{tag} {msg}", flush=True)


# ---------------------------------------------------------------- L0/L1/L2

def tcp_probe(ip, port, rounds, timeout, interval):
    """L0: TCP 握手, 返回 (ok, min, avg, jitter, loss_pct, raw_list)"""
    times, loss, consec = [], 0, 0
    for _ in range(rounds):
        t0 = time.perf_counter()
        try:
            s = socket.create_connection((ip, port), timeout=timeout)
            s.close()
            times.append((time.perf_counter() - t0) * 1000)
            consec = 0
        except OSError:
            loss += 1
            consec += 1
            # 从未成功且连续失败 2 次 → 判定不可达，提前退出（大幅缩短死 IP 耗时）
            if not times and consec >= 2:
                break
        if interval:
            time.sleep(interval)
    if not times:
        return False, 0, 0, 0, 100.0, []
    jitter = statistics.pstdev(times) if len(times) > 1 else 0.0
    return True, min(times), statistics.mean(times), jitter, loss / rounds * 100, times


def tls_probe(ip, port, sni, timeout):
    """L1+L2: TLS 握手 (真实 SNI) + 读 /cdn-cgi/trace。返回 dict

    注意: recv 阶段必须捕获超时/连接错误并保留已收到的部分数据,
    否则单个 IP 的读超时会把整个并发扫描打挂（异常穿透 ThreadPoolExecutor.map）。
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter()
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
    except OSError as e:
        return {"ok": False, "err": f"tcp:{type(e).__name__}"}
    try:
        s = ctx.wrap_socket(raw, server_hostname=sni)
    except (ssl.SSLError, OSError) as e:
        raw.close()
        return {"ok": False, "err": f"tls:{type(e).__name__}"}
    tls_ms = (time.perf_counter() - t0) * 1000
    try:
        tls_ver = s.version()
    except Exception:
        tls_ver = "?"
    text = ""
    try:
        req = (f"GET {TRACE_PATH} HTTP/1.1\r\nHost: {sni}\r\n"
               f"User-Agent: cf-node-test/1.0\r\nConnection: close\r\n\r\n")
        s.settimeout(timeout)
        s.sendall(req.encode())
        buf, deadline = b"", time.time() + max(timeout, 3)
        while time.time() < deadline and b"\r\n\r\n" not in buf:
            try:
                chunk = s.recv(4096)
            except (OSError, ssl.SSLError):
                break          # 超时/中断 → 用已收到的部分数据继续判读
            if not chunk:
                break
            buf += chunk
        body = buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else buf
        text = body.decode("utf-8", "ignore")
    finally:
        try:
            s.close()
        except Exception:
            pass
    if "colo=" not in text:
        # 区分"被 CF 边缘拒绝"与"单纯无响应":
        #   error code 1034 = Edge IP Restricted, 即该边缘 IP 不允许承载此域名
        #   (Cloudflare 针对"自选 IP"玩法的反制措施)
        if "1034" in text:
            return {"ok": False, "err": "edge-1034", "tls_ms": tls_ms}
        if b" 40" in buf[:64] or b" 41" in buf[:64] or b" 50" in buf[:64]:
            return {"ok": False, "err": "http-err", "tls_ms": tls_ms}
        return {"ok": False, "err": "no-trace", "tls_ms": tls_ms}
    fields = dict(
        line.split("=", 1) for line in text.strip().splitlines() if "=" in line
    )
    return {
        "ok": True,
        "tls_ms": tls_ms,
        "colo": fields.get("colo", "?"),
        "cf_ip": fields.get("ip", ip),
        "warp": fields.get("warp", "?"),
        "loc": fields.get("loc", "?"),
        "tls_ver": tls_ver,
    }


# ---------------------------------------------------------------- L3 下载测速

def _download_worker(ip, port, sni, host, path, deadline, chunk, timeout):
    """单个线程: 在 deadline 之前持续请求并累计字节, 返回累计字节数。

    注意 1: 每个线程必须循环到 deadline, 不能只拉一个 chunk 就返回,
            否则测到的是"单位时间内能搬完几个 chunk", 而非真实吞吐。
    注意 2: SNI 与 Host 必须一致! 否则 CF 会按 SNI 所属 zone 处理请求,
            出现"请求了 A 站的文件却发给了 B 站" → 恒为 0 字节。
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    total = 0
    while time.time() < deadline:
        try:
            raw = socket.create_connection((ip, port), timeout=timeout)
            s = ctx.wrap_socket(raw, server_hostname=sni)
        except (OSError, ssl.SSLError):
            break
        try:
            req = (f"GET {path.format(n=chunk)} HTTP/1.1\r\n"
                   f"Host: {host}\r\n"
                   f"User-Agent: cf-node-test/1.0\r\nConnection: close\r\n\r\n")
            s.sendall(req.encode())
            s.settimeout(timeout)
            while time.time() < deadline:
                b = s.recv(65536)
                if not b:
                    break
                total += len(b)
        except (OSError, ssl.SSLError):
            break
        finally:
            try:
                s.close()
            except Exception:
                pass
    return total


def speed_probe(ip, port, sni, threads, seconds, chunk, timeout,
                host=None, path=None):
    """L3: 多线程下载测吞吐。按【实际经过时间】计算, 返回 (mbps, bytes)

    host/path 默认与 sni 保持一致, 确保 SNI 与 Host 匹配。
    """
    host = host or sni
    path = path or SPEED_PATH
    per = max(chunk, 1 << 20)
    t0 = time.time()
    deadline = t0 + seconds
    total = 0
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = [ex.submit(_download_worker, ip, port, sni, host, path,
                          deadline, per, timeout) for _ in range(threads)]
        for f in as_completed(futs):
            try:
                total += f.result()
            except Exception:
                pass
    elapsed = max(time.time() - t0, 0.001)
    mbps = total * 8 / 1e6 / elapsed
    return mbps, total


# ---------------------------------------------------------------- IP 来源

def load_ips(args):
    if args.from_official:
        import urllib.request
        log("warn", "拉取 Cloudflare 官方 ipv4 段 (直连, 请确认已关代理)...")
        try:
            with urllib.request.urlopen(
                "https://www.cloudflare.com/ips-v4", timeout=10
            ) as r:
                cidrs = r.read().decode().split()
            ips = []
            for c in cidrs:
                net = ipaddress.ip_network(c, strict=False)
                if net.num_addresses < 4:
                    continue
                for _ in range(args.sample_per_cidr):
                    n = random.randint(1, net.num_addresses - 2)
                    ips.append(str(net.network_address + n))
            log("ok", f"获得 {len(ips)} 个采样 IP (来自 {len(cidrs)} 个段)")
            return ips
        except Exception as e:
            log("bad", f"官方段拉取失败({type(e).__name__}), 回退内置种子列表")
    if args.file:
        out = []
        with open(args.file, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                out.append(line.split("#")[0].strip())
        log("ok", f"从 {args.file} 读到 {len(out)} 个 IP")
        return out
    log("warn", f"未指定 -f, 使用内置 {len(SEED_IPS)} 个种子 IP")
    return list(SEED_IPS)


# ---------------------------------------------------------------- 主流程

def main():
    ap = argparse.ArgumentParser(description="Cloudflare 边缘节点准确测试")
    ap.add_argument("-f", "--file", help="IP 列表文件, 每行一个 (支持 ip 或 ip:port)")
    ap.add_argument("--from-official", action="store_true", help="从 CF 官方 ipv4 段随机采样")
    ap.add_argument("--sample-per-cidr", type=int, default=2, help="每个段采样个数, 默认 2")
    ap.add_argument("-p", "--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--sni", default=DEFAULT_SNI, help="TLS 握手 SNI / Host (强烈建议改成你节点真实域名)")
    ap.add_argument("-n", "--rounds", type=int, default=10, help="L0 每个 IP TCP 采样次数, 默认 10")
    ap.add_argument("-t", "--timeout", type=float, default=3.0, help="单次超时秒, 默认 3")
    ap.add_argument("-c", "--concurrency", type=int, default=32, help="并发线程, 默认 32")
    ap.add_argument("--top", type=int, default=10, help="进入 L3 下载测速的名额, 默认 10")
    ap.add_argument("--stage", choices=["l0", "l1", "l3", "all"], default="all")
    ap.add_argument("--dt", type=float, default=8.0, help="L3 每 IP 下载时长秒, 默认 8")
    ap.add_argument("--threads", type=int, default=4, help="L3 每 IP 下载并发, 默认 4")
    ap.add_argument("--chunk", type=int, default=5 * 1024 * 1024, help="L3 单线程请求字节, 默认 5MiB")
    ap.add_argument("-o", "--out", default="result.csv", help="输出 CSV 路径")
    args = ap.parse_args()

    ips = load_ips(args)
    if not ips:
        log("bad", "没有可用 IP, 退出")
        sys.exit(1)

    print()
    log("warn", f"参数: port={args.port} sni={args.sni} rounds={args.rounds} "
               f"concurrency={args.concurrency} stage={args.stage}")
    log("warn", "确保已关闭系统代理与代理软件 TUN，否则结果无效")
    print()

    rows = []
    t_start = time.time()

    # ---- L0 TCP
    log("ok", f"[L0] TCP 握手测试 {len(ips)} 个 IP × {args.rounds} 次 ...")

    def job_l0(item):
        if ":" in item:
            ip, _, pt = item.partition(":")
            port = int(pt)
        else:
            ip, port = item, args.port
        ok, mn, avg, jit, loss, raw = tcp_probe(ip, port, args.rounds, args.timeout, 0.02)
        return ip, port, ok, mn, avg, jit, loss

    l0 = []
    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        for r in ex.map(job_l0, ips):
            l0.append(r)
    alive = [r for r in l0 if r[2]]
    log("ok" if alive else "bad", f"[L0] 通过 {len(alive)}/{len(l0)}")

    if args.stage == "l0":
        for ip, port, ok, mn, avg, jit, loss in l0:
            rows.append(dict(ip=ip, port=port, tcp_min_ms=round(mn, 1), tcp_avg_ms=round(avg, 1),
                             tcp_jitter_ms=round(jit, 1), loss_pct=round(loss, 1)))
        write_csv(rows, args.out)
        return

    # ---- L1 + L2 TLS / trace
    log("ok", f"[L1/L2] TLS 握手 + /cdn-cgi/trace 探测 ...")

    def job_l1(item):
        ip, port, *_ = item
        res = tls_probe(ip, port, args.sni, args.timeout)
        return ip, port, res

    l1 = []
    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        for r in ex.map(job_l1, [a[:2] for a in alive]):
            l1.append(r)
    good = [(ip, port, res) for ip, port, res in l1 if res.get("ok")]
    log("ok" if good else "bad", f"[L1/L2] TLS + trace 通过 {len(good)}/{len(alive)}")

    l0map = {a[0]: a for a in alive}
    for ip, port, res in good:
        _, _, _, mn, avg, jit, loss = l0map[ip]
        rows.append(dict(
            ip=ip, port=port,
            tcp_min_ms=round(mn, 1), tcp_avg_ms=round(avg, 1),
            tcp_jitter_ms=round(jit, 1), loss_pct=round(loss, 1),
            tls_ms=round(res["tls_ms"], 1),
            colo=res["colo"], cf_ip=res["cf_ip"],
        ))

    if not rows:
        log("bad", "没有 IP 通过 TLS, 检查 SNI / 端口 / 是否真的关了代理")
        write_csv(rows, args.out)
        return

    # 预排序: 延迟 + 抖动 + 丢包 综合, 先粗排
    rows.sort(key=lambda r: (r["loss_pct"], r["tcp_avg_ms"] + r["tcp_jitter_ms"] * 2 + r["tls_ms"] * 0.5))

    if args.stage == "l1":
        write_csv(rows, args.out)
        return

    # ---- L3 下载测速
    top = rows[:args.top]
    log("ok", f"[L3] 对前 {len(top)} 名做下载测速 (每 IP {args.dt}s × {args.threads} 线程) ...")
    for r in top:
        try:
            mbps, total = speed_probe(r["ip"], r["port"], args.sni, args.threads,
                                      args.dt, args.chunk, args.timeout * 2)
            r["down_mbps"] = round(mbps, 2)
        except Exception as e:
            r["down_mbps"] = 0.0
            log("warn", f"  {r['ip']} 测速失败: {type(e).__name__}")

    for r in rows:
        r.setdefault("down_mbps", 0.0)

    # ---- 综合评分: 带宽为主(70%), 延迟为辅(30%)
    def score(r):
        bw = r.get("down_mbps", 0)
        lat = r.get("tcp_avg_ms", 9999)
        jit = r.get("tcp_jitter_ms", 0)
        loss = r.get("loss_pct", 100)
        s = min(bw / 50.0, 1.2) * 70 + max(0, 1 - lat / 500) * 15 \
            + max(0, 1 - jit / 100) * 10 + max(0, 1 - loss / 100) * 5
        return round(s, 2)

    for r in rows:
        r["score"] = score(r)
    rows.sort(key=lambda r: r["score"], reverse=True)

    write_csv(rows, args.out)

    # ---- 控制台表格
    print()
    print(f"{C_DIM}排序后 Top 15:{C_RST}")
    hdr = f"{'#':>3} {'IP':<16} {'COLO':<6} {'延迟ms':>7} {'抖动':>6} {'丢包%':>6} {'下载Mbps':>9} {'评分':>6}"
    print(hdr)
    print("-" * len(hdr))
    for i, r in enumerate(rows[:15], 1):
        print(f"{i:>3} {r['ip']:<16} {r.get('colo','-'):<6} "
              f"{r['tcp_avg_ms']:>7.1f} {r['tcp_jitter_ms']:>6.1f} {r['loss_pct']:>6.1f} "
              f"{r.get('down_mbps',0):>9.2f} {r['score']:>6.2f}")
    print()
    log("ok", f"耗时 {time.time()-t_start:.1f}s, 结果已写入 {args.out}")
    log("warn", "colo 含义: 你实际落地到哪个 CF 机房 (HKG=香港 SIN=新加坡 NRT=东京 LAX=洛杉矶)")
    log("warn", "优选结果 3~7 天失效, 建议每晚高峰重测一次")


def write_csv(rows, path):
    if not rows:
        return
    keys = ["ip", "port", "tcp_min_ms", "tcp_avg_ms", "tcp_jitter_ms", "loss_pct",
            "tls_ms", "colo", "cf_ip", "down_mbps", "score"]
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n中断")
