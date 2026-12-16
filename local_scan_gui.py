#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""local_scan_gui.py - 优选 IP 扫描器（原生 tkinter 窗口，零第三方依赖）"""

from __future__ import annotations

import os
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from local_scan import (DEFAULT_REPORT_DIR, Scanner, ScanError, check_environment,  # noqa: E402
                        check_sni, format_ipportcolo, load_settings,
                        pick_recommendations, rank_rows, save_settings,
                        validate_domain, write_reports)

PROFILE_TEXTS = [("quick", "快速 (~2-3min)"), ("standard", "标准 (~6-9min)"), ("deep", "深度 (10min+)")]
POLICY_TEXTS = [("balanced", "综合评分"), ("latency", "延迟优先"), ("bandwidth", "带宽优先")]
GRADE_RANK = {"S": 0, "A": 1, "B": 2, "C": 3}
SORT_KEYS = {
    "idx": None,
    "ip": lambda r: (r.get("ip", ""), int(r.get("port", 0))),
    "colo": lambda r: (r.get("colo", ""), r.get("tcp_avg_ms", 0.0)),
    "city": lambda r: r.get("city", ""),
    "tcp": lambda r: r.get("tcp_avg_ms", 0.0),
    "tls": lambda r: r.get("tls_ms", 0.0),
    "down": lambda r: r.get("down_mbps", 0.0),
    "score": lambda r: r.get("score", 0.0),
    "grade": lambda r: r.get("grade", ""),
    "source": lambda r: r.get("source", ""),
    "mark": lambda r: (bool(r.get("short")), bool(r.get("warn_tls")), bool(r.get("preferred"))),
}


class App:
    def __init__(self, root):
        self.root = root
        self.settings = load_settings()
        self.events = queue.Queue()
        self.scanner = None
        self.worker = None
        self.result = None
        self.live_rows = []
        self.env_info = {}
        self._row_bump = 0
        root.title("优选 IP 扫描器 · 本机实测")
        root.geometry("1180x780")
        root.minsize(980, 640)
        self._build_vars()
        self._build_ui()
        self._poll()
        self._start_env_check()
        root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------ 变量
    def _build_vars(self):
        s = self.settings
        self.sni_var = tk.StringVar(value=s.get("sni") or os.environ.get("CF_SCANNER_SNI", ""))
        self.port_var = tk.StringVar(value=str(s.get("port", 443)))
        self.profile_var = tk.StringVar(value=s.get("profile", "deep"))
        self.pool_var = tk.StringVar(value=",".join(s.get("pool_urls") or []))
        self.min_mbps_var = tk.StringVar(value=str(s.get("min_mbps", 8.0)))
        self.prescreen_var = tk.StringVar(value=str(s.get("prescreen_mbps", 1.2)))
        self.pick_count_var = tk.StringVar(value=str(s.get("pick_count", 5)))
        self.policy_var = tk.StringVar(value=self._policy_label(s.get("policy", "balanced")))
        self.status_var = tk.StringVar(value="就绪")
        self.stage_var = tk.StringVar(value="尚未开始")
        self.funnel_var = tk.StringVar(value="候选 0 → TCP 0 → 校验 0（1034×0）→ 测速 0 → 邻域 0")
        self.env_var = tk.StringVar(value="环境自检中…")
        self.count_var = tk.StringVar(value="显示 0 / 共 0 条")
        self.f_colo = tk.StringVar(value="全部")
        self.f_region = tk.StringVar(value="全部")
        self.f_grade = tk.StringVar(value="全部")
        self.f_query = tk.StringVar(value="")
        self.only_pick_var = tk.BooleanVar(value=False)
        self._sort_col = None
        self._sort_desc = True
        self._row_by_iid = {}
        self._heads = {}

    @staticmethod
    def _policy_label(value):
        for k, text in POLICY_TEXTS:
            if k == value:
                return text
        return POLICY_TEXTS[0][1]

    def _policy_value(self):
        for k, text in POLICY_TEXTS:
            if text == self.policy_var.get():
                return k
        return "balanced"

    # ------------------------------------------------------------ 界面
    def _build_ui(self):
        pad = {"padx": 6, "pady": 4}
        root = self.root
        root.columnconfigure(0, weight=1)
        root.rowconfigure(2, weight=1)

        cfg = ttk.LabelFrame(root, text="扫描配置（SNI 必须是节点真实域名）")
        cfg.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 4))
        for c in (3, 5, 7):
            cfg.columnconfigure(c, weight=1)

        ttk.Label(cfg, text="SNI 域名（必填）").grid(row=0, column=0, sticky="w", **pad)
        _sni_vals = [v for v in (os.environ.get("CF_SCANNER_SNI", ""),
                                 os.environ.get("CF_SCANNER_BACKUP_SNI", "")) if v]
        ttk.Combobox(cfg, textvariable=self.sni_var, width=28,
                     values=_sni_vals).grid(row=0, column=1, sticky="w", **pad)
        ttk.Label(cfg, text="端口").grid(row=0, column=2, sticky="e", **pad)
        ttk.Entry(cfg, textvariable=self.port_var, width=7).grid(row=0, column=3, sticky="w", **pad)
        ttk.Label(cfg, text="档位").grid(row=0, column=4, sticky="e", **pad)
        pf = ttk.Frame(cfg)
        pf.grid(row=0, column=5, columnspan=3, sticky="w", **pad)
        for key, text in PROFILE_TEXTS:
            ttk.Radiobutton(pf, text=text, value=key, variable=self.profile_var).pack(side="left", padx=(0, 8))

        ttk.Label(cfg, text="反代池 URL（逗号分隔，可空）").grid(row=1, column=0, sticky="w", **pad)
        ttk.Entry(cfg, textvariable=self.pool_var).grid(row=1, column=1, columnspan=5, sticky="ew", **pad)
        ttk.Label(cfg, text="最低带宽 Mbps").grid(row=1, column=6, sticky="e", **pad)
        ttk.Entry(cfg, textvariable=self.min_mbps_var, width=8).grid(row=1, column=7, sticky="w", **pad)

        ttk.Label(cfg, text="推荐策略").grid(row=2, column=0, sticky="w", **pad)
        ttk.Combobox(cfg, textvariable=self.policy_var, state="readonly", width=10,
                     values=[t for _, t in POLICY_TEXTS]).grid(row=2, column=1, sticky="w", **pad)
        opt = ttk.Frame(cfg)
        opt.grid(row=2, column=2, columnspan=2, sticky="w", **pad)
        ttk.Label(opt, text="主备数").pack(side="left")
        ttk.Spinbox(opt, from_=1, to=20, width=4, textvariable=self.pick_count_var).pack(side="left", padx=(2, 8))
        ttk.Label(opt, text="预筛下限Mbps").pack(side="left")
        ttk.Entry(opt, textvariable=self.prescreen_var, width=5).pack(side="left", padx=(2, 8))
        ttk.Button(opt, text="检测域名", command=self._check_domain).pack(side="left")

        btns = ttk.Frame(cfg)
        btns.grid(row=2, column=4, columnspan=4, sticky="e", **pad)
        self.start_btn = ttk.Button(btns, text="▶ 开始扫描", command=self._on_start)
        self.start_btn.pack(side="left", padx=4)
        self.stop_btn = ttk.Button(btns, text="■ 停止", command=self._on_stop, state="disabled")
        self.stop_btn.pack(side="left", padx=4)
        ttk.Label(btns, textvariable=self.status_var, width=24, anchor="e").pack(side="left", padx=6)

        self.env_label = tk.Label(root, textvariable=self.env_var, anchor="w", justify="left",
                                  font=("Microsoft YaHei UI", 9), padx=8, pady=4)
        self.env_label.grid(row=1, column=0, sticky="ew", padx=10)

        main = ttk.Frame(root)
        main.grid(row=2, column=0, sticky="nsew", padx=10, pady=(0, 8))
        main.columnconfigure(0, weight=1)
        main.rowconfigure(2, weight=1)

        prog = ttk.LabelFrame(main, text="扫描进度")
        prog.grid(row=0, column=0, sticky="ew")
        prog.columnconfigure(0, weight=1)
        self.progress = ttk.Progressbar(prog, mode="determinate", maximum=100)
        self.progress.grid(row=0, column=0, sticky="ew", padx=8, pady=(6, 2))
        ttk.Label(prog, textvariable=self.stage_var).grid(row=1, column=0, sticky="w", padx=8)
        ttk.Label(prog, textvariable=self.funnel_var, foreground="#555").grid(row=2, column=0, sticky="w", padx=8, pady=(0, 4))

        logf = ttk.LabelFrame(main, text="运行日志")
        logf.grid(row=1, column=0, sticky="ew", pady=(6, 4))
        logf.columnconfigure(0, weight=1)
        self.log_text = tk.Text(logf, height=6, wrap="word", state="disabled",
                                font=("Consolas", 9), background="#fbfbfb")
        self.log_text.grid(row=0, column=0, sticky="ew", padx=6, pady=4)
        lsb = ttk.Scrollbar(logf, orient="vertical", command=self.log_text.yview)
        lsb.grid(row=0, column=1, sticky="ns")
        self.log_text.configure(yscrollcommand=lsb.set)
        for tag, color in (("ok", "#1a7f37"), ("warn", "#9a6700"), ("bad", "#cf222e"), ("info", "#57606a")):
            self.log_text.tag_configure(tag, foreground=color)

        res = ttk.LabelFrame(main, text="结果（按当前策略排序）")
        res.grid(row=2, column=0, sticky="nsew")
        res.columnconfigure(0, weight=1)
        res.rowconfigure(2, weight=1)

        flt = ttk.Frame(res)
        flt.grid(row=0, column=0, sticky="ew", padx=6, pady=4)
        ttk.Label(flt, text="机房").pack(side="left")
        self.colo_box = ttk.Combobox(flt, textvariable=self.f_colo, state="readonly", width=8, values=["全部"])
        self.colo_box.pack(side="left", padx=(2, 8))
        ttk.Label(flt, text="大区").pack(side="left")
        ttk.Combobox(flt, textvariable=self.f_region, state="readonly", width=9,
                     values=["全部", "亚太", "北美", "欧洲", "中东/非洲", "南美", "未知"]).pack(side="left", padx=(2, 8))
        ttk.Label(flt, text="等级 ≥").pack(side="left")
        ttk.Combobox(flt, textvariable=self.f_grade, state="readonly", width=6,
                     values=["全部", "S", "A", "B", "C"]).pack(side="left", padx=(2, 8))
        ttk.Label(flt, text="搜索").pack(side="left")
        ttk.Entry(flt, textvariable=self.f_query, width=14).pack(side="left", padx=(2, 8))
        ttk.Checkbutton(flt, text="只看主备", variable=self.only_pick_var).pack(side="left", padx=(0, 8))
        ttk.Label(flt, textvariable=self.count_var).pack(side="right")

        wrap = ttk.Frame(res)
        wrap.grid(row=2, column=0, sticky="nsew", padx=6)
        wrap.columnconfigure(0, weight=1)
        wrap.rowconfigure(0, weight=1)
        cols = ("idx", "ip", "colo", "city", "tcp", "tls", "down", "score", "grade", "source", "mark")
        heads = {"idx": "#", "ip": "IP:PORT", "colo": "COLO", "city": "城市", "tcp": "延迟ms",
                 "tls": "TLS ms", "down": "下载Mbps", "score": "评分", "grade": "等级",
                 "source": "来源", "mark": "标记"}
        widths = {"idx": 36, "ip": 170, "colo": 54, "city": 110, "tcp": 68, "tls": 62,
                  "down": 78, "score": 58, "grade": 44, "source": 78, "mark": 72}
        self._heads = heads
        self._cols = cols
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="extended", height=13)
        for c in cols:
            self.tree.heading(c, text=heads[c], command=lambda col=c: self._sort_by(col))
            anchor = "w" if c in ("ip", "city", "source", "mark") else "center"
            self.tree.column(c, width=widths[c], anchor=anchor, stretch=(c == "city"))
        self.tree.grid(row=0, column=0, sticky="nsew")
        ysb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        ysb.grid(row=0, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=ysb.set)
        self.tree.tag_configure("warn", foreground="#b35900")
        self.tree.tag_configure("good", foreground="#1a7f37")
        self.tree.tag_configure("short", foreground="#8c959f")
        self.tree.bind("<Control-c>", lambda e: self._copy_selected())
        self.tree.bind("<Button-3>", self._on_right_click)
        self._ctx_menu = tk.Menu(self.root, tearoff=0)
        self._ctx_menu.add_command(label="复制所选 ip:port#colo", command=self._copy_selected)
        self._ctx_menu.add_command(label="复制所选 IP", command=lambda: self._copy_selected(ip_only=True))
        self._ctx_menu.add_separator()
        self._ctx_menu.add_command(label="复制所选单元格文字", command=self._copy_selected_cells)

        bar = ttk.Frame(res)
        bar.grid(row=3, column=0, sticky="ew", padx=6, pady=6)
        ttk.Button(bar, text="复制当前列表", command=self._copy_current).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="复制达标清单 (≥阈值)", command=self._copy_threshold).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="复制主备清单", command=self._copy_pick).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="重新导出报表", command=self._export).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="打开结果目录", command=self._open_dir).pack(side="left")
        ttk.Label(bar, text="表头点击排序 · 右键/ Ctrl+C 复制所选多行", foreground="#888").pack(side="right")

        for var in (self.f_colo, self.f_region, self.f_grade, self.f_query, self.only_pick_var):
            var.trace_add("write", lambda *_: self._refresh_table())

    # ------------------------------------------------------------ 日志与事件
    def _append_log(self, level, msg):
        tag = level if level in ("ok", "warn", "bad", "info") else "info"
        self.log_text.configure(state="normal")
        self.log_text.insert("end", msg + "\n", (tag,))
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _poll(self):
        try:
            while True:
                self._handle_event(self.events.get_nowait())
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _handle_event(self, ev):
        t = ev.get("type")
        if t == "log":
            self._append_log(ev.get("level", "info"), ev.get("msg", ""))
        elif t == "stage":
            total = max(1, int(ev.get("total", 1)))
            done = int(ev.get("done", 0))
            self.progress.configure(value=min(100.0, done * 100.0 / total))
            self.stage_var.set(f"{ev.get('stage', '')} {ev.get('label', '')}: {done}/{ev.get('total', 0)}")
        elif t == "funnel":
            c = ev.get("counts", {})
            self.funnel_var.set(
                f"候选 {c.get('candidates', 0)} → TCP {c.get('l0', 0)} → 校验 {c.get('l1', 0)}"
                f"（1034×{c.get('blocked_1034', 0)}）→ 测速 {c.get('l3', 0)} → 邻域候选 {c.get('neighbors', 0)}")
        elif t == "row":
            self.live_rows.append(ev["row"])
            self._row_bump += 1
            if self._row_bump % 5 == 0:
                self._refresh_table()
        elif t == "env":
            self._apply_env(ev.get("info") or {})
        elif t == "sni_check":
            self._apply_sni_check(ev)
        elif t == "fatal":
            self._scan_failed(ev.get("msg", "未知错误"))
        elif t == "done":
            self._scan_done(ev.get("result") or {})

    def _start_env_check(self):
        def job():
            try:
                info = check_environment()
            except Exception as e:
                info = {"notes": [type(e).__name__]}
            self.events.put({"type": "env", "info": info})
        threading.Thread(target=job, daemon=True).start()

    def _apply_env(self, info):
        self.env_info = info
        warns = []
        if info.get("proxy_enabled"):
            warns.append(f"系统代理已开启（{info.get('proxy_server', '')}）")
        if info.get("tun_suspected"):
            warns.append(f"默认路由疑似被 TUN/VPN 接管（网关 {info.get('default_gateway', '?')}）")
        if warns:
            self.env_var.set("⚠ " + "；".join(warns) + " —— 测速前请先关闭，否则测的是代理服务器速度")
            self.env_label.configure(bg="#fff3cd", fg="#7a4f01")
        else:
            gw = info.get("default_gateway", "?") if info.get("default_gateway") else "?"
            tip = "（非 Windows 或未能读取路由信息）" if not info.get("default_gateway") and info.get("platform") != "win32" else ""
            self.env_var.set(f"✓ 环境自检：系统代理未开启，默认路由网关 {gw}{tip}")
            self.env_label.configure(bg="#dafbe1", fg="#1a7f37")

    def _check_domain(self):
        if not self.sni_var.get().strip():
            messagebox.showwarning("参数错误", "请先填写 SNI 域名（你的 Worker 节点对外域名）")
            return
        try:
            sni = validate_domain(self.sni_var.get())
        except ScanError as e:
            messagebox.showwarning("域名无效", str(e))
            return
        try:
            if int(self.port_var.get()) > 0:
                port = int(self.port_var.get())
            else:
                port = 443
        except ValueError:
            port = 443
        self.status_var.set("检测域名中…")

        def job():
            try:
                res = check_sni(sni, port=port)
            except Exception as e:
                res = {"ok": False, "err": type(e).__name__}
            self.events.put({"type": "sni_check", "res": res, "sni": sni})
        threading.Thread(target=job, daemon=True).start()

    def _apply_sni_check(self, ev):
        res, sni = ev.get("res") or {}, ev.get("sni", "")
        if res.get("ok"):
            self._append_log("ok", f"域名检测：{sni} → {res.get('ip')}，colo={res.get('colo')}，TLS {res.get('tls_ms')} ms")
            self.status_var.set("域名可用")
        else:
            self._append_log("bad", f"域名检测失败：{sni} → {res.get('ip', '')} {res.get('err', '')}")
            self.status_var.set("域名不可用")
            messagebox.showwarning("域名检测失败", f"{sni} 无法通过真实 TLS/trace 校验：{res.get('err', '?')}\n"
                                                    "本次扫描将失败，请先确认域名已恢复。")

    # ------------------------------------------------------------ 扫描控制
    def _on_start(self):
        if self.worker and self.worker.is_alive():
            return
        if not self.sni_var.get().strip():
            messagebox.showwarning("参数错误", "请先填写 SNI 域名（你的 Worker 节点对外域名）")
            return
        try:
            sni = validate_domain(self.sni_var.get())
        except ScanError as e:
            messagebox.showwarning("参数错误", str(e))
            return
        try:
            port = int(self.port_var.get())
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            messagebox.showwarning("参数错误", "端口必须是 1~65535 的整数")
            return
        try:
            min_mbps = max(0.0, float(self.min_mbps_var.get()))
            prescreen_mbps = max(0.0, float(self.prescreen_var.get()))
        except ValueError:
            messagebox.showwarning("参数错误", "最低带宽 / 预筛下限必须是数字（Mbps）")
            return
        try:
            pick_count = int(self.pick_count_var.get())
            if not (1 <= pick_count <= 20):
                raise ValueError
        except ValueError:
            messagebox.showwarning("参数错误", "主备数必须是 1~20 的整数")
            return
        pool_urls = [u.strip() for u in self.pool_var.get().split(",") if u.strip()]

        env = self.env_info or {}
        if env.get("proxy_enabled") or env.get("tun_suspected"):
            warns = []
            if env.get("proxy_enabled"):
                warns.append(f"系统代理开启（{env.get('proxy_server', '')}）")
            if env.get("tun_suspected"):
                warns.append(f"默认路由疑似走 TUN（网关 {env.get('default_gateway', '?')}）")
            if not messagebox.askyesno("环境提醒",
                                       "检测到：" + "；".join(warns) +
                                       "\n\n此时测出来的可能是代理服务器的速度，不是本机到 CF 边缘的速度。\n仍要开始扫描吗？"):
                return

        self.settings.update({"sni": sni, "port": port, "profile": self.profile_var.get(),
                              "pool_urls": pool_urls, "min_mbps": min_mbps,
                              "prescreen_mbps": prescreen_mbps, "pick_count": pick_count,
                              "policy": self._policy_value()})
        try:
            save_settings(self.settings)
        except OSError:
            pass

        self.result = None
        self.live_rows = []
        self._row_bump = 0
        self._refresh_table()
        self.progress.configure(value=0)
        self.stage_var.set("准备中…")
        self.status_var.set("扫描中…")
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.colo_box.configure(values=["全部"])
        self.f_colo.set("全部")

        self.scanner = Scanner(
            sni=sni, profile=self.profile_var.get(), port=port, pool_urls=pool_urls,
            min_mbps=min_mbps, policy=self._policy_value(), callback=self.events.put,
            prescreen_mbps=prescreen_mbps, pick_count=pick_count)

        def job():
            try:
                self.scanner.run()
            except ScanError as e:
                self.events.put({"type": "fatal", "msg": str(e)})
            except Exception as e:
                self.events.put({"type": "fatal", "msg": f"{type(e).__name__}: {e}"})
        self.worker = threading.Thread(target=job, daemon=True)
        self.worker.start()

    def _on_stop(self):
        if self.scanner and self.worker and self.worker.is_alive():
            self.scanner.cancel()
            self.status_var.set("正在停止（等待当前测速结束）…")
            self.stop_btn.configure(state="disabled")

    def _scan_done(self, result):
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.result = result
        self.live_rows = []
        rows = result.get("rows") or []
        colos = sorted({r.get("colo") for r in rows if r.get("colo")})
        self.colo_box.configure(values=["全部"] + colos)
        self.progress.configure(value=100 if rows else 0)
        self.stage_var.set(f"完成：测速 {len(rows)} 个，推荐 {len(result.get('pick') or [])} 条，耗时 {result.get('elapsed', 0):.0f}s")
        self.status_var.set("已停止（保留结果）" if result.get("cancelled") else "完成")
        self._refresh_table()
        picked = result.get("pick") or []
        if rows and not picked:
            self._append_log("warn", f"没有 IP 达到 {result.get('meta', {}).get('min_mbps')} Mbps，可降低最低带宽或换时段重扫")

    def _scan_failed(self, msg):
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.status_var.set("已中止")
        self._append_log("bad", msg)
        messagebox.showerror("扫描中止", msg)

    # ------------------------------------------------------------ 结果表
    def _sort_by(self, col):
        if col == "idx":
            self._sort_col = None
            self._refresh_table()
            return
        if self._sort_col == col:
            self._sort_desc = not self._sort_desc
        else:
            self._sort_col = col
            self._sort_desc = col not in ("ip", "colo", "city", "grade", "source")
        self._refresh_table()

    def _filtered_rows(self):
        rows = self.result["rows"] if self.result else self.live_rows
        colo, region, grade = self.f_colo.get(), self.f_region.get(), self.f_grade.get()
        q = self.f_query.get().strip().lower()
        pick_keys = set()
        if self.only_pick_var.get():
            pick_keys = {f"{r['ip']}:{r['port']}" for r in ((self.result or {}).get("pick") or [])}
        out = []
        for r in rows:
            if colo != "全部" and r.get("colo") != colo:
                continue
            if region != "全部" and r.get("region") != region:
                continue
            if grade != "全部" and GRADE_RANK.get(r.get("grade"), 9) > GRADE_RANK.get(grade, 0):
                continue
            if self.only_pick_var.get() and f"{r.get('ip')}:{r.get('port')}" not in pick_keys:
                continue
            if q:
                hay = f"{r.get('ip')}:{r.get('port')} {r.get('city', '')} {r.get('tag', '')}".lower()
                if q not in hay:
                    continue
            out.append(r)
        out = rank_rows(out, self._policy_value())
        keyfn = SORT_KEYS.get(self._sort_col) if self._sort_col else None
        if keyfn:
            out.sort(key=keyfn, reverse=bool(self._sort_desc))
        return out

    def _refresh_table(self):
        rows = self._filtered_rows()
        total = len(self.result["rows"]) if self.result else len(self.live_rows)
        self.count_var.set(f"显示 {len(rows)} / 共 {total} 条")
        if hasattr(self, "tree"):
            for c in getattr(self, "_cols", ()):
                text = self._heads.get(c, c)
                if self._sort_col == c:
                    text += " ▼" if self._sort_desc else " ▲"
                self.tree.heading(c, text=text)
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self._row_by_iid = {}
        for i, r in enumerate(rows[:400], 1):
            marks = []
            if r.get("short"):
                marks.append("预筛")
            if r.get("warn_tls"):
                marks.append("⚠TLS慢")
            if r.get("preferred"):
                marks.append("近")
            if r.get("colo_changed_from"):
                marks.append(f"换{r['colo_changed_from']}→{r['colo']}")
            tags = ()
            if r.get("short"):
                tags = ("short",)
            elif r.get("warn_tls"):
                tags = ("warn",)
            elif r.get("grade") in ("S", "A"):
                tags = ("good",)
            iid = f"r{i}"
            self._row_by_iid[iid] = r
            self.tree.insert("", "end", iid=iid, values=(
                i, f"{r.get('ip')}:{r.get('port')}", r.get("colo", ""), r.get("city", ""),
                f"{r.get('tcp_avg_ms', 0):.1f}", f"{r.get('tls_ms', 0):.0f}",
                f"{r.get('down_mbps', 0):.2f}", f"{r.get('score', 0):.1f}",
                r.get("grade", ""), r.get("source", ""), " ".join(marks)), tags=tags)

    # ------------------------------------------------------------ 复制 / 导出
    def _copy(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update()

    def _selected_rows(self):
        return [self._row_by_iid[iid] for iid in self.tree.selection() if iid in self._row_by_iid]

    def _copy_selected(self, ip_only=False):
        rows = self._selected_rows()
        if not rows:
            messagebox.showinfo("复制", "先在表格里选中一行或多行（Ctrl / Shift 可多选）")
            return "break"
        text = "\n".join(r["ip"] if ip_only else format_ipportcolo([r])[0] for r in rows)
        self._copy(text)
        self.status_var.set(f"已复制所选 {len(rows)} 条")
        return "break"

    def _copy_selected_cells(self):
        sel = self.tree.selection()
        if not sel:
            return
        vals = ["\t".join(str(x) for x in self.tree.item(iid, "values")) for iid in sel]
        self._copy("\n".join(vals))

    def _on_right_click(self, event):
        iid = self.tree.identify_row(event.y)
        if iid:
            if iid not in self.tree.selection():
                self.tree.selection_set(iid)
            self._ctx_menu.tk_popup(event.x_root, event.y_root)

    def _copy_threshold(self):
        min_mbps = self._min_mbps_from_var()
        rows = [r for r in self._filtered_rows() if (r.get("down_mbps") or 0.0) >= min_mbps]
        if not rows:
            messagebox.showinfo("复制", f"当前筛选下没有 ≥ {min_mbps} Mbps 的条目")
            return
        lines = format_ipportcolo(rows)
        self._copy("\n".join(lines))
        messagebox.showinfo("已复制", f"已复制 {len(lines)} 条达标清单（≥{min_mbps} Mbps，ip:port#colo）")

    def _copy_current(self):
        rows = self._filtered_rows()
        if not rows:
            messagebox.showinfo("复制", "当前列表为空")
            return
        lines = format_ipportcolo(rows)
        self._copy("\n".join(lines))
        messagebox.showinfo("已复制", f"已复制 {len(lines)} 条到剪贴板（ip:port#colo）")

    def _copy_pick(self):
        picked = (self.result or {}).get("pick") or []
        if not picked:
            messagebox.showinfo("主备清单", "还没有主备推荐（未扫描或没有 IP 达到最低带宽）")
            return
        lines = format_ipportcolo(picked)
        self._copy("\n".join(lines))
        roles = " / ".join(f"{r['role']} {r['ip']}:{r['port']}#{r['colo']}" for r in picked)
        messagebox.showinfo("已复制主备清单", f"已复制 {len(lines)} 条：\n{roles}")

    def _export(self):
        if not self.result or not self.result.get("rows"):
            messagebox.showinfo("导出", "还没有可导出的结果，先跑一次扫描")
            return
        rows = rank_rows(self.result["rows"], self._policy_value())
        min_mbps = self._min_mbps_from_var()
        pick_count = self._pick_count_from_var()
        picked = pick_recommendations(rows, count=pick_count, policy=self._policy_value(),
                                      min_mbps=min_mbps)
        meta = dict(self.result.get("meta") or {})
        meta.update({"policy": self._policy_value(), "min_mbps": min_mbps,
                     "pick_count": pick_count, "prescreen_mbps": self._prescreen_from_var(),
                     "generated": self.result.get("meta", {}).get("generated")})
        try:
            files = write_reports(meta, rows, picked, DEFAULT_REPORT_DIR)
        except Exception as e:
            messagebox.showerror("导出失败", f"{type(e).__name__}: {e}")
            return
        self.result["pick"] = picked
        self.result["files"] = files
        self.result["meta"] = meta
        self._refresh_table()
        shown = [files.get(k, "") for k in ("all", "recommended", "clash", "summary", "snapshot") if files.get(k)]
        messagebox.showinfo("导出完成", "已写入：\n" + "\n".join(shown) +
                            f"\n\n主备清单 {len(picked)} 条（策略：{self.policy_var.get()}，"
                            f"下限 {min_mbps} Mbps，主备数 {pick_count}）")

    def _min_mbps_from_var(self):
        try:
            return max(0.0, float(self.min_mbps_var.get()))
        except ValueError:
            return 8.0

    def _prescreen_from_var(self):
        try:
            return max(0.0, float(self.prescreen_var.get()))
        except ValueError:
            return 1.2

    def _pick_count_from_var(self):
        try:
            return max(1, min(20, int(self.pick_count_var.get())))
        except ValueError:
            return 5

    def _open_dir(self):
        d = Path(DEFAULT_REPORT_DIR)
        if not d.exists():
            messagebox.showinfo("结果目录", f"尚无结果目录：{d}\n先跑一次扫描。")
            return
        try:
            os.startfile(str(d))  # noqa: S606
        except Exception as e:
            messagebox.showwarning("打开失败", f"{d}\n{e}")

    def _on_close(self):
        if self.worker and self.worker.is_alive():
            if not messagebox.askyesno("退出", "扫描仍在进行，确定退出吗？已测结果可能不会保存。"):
                return
            if self.scanner:
                self.scanner.cancel()
        self.root.destroy()


def main():
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
