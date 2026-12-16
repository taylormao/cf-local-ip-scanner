# cf-local-ip-scanner

> 在**你实际使用的那台电脑 / 那条宽带**上，实测 Cloudflare 边缘与第三方反代 IP 的可用性与吞吐，输出可直接粘贴订阅后台的 `ip:port#colo` 清单和「主用 + 备用」推荐。

零第三方依赖 · Python 标准库 · Windows 原生 tkinter 窗口 + CLI

---

## 这个工具解决什么问题

给 Cloudflare Workers 节点（VLESS / WS / XHTTP 等）挑入口 IP 时，常见的做法是从公开列表里随便挑一个「看起来快」的 IP。但：

- **Anycast 没有全局最优 IP**：同一个 IP 在不同运营商、不同地区表现完全不同，必须在你的实际网络里实测；
- **低延迟 ≠ 高带宽**：实测中大量 `HKG 90ms` 的 IP 下载只有 `0.5 Mbps`；
- **通用测速器的盲区**：拿 `speed.cloudflare.com` 当 SNI 测出的「冠军 IP」，换成你自己的域名可能直接返回 `403 / error 1034 (Edge IP Restricted)`，根本不能用；
- **并发测速会互抢带宽**：同时测十几个 IP 的下载速度，每个都只能分到总带宽的零头，结果全被误杀；
- **「能通」的 IP 可能很快失效**：需要历史库、观察名单和定期复测。

本工具按「**真实本机 → 真实 SNI → 真实吞吐**」的顺序筛选，并把这套流程做成可以每天点一下的桌面程序。

## 特性

- **本机真实测量**：在你运行客户端的同一台电脑上发起探测，结果直接反映你这条线路的真实体验
- **真实域名校验**：L1 TLS 握手与 L2 `/cdn-cgi/trace` 都使用你指定的节点域名做 SNI/Host，显式剔除 error 1034 受限 IP
- **四层漏斗**：TCP 握手 → TLS/真实 SNI → trace 读落地机房 `colo` → 串行两段式下载测速（预筛 + 满时长）
- **多源候选池**：CF 官方段按 /24 采样、多源反代池（默认 3 个 URL，可自定义）、历史高分、观察名单、同 /24 邻域扩散
- **来源配额 + 机房轮转**：L1 校验名额给官方段保底 50%；L3 测速名额按「官方段 / 反代池」配额分配，避免高延迟但稳定的官方 IP 被低延迟弱 IP 挤掉
- **观察名单（watch）**：通过真实校验但没轮到测速的 IP 会入库，下一轮优先测；7 天未复验自动清理，48 小时未复验降权
- **历史库 + 快照**：`data/local_scan_history.json` 记录每个 `ip:port` 的历次成绩、稳定性与机房变化；每轮另存一份带时间戳的快照
- **原生桌面窗口**：实时漏斗进度、日志面板、可排序/筛选/多选复制的表格、一键复制达标清单与主备清单
- **只读环境自检**：启动时提示系统代理是否开启、默认路由是否疑似被 TUN 接管；程序**不会**修改你的系统设置
- **完整日志**：每轮写入 `logs/scan-YYYYMMDD-HHMMSS.log`，失败时也有 `[bad]` 行可查

## 快速开始

### 1. 环境要求

- Python **3.10+**（仅使用标准库，无需 `pip install`）
- 图形界面需要 `tkinter`（Windows 官方安装包自带；`scoop install python` 自带；Debian/Ubuntu 需 `sudo apt install python3-tk`）
- 仅支持 IPv4 候选

### 2. 启动方式

**Windows（双击）**：运行仓库里的 `优选IP扫描器.bat`（自动寻找 `pythonw.exe` 并启动窗口）。

**命令行启动窗口**：

```bash
python local_scan_gui.py        # Windows 也可双击 local_scan_gui.pyw
```

**纯命令行（CLI）**：

```bash
# 快速档（约 2~3 分钟），首次必须用 --sni 指定你的节点域名
python local_scan.py --profile quick --sni your-node.example.com

# 深度档（10~20 分钟，晚高峰推荐）
python local_scan.py --profile deep --sni your-node.example.com --pick-count 6
```

> 首次在窗口里填写你的 **SNI 域名**（例如你的 Worker 自定义域）后会被记住；也可设置环境变量
> `CF_SCANNER_SNI`、`CF_SCANNER_BACKUP_SNI` 作为默认值 / 下拉候选项。

### 3. 扫描前请确认

- **关闭系统代理、关闭代理软件的 TUN / 虚拟网卡**：否则测到的是代理服务器的速度，不是本机到 CF 边缘的速度。程序会在顶部横幅提示，但不会自动改动系统设置。
- 尽量在**晚高峰（20:00–23:00）**实测；凌晨的漂亮数据不代表实际使用体验。
- 想清楚你要给哪个节点选入口：填写的 SNI 必须是该节点对外暴露的域名。

## 界面与输出

窗口包含：扫描配置（SNI / 端口 / 档位 / 反代池 URL / 最低带宽 / 预筛下限 / 策略 / 主备条数）、环境自检横幅、进度条与漏斗计数、运行日志、可筛选排序的结果表。

扫描完成后在 `report/local/` 生成：

| 文件 | 内容 |
|---|---|
| `all-ipportcolo.txt` | 本轮所有测速过的 IP，格式 `ip:port#colo`，按综合评分排序 |
| `recommended.txt` | 「主用 + 备用」有序清单（同机房 ≤2、同 /24 ≤2、满足最低带宽） |
| `clash-ips.txt` | 推荐项的纯 IP 列表 |
| `summary.md` | 汇总报告：候选漏斗、等级/大区分布、主备表、Top 20、机房变化、TLS 异常项 |
| `snapshots/YYYYMMDD-HHMMSS/` | 带时间戳的完整快照（保留最近 15 份） |

运行数据位于 `data/`（历史库、观察名单、设置）和 `logs/`（每轮日志，保留最近 100 份）。这些目录已写入 `.gitignore`。

### 输出格式

```txt
104.17.213.125:443#HKG
8.148.151.180:8443#SJC
129.150.49.34:443#SIN
```

`ip:port#colo` 可直接粘贴到支持该格式的订阅后台 / 客户端（如 edgetunnel 的 `ADD` 变量），端口不限于 443。

### 等级与标记

| 等级 | 判定 |
|---|---|
| S | 下载 ≥ 30 Mbps 且 TCP 平均延迟 ≤ 100 ms |
| A | 下载 ≥ 15 Mbps 且 TCP 平均延迟 ≤ 200 ms |
| B | 下载 ≥ 5 Mbps |
| C | 其它 |

- `⚠TLS慢`：TLS 握手耗时 ≥ 800 ms 且明显高于 TCP 延迟，首次连接可能卡顿
- `预筛`：L3 预筛（2 秒）低于预筛下限（默认 1.2 Mbps）被提前淘汰，灰色显示
- `近`：落在中国香港、澳门、台北、东京、大阪、首尔、新加坡等近大陆低延迟带机房
- `换XX→YY`：与本机历史库相比，该 IP 这次落地的机房发生了变化

## 工作原理（简版）

```
候选 IP
 ├─ 历史高分（data/local_scan_history.json）
 ├─ 观察名单（data/local_scan_watch.json）
 ├─ Cloudflare 官方段按 /24 采样 + 同 /24 邻域扩散
 └─ 多源反代池（zip.cm.edu.kg/all.txt、ipdb bestproxy、ipdb bestcf，可自定义）
        │
        ▼
 L0  TCP 握手（并发，延迟/抖动/丢包）           → 淘汰：不通
        ▼
 L1  TLS 握手（SNI = 你的真实节点域名）          → 淘汰：被 RST / 超时
        ▼
 L2  GET /cdn-cgi/trace 读 colo                 → 淘汰：error 1034 / 非 CF 边缘
        ▼
 L3  串行两段式下载测速（speed.cloudflare.com）  → 预筛 2s → 存活者测满 5~8s
        ▼
 配额 + 机房轮转 + 邻域扩散 → 评分/分级 → 历史库/报表/快照
```

详细设计（候选策略、配额、评分公式、数据文件结构、线程与取消模型）见 [`docs/DESIGN.md`](docs/DESIGN.md)；实测数据与三轮对比见 [`docs/RESULTS.md`](docs/RESULTS.md)。

## 配置说明

| 参数 | 快速档 `quick` | 标准档 `standard` | 深度档 `deep` |
|---|---|---|---|
| 官方段采样（15 段 × 每段个数） | 10/段（共 150） | 55/段（共 825） | 140/段（共 2100） |
| 反代池抽样上限 | 1500 | 3000 | 9000（全量） |
| L0 TCP 轮数 / 超时 | 3 / 1.0 s | 3 / 1.2 s | 4 / 1.5 s |
| L1 校验名额 / 官方保底 | 120 / 50% | 220 / 50% | 420 / 50% |
| L3 名额（官方 / 池） | 14 / 10 | 26 / 19 | 45 / 35 |
| 预筛 / 满时长测速 | 2 s / 5 s | 2 s / 6 s | 2 s / 8 s |
| 邻域扩散轮数 / 每轮 L3 | 0 | 1 / 12 | 2 / 30 |

常用 CLI 参数：`--profile`、`--sni`、`--port`、`--min-mbps`、`--prescreen-min`、`--pick-count`、`--policy balanced|latency|bandwidth`、`--pool-url`（可多次）、`--no-pool`、`--log-dir`、`--watch-ttl-days`、`--store`、`--report-dir`。

### 反代池 URL

`反代池 URL` 字段（或 `--pool-url`）接受逗号分隔的多个 URL；每个 URL 返回纯文本，每行支持三种格式：

```
1.2.3.4              # 纯 IP，默认 443
1.2.3.4:8443         # 指定端口
1.2.3.4:2053#HK      # 带国家/机房标签（仅作展示，不参与判断）
```

默认的 3 个源：

- `https://zip.cm.edu.kg/all.txt` —— CM 的 CF 中转 IP 列表（每日更新，数千条）
- `https://ipdb.api.030101.xyz/?type=bestproxy&country=true`
- `https://ipdb.api.030101.xyz/?type=bestcf&country=true`

这些是社区/第三方维护的公开列表，条目随时可能失效或被移除；程序每轮都会重新抓取并实测，某个源失败只告警不中断。你也可以换成自己的列表，或留空只用官方段。

## 运行测试

```bash
python -m unittest test_local_scan test_local_scan_store test_local_scan_flow
# Ran 27 tests ... OK
```

测试全部离线运行（通过注入假的 `tcp/tls/speed` 探测函数），覆盖解析、池抽样、L1/L3 配额、预筛淘汰、观察名单 TTL 与跨轮复用、评分、报表与快照、取消、致命错误等。真实网络的端到端结果见 [`docs/RESULTS.md`](docs/RESULTS.md)。

## 仓库结构

```
cf-local-ip-scanner/
├─ local_scan.py           # 扫描引擎：候选/探测/配速/历史库/报表/CLI
├─ local_scan_gui.py       # tkinter 窗口
├─ local_scan_gui.pyw      # 双击入口（Windows）
├─ 优选IP扫描器.bat        # Windows 启动脚本
├─ cf_node_test.py         # 底层探测函数（tcp_probe / tls_probe / speed_probe）
├─ cfip.py                 # 评分、分级、COLO 映射与官方网段常量
├─ test_local_scan*.py     # 离线单元测试（27 项）
├─ docs/
│  ├─ DESIGN.md            # 设计细节
│  ├─ RESULTS.md           # 实测数据
│  └─ CHANGELOG.md         # 版本记录
└─ LICENSE                 # MIT
```

## 注意事项与免责声明

- 本项目仅用于**你自己的节点、自己的网络**做连通性与性能评测；它本身不提供任何代理、翻墙或绕过网络限制的功能。
- 第三方反代池中的 IP 属于**他人的服务器**（常见于各类 VPS 上的端口转发服务）：TLS 内容虽然加密，但对方仍能看到你连接的 SNI、流量大小与时间，也可能随时中断或变更行为。请自行评估隐私与合规风险，不要将其用于敏感账号或生产环境。
- 请遵守你所在地区的法律法规以及 Cloudflare、各托管商的服务条款；使用 Cloudflare Workers 搭建代理类服务可能违反其条款并导致账号受限，与本工具无关。
- 优选结果具有强时效性（通常 3–7 天），必须结合自己的网络、时段复测；不同运营商/地区的结果不可直接照搬。
- 本项目按「现状」提供，不对因使用本工具造成的任何损失或账号问题负责。

## License

[MIT](LICENSE)
