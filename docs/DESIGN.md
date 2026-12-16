# 设计说明（DESIGN）

## 1. 目标与边界

- **目标**：在运行客户端的同一台电脑上，测量本机网络到 Cloudflare 边缘（含第三方反代入口）的真实可用性与吞吐，输出 `ip:port#colo` 清单与「主用 + 备用」推荐。
- **输入**：节点 SNI 域名（必填）、端口（默认 443）、档位、反代池 URL 列表、最低带宽、预筛下限、策略、主备条数。
- **输出**：控制台/窗口结果、`report/local/*.txt|md`、时间戳快照、历史库、观察名单、日志。
- **不做**：不生成 Clash/订阅配置、不做端到端隧道测速、不开关系统代理、不安装服务、不使用 IPv6 候选。

## 2. 候选 IP 来源

| 来源 `source` | 说明 |
|---|---|
| `history` | 历史库中按 `best.score` 排序的前 N 个（快速 60 / 标准 80 / 深度 120） |
| `watch` | 观察名单中按新鲜度 + 延迟排序的前 N 个（快速 25 / 标准 50 / 深度 100） |
| `official` | Cloudflare 官方 IPv4 段（`https://www.cloudflare.com/ips-v4`，失败用内置 15 段兜底），按 /24 采样（快速 10/段、标准 55/段、深度 140/段） |
| `pool` | 多源反代池：默认 `zip.cm.edu.kg/all.txt` + `ipdb bestproxy` + `ipdb bestcf`；支持自定义 URL 列表 |
| `neighbors` | 仅对来源大类 `origin=official` 的胜出者做同 /24 扩散（标准 1 轮、深度 2 轮，span=6） |

说明：
- 每个候选带 `origin`（`official` = CF 自有网段，`pool` = 第三方反代池），用于后续配额与邻域判断。
- 去重键为 `ip:port`；同一 IP 不同端口视为不同候选。
- 反代池抽样：单源内按端口分层（443 占约 60%，其余 40%）；多源时先把一半名额均分到各源（防小源被大源淹没），剩余名额再按端口分层补足。
- 观察名单 `data/local_scan_watch.json`：通过 L1/L2 即记录；`ttl_days=7` 清理长期未复验条目；候选排序时 48 小时内验证过的优先，更老的降权；列表上限 2500（按 `tcp_avg + 0.3*tls` 保留最优）。

## 3. 四层漏斗

| 阶段 | 做法 | 淘汰条件 |
|---|---|---|
| L0 | TCP 握手，每 IP 3~4 次，并发 200，超时 1.0~1.5 s；连续失败 2 次提前退出 | 全部失败 |
| L1 | TLS 握手，SNI = 用户域名，并发 40~48，超时 4 s | 失败 / 超时 / 被重置 |
| L2 | `GET /cdn-cgi/trace`（Host = SNI），解析 `colo` | 无 `colo=`；`error code 1034` 单独计数剔除 |
| L3 | `speed.cloudflare.com` 两段式下载测速：**串行**，同一时间只测 1 个 IP；先预筛 2 s，低于预筛下限（默认 1.2 Mbps）淘汰；存活者再测满 5/6/8 s（4 线程，单 IP 内并发），按实际经过时间计算 Mbps | 预筛低于下限；测速异常记 0 |

**为什么两段式 L3 + 串行**：
- 家用宽带下行有限，同时测多个 IP 会互抢带宽，导致全部被低估（实测旧工具 16 并发下载时所有 IP 都低于 8 Mbps，结果为空）。
- 串行下每个 IP 成本高（5~8 s），预筛用 2 s 淘汰明显的慢 IP，把时间留给潜在高分项。

**为什么必须真实 SNI**：用 `speed.cloudflare.com` 当 SNI 测出的快 IP，换到自己的域名后可能返回 1034 受限页；L1/L2 必须用节点真实域名。

## 4. 名额分配（两层配额）

### L1 校验名额 `_select_l1_targets`
- `l1_official_ratio = 0.5`：L1 名额的 50% 保底留给 `origin=official`，其余按延迟给其它来源；官方不足让位，其它不足由官方补满。
- 背景：纯按延迟排序时，低延迟的池 IP 会占满 L1，导致官方段几乎没有机会进入 L3。

### L3 测速名额 `_select_l3_targets`
| 档位 | 总名额 | 官方段 | 反代池 | 池补位上限 `ceil(池配额×1.2)` |
|---|---:|---:|---:|---:|
| 快速 | 24 | 14 | 10 | 12 |
| 标准 | 45 | 26 | 19 | 23 |
| 深度 | 80 | 45 | 35 | 42 |

流程：
1. 池、官方各自按配额取候选（桶内**机房轮转**：先按 `colo` 分组、组内历史/观察来源优先、其余按 `tcp_avg + 0.3*tls`，然后各机房轮流取）。
2. 若仍有剩余名额：**先补官方段的剩余候选**。
3. 仍有剩余：才允许池补位，且池总数不超过 `ceil(池配额 × 1.2)`；两桶都耗尽时返回少于名额（宁缺毋滥）。
4. 邻域轮次：`neighbor_l3` 个名额（标准 12、深度 30）全部给官方段来源的邻居。

依据见 [`RESULTS.md`](RESULTS.md)：晚高峰官方段（尤其邻域）达标率显著高于反代池新样本，而池的少数赢家多来自历史/观察名单。

## 5. 评分与推荐

```
eff_lat = tcp_avg_ms + 0.25 * tls_ms
score = min(down_mbps / 50, 1.2) * 70
      + max(0, 1 - eff_lat / 500) * 15
      + max(0, 1 - tcp_jitter_ms / 100) * 10
      + max(0, 1 - loss_pct / 100) * 5
```

- 等级：`S`（下载 ≥30 Mbps 且 TCP ≤100 ms）、`A`（≥15 Mbps 且 ≤200 ms）、`B`（≥5 Mbps）、`C`（其它）。
- `warn_tls`：`tls_ms ≥ 800` 且 `tls_ms ≥ max(600, 2.5 × tcp_avg_ms)`，界面与报告标 `⚠TLS慢`。
- 推荐 `pick_recommendations`：过滤 `down_mbps ≥ min_mbps`，按策略（`balanced` 综合分 / `latency` 延迟 / `bandwidth` 带宽）排序；约束同机房 ≤2、同 `/24` ≤2；第 1 条为主用，其余备用，默认共 5 条（可调 1–20）。

## 6. 数据文件

运行期生成（均在 `.gitignore` 中）：

- `data/local_scan_settings.json`：GUI 设置（SNI、端口、档位、池 URL、阈值、策略、主备数）
- `data/local_scan_history.json`：历史库，键 `ip:port`

```jsonc
{
  "updated": "2026-12-16T22:19:44+08:00",
  "sni": "your-node.example.com",
  "ips": {
    "104.17.213.128:443": {
      "ip": "104.17.213.128", "port": 443,
      "source": "neighbors", "origin": "official", "tag": "",
      "colo": "HKG", "city": "中国香港", "region": "亚太",
      "cf_range": "104.16.0.0/13", "preferred": true, "grade": "A",
      "last": { "tcp_avg_ms": 78.6, "tls_ms": 430.0, "down_mbps": 15.87, "score": 52.3 },
      "best": { "...": "历史最高分记录" },
      "runs": 2, "first_seen": "...", "last_seen": "...",
      "stability": 0.97,
      "history": [ { "ts": "...", "score": 52.3, "down_mbps": 15.87, "colo": "HKG" } ],
      "colo_changes": [ { "ts": "...", "from": "SJC", "to": "HKG" } ]
    }
  }
}
```

- `data/local_scan_watch.json`：观察名单 `entries[ip:port]`，记录延迟/TLS/colo/last_seen/seen 与 `ttl_days`。
- `logs/scan-YYYYMMDD-HHMMSS.log`：每轮日志（保留最近 100 份）。
- `report/local/`：`all-ipportcolo.txt`、`recommended.txt`、`clash-ips.txt`、`summary.md`、`snapshots/`（最近 15 份）。
- 写入历史库/观察名单/设置均使用临时文件 + `os.replace` 原子替换；历史库覆盖前自动备份 `local_scan_history.backup.json`。

## 7. 环境自检（只读）

- `check_environment()`：读取 `HKCU\...\Internet Settings` 的 `ProxyEnable/ProxyServer`；解析 `route print -4` 默认路由，若网关/接口地址落在 `198.18.0.0/15` 或网关为 `0.0.0.0` 则标记 `tun_suspected`。**不修改任何系统设置**。
- GUI 启动时后台检查并在顶部横幅显示；若检测到代理/TUN，开始扫描前弹确认，测速数据可能无效仍由用户决定。
- 「检测域名」按钮：解析域名并真实执行一次 `tls_probe`，显示解析 IP、colo、TLS 耗时。

## 8. 线程 / 取消 / 事件模型

- 所有网络探测在后台线程执行；GUI 通过 `queue.Queue` 接收事件：`start / log / stage / funnel / row / done / fatal`。
- 批量阶段（L0、L1）有界并发：按 `workers × 2` 分批提交 `ThreadPoolExecutor`，每完成一个回调一次进度，检查 `cancel_event`。
- 串行 L3 每完成一个 IP 发出 `row` 事件并更新 `funnel` 计数；`cancel()` 设置事件，当前 IP 的测速（≤ 8 s）结束后停止，已测行仍入库并出报表。
- 致命错误（域名解析失败、无候选、L0 全挂、L1 全挂）先写日志 `[bad]` 再抛出 `ScanError`；GUI 弹窗提示。

## 9. 已知限制与后续方向

- 仅 IPv4 候选；未做 IPv6 探测。
- L3 带宽测的是本机经该入口到 `speed.cloudflare.com` 的吞吐，不等同于经 Worker 回源后的端到端吞吐（Worker 执行与回源路径可能成为额外瓶颈）。
- 观察名单、历史库会随多用逐渐增大，长期未复验项依赖 TTL 清理。
- GUI 暂无独立的历史/稳定性页签（历史库数据完整，可在 `summary.md` 与 JSON 中查看）。
- 没有夜间自动定时任务（仅手动；可用系统任务计划自行调度 CLI）。
- 配额/阈值来自实测经验，后续可根据不同地区/运营商数据继续调整。
