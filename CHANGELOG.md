# Changelog

All notable changes to `open-cisco-zta` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased] — 2026-12-15

### Fixed

#### 407 全线失败的根因：两个缺陷叠加

**症状**：数据面所有 CONNECT 持续返回 `407 Proxy Authentication Required`，
累计 1249 次，无一成功。`reauth` 每次报告成功、换出新 token，但下一次 CONNECT
仍然是 407。最后一次成功连接停在 `2026-12-14 13:40:57`。

**关键观测**：按日志中的 `sha256:` token 指纹聚合，7 个不同的 token
**全部为 0 次成功**。这排除了「token 过期」——每个 token 都是从第一秒就被拒。

**缺陷一：旧的 `AUTHCODE_SSO_JWT` 被反复兑换**（commit `5c9afbc`，patch `0115`）

`src/control/cdp.rs` 的 `read_cookie_from_target` 通过
`Network.getAllCookies` 读取 cookie，判定条件只有「payload 含有
`authorization_code` 字段」。而：

- 浏览器 profile 目录是**持久**的（`%LOCALAPPDATA%\open-cisco-zta\browser`）
- `AUTHCODE_SSO_JWT` 是 **session cookie**（`expires_utc=0`），浏览器不关就一直存在

于是浏览器一启动，上一次 re-auth 留下的旧 code 立刻被取走并送去交换。
`authorization_code` 是一次性的，已消费的 code 无法建立新的认证会话，
token 端点只能把它绑回旧会话——`time-of-authn` 因此被钉死在
`2026-12-13 21:14:03`。

时序证据：修复前从弹出浏览器到 exchange 仅 **3 秒**；修复后为 **88 秒**，
且日志明确输出
`re-auth: ignoring the AUTHCODE_SSO_JWT left over from the previous login`。

修复方式：浏览器启动后先读一次 cookie 现值，作为 `skip` 种子传入
`wait_for_cookie`，轮询时只接受与之**完整值严格不等**的新值。
使用严格相等而非前缀匹配，避免真正的重新登录被永久忽略。

```rust
let stale = session.current_cookie_value(cdp::DEFAULT_COOKIE).await;
let captured = session
    .wait_for_cookie(cdp::DEFAULT_COOKIE, stale.as_deref(), timeout)
    .await;
```

**缺陷二：token 缓存不跨进程失效**（commit `03a03a8`，patch `0116`）

`src/dataplane/token_cache.rs` 的缓存是进程级
`static CACHE: OnceLock<RwLock<Store>>`，仅在 `main.rs` 启动时 `init` 一次。

`reauth` 是**独立进程**：它成功 exchange、`put` 写盘，但常驻服务进程内存中
仍是旧条目。旧条目的 `expires_at` 来自 `expires_in=525600`（一年），
永远命中——于是出现「磁盘上是新 token、服务用的是旧 token」的分裂状态。

修复方式：新增 `token_cache::reload_from_disk()`，并在既有的 auth-watch
循环中监测 `proxy_auth_token` 的 mtime；一旦变化，同时重载 token 缓存与
proxy token，无需重启服务。

**结果**

```
BEFORE: time-of-authn 12-13 21:14:03   iat 12-15 12:55:30   gap 39.7h   → 全 407
AFTER : time-of-authn 12-15 15:44:41   iat 12-15 15:45:50   gap 69s     → 200 OK
```

```
2026-12-15T07:58:03Z  CONNECT 10.51.114.12:25000  ->  200 OK
2026-12-15T07:58:04Z  CONNECT 10.51.114.12:25000  ->  200 OK
```

这是 `2026-12-14 13:40:57` 以来的首次成功连接。

### Added

- `BrowserSession::current_cookie_value()`（`src/control/cdp.rs`）：
  读取 profile 中 cookie 的当前值，供 `wait_for_cookie` 作为跳过种子。
- `token_cache::reload_from_disk()`（`src/dataplane/token_cache.rs`）：
  重新读取磁盘缓存并替换进程内副本，打通跨进程的 token 同步。
- 回归测试 × 2：
  - `a_stale_cookie_is_matched_by_its_whole_value`
  - `reload_picks_up_a_token_written_by_another_process`

### Changed

- `wait_for_cookie` 与 `read_cookie_from_target` 增加 `skip` 参数；
  `read_cookie_from_target` 额外接收 `stale_seen` 用于一次性告警，
  避免每秒轮询刷屏。

### Verified

| 项目 | 结果 |
|---|---|
| `cargo test` | **207 + 17 全部通过，零失败** |
| `patches/windows/replay.sh v0.2.4` | `applied: 115, failed: [], tree: identical (115 files)` |

---

## Lessons Learned（方法论）

这次排查走了一段弯路，值得记录。

### 1. 「服务端行为」是一个懒惰的结论

最初的判断是「`time-of-authn` 冻结属于服务端 re-auth policy，需要运维介入」。
这个结论是错的，而且错得很典型：它把一个**可验证的本地缺陷**包装成了
**无法验证的外部依赖**。

转折点是一个简单的提问——**「它什么时候还是好的？」**

按小时统计状态码后，答案立刻浮现：

| 时段 | 200 | 407 |
|---|---:|---:|
| 12-14 08–12 时 | **611** | **0** |
| 12-14 13 时起 | 29 → 0 | 281 → 持续 |

拐点精确到秒：`13:40:56.702` 最后一次 200，`13:40:57.539` 第一次 407。
范围就此从「服务端」收缩回「我们自己 12-14 那次改动」。

> 在把问题归因于外部之前，先确认它曾经是否正常。一个「曾经正常」的时段
> 能把搜索空间缩小一个数量级。

### 2. 状态类缺陷要先问「谁在缓存它」

token 缓存不跨进程失效这类问题，**在单进程测试里永远测不出来**。
两个进程各自持有正确的状态，各自都认为自己是对的。

排查时应当列出所有持有状态的位置：内存缓存、磁盘文件、另一个进程的内存、
内核缓冲。只要有两个副本，就必须有一个明确的同步机制。

### 3. 指纹聚合能把「某个」变成「所有」

`sha256:` 前缀聚合是一个廉价而高效的手段。它一眼把
「也许是某个 token 有问题」变成「7 个 token 全部 0 次成功」，
从而直接排除「部分 token 过期」「偶发失败」等假设，锁定系统性问题。

日志里任何形如 `len=N, <prefix>, sha256:<hash>` 的凭证摘要，
都值得按 hash 做一次分组统计。

### 4. 区分「新不新」与「相对于什么新」

`time-of-authn` 一开始被误判为「无关变量」，因为同一个值既对应过
611 次成功、也对应过 1249 次失败。

真正的判据不是它的绝对值，而是它**与 `iat` 的距离**：

| token | `time-of-authn` | `iat` | gap | 结果 |
|---|---|---|---:|---|
| 正常 | 14:57:09 | 14:58:10 | **61s** | 200 |
| 异常 | 12-13 21:14:03 | 12-15 12:55:30 | 39.7h | 407 |

单看一个字段「有没有变化」往往不够；要看它**相对谁**变化。

---

## 相关文档

- `work/20261215-connect-header-compare/TOKEN-ALL-REJECTED.md` — 完整证据链
- `work/20261215-connect-header-compare/FLOWLOG-VERDICT.md` — 官方客户端 407 行为分析
- `work/20261215-connect-header-compare/IT-ACTION-LIST.md` — 需 IT 配合的授权清单

## 已知遗留

- `acsfwa-dev.intra.excelcom.co.id:443` 仍返回 `403`（`alert_code` 由 1013 变为 1014，
  `verdict_cache_interval` 由 30s 变为 300s）。这是账号缺少应用授权，
  与本次 407 修复无关，已列入 IT 清单。
