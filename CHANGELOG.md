# Changelog

All notable changes to `open-cisco-zta` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.2.7] - 2026-12-24

自 `0.2.6` 以来的稳定版，覆盖 25 个提交：数据面改为纯 socket 代理，macOS 原生注册与设备标识对齐官方客户端，并补齐身份续期与注册防护。

### Added

- 数据面改为纯 loopback socket 代理，同时接受 SOCKS5 与 HTTP CONNECT，移除 TUN 与系统路由；Fake-IP 地址反查回企业 FQDN，并加入握手超时与头部大小上限。
- macOS 发布 tarball、LaunchAgent 模板（`launchd/com.open-cisco-zta.agent.plist`）和基于 CDP 的浏览器 SSO 重认证；网络接口变化改由 `scutil --nwi` 监测。
- 自注册 PEM 身份可用证书密钥签发续期 JWT，CNG 与 PEM 双路径共用；安装续期身份时带时间戳备份并刷新 enrollment 元数据。

### Changed

- macOS Acidex 载荷改用官方 `5.1.20.333` 客户端词汇（`client.platform=mac-arm` 或 `mac-intel`、`os.name=Mac OS X`、`os.arch=arm64`、`os.platform=darwin`、`client.version=5.1.20.7023`、OS 版本统一为 `major.minor.patch`），主机名改用 POSIX `gethostname()`；`client_generated_id` 与 `client.global_udid` 改为 `uppercase_hex(SHA1(IOPlatformUUID))`，`system.udid` 保留原始硬件 UUID。默认 `--os-profile macos`，`--os-profile windows` 仅作诊断伪装。
- 低层实验性子命令（`dev-reg`、`dha-init`、`acme` 等）从 `--help` 隐藏，仍可按名调用；文档新增 "Experimental / debug subcommands" 小节。
- DPoP 签名器改用 `DpopBackend` 枚举区分本地密钥与 Windows CNG 外部签名，消除 CNG 路径的占位密钥。

### Fixed

- `certMatchPolicy` DN 规则与 `trusted_cert_pins` 现覆盖 OpenSSL/PEM 与 ConfigSync 等全部 TLS 后端，不再只作用于 rustls 路径。
- 已有身份状态时重新注册必须显式加 `--force-reregister`，避免重复生成孤儿设备记录引发 `ACME rejectedIdentifier`；下一步提示改为打印实际 `-c` 目录。
- macOS Keychain 身份在 PEM 续期后同步更新，且加载 Keychain 身份时不再用 PEM 私钥覆盖，避免叶证书与私钥错配。
- 会话保活轮换 CONNECT 目标并加入可达回退；只记录真正完成的 enrollment；ACME 问题码可正常报出且不再打印响应体。

### Verification

`cargo test --locked`：lib 233 passed / 1 ignored，bin 21 passed。`./patches/windows/replay.sh v0.2.4`：applied 144 / failed: [] / tree: identical (118 files)。

---

## [0.2.6] — 2026-12-15

只有测试改动，没有产品代码变更，二进制行为与 `0.2.5` 一致。

### Fixed

#### `cargo test` 是 flaky 的

**症状**：连续跑三次，三次结果不同——第一次
`round_trips_a_token` 和 `dha_http_initialization_response_enters_the_staged_flow`
失败，第二次换成 `invalidating_spares_a_wildcard_holding_a_different_token`，
第三次全绿。

**根因**：`token_cache` 的 `CACHE` 是进程级 `OnceLock<RwLock<Store>>`，
而 `init` / `reload_from_disk` 用 `*w = live` **整体替换**它。这在生产环境是
正确的（只有一个 `BASE_DIR`），但 `cargo test` 下 13 个用例并行跑 13 个不同
临时目录，一个用例的 reload 会把另一个用例正在断言的条目清空。

模块原本就知道缓存是全局的——`round_trips_a_token` 的注释写着
"tests must not assume it starts empty"——但唯一 key 挡不住整体替换。

**修法**：测试模块加共享 `Mutex`，让 13 个用例串行。产品代码未改。

**验证**：连跑 5 次，每次 `209 passed, 0 failed, 1 ignored`。

### Added

- `the_real_duo_key_signs`（`src/crypto/tpm_sign.rs`，带 `#[ignore]`）：
  用本机真实 Duo 密钥 blob 走 TPM 实签。断言三件事——blob 必须是
  96/88 字节（Duo 磁盘契约）、输出必须是 68–72 字节的 DER SEQUENCE、
  两次签名必须不同（ECDSA 随机数不得复用，否则泄露私钥）。

  用途是回答"`duosign.exe` 能否删"：五个 Cisco/Duo 服务全停、
  `Duo Desktop` 进程结束后实测仍能在 0.6–0.8s 内签出。

  手动运行：
  ```
  cargo test --lib the_real_duo_key_signs -- --ignored --nocapture
  ```

### Verified

| 项目 | 结果 |
|---|---|
| `cargo test` 连跑 5 次 | **209 passed, 0 failed, 1 ignored**（每次一致） |
| `patches/windows/replay.sh v0.2.4` | `applied: 124, failed: [], tree: identical (116 files)` |

---

## [0.2.5] — 2026-12-15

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

#### 慢速档 407 被 `END_STREAM` 打回 `400 Bad Request`

（commit `4a1b714`，patch `0118`）

**症状**：

```
2026-12-15T07:47:44Z  WARN  407 slow phase: attempt 1 for 10.51.114.12:25000
                            returned 400 Bad Request; ending the slow phase
```

主重试循环跑了几百次 CONNECT 从未出现 400，只有慢速档出现，且每次都停在
`attempt 1`。

**根因**：`persist_through_407` 是全仓唯一一处 `send_request(request, true)`。
第二个参数是 `end_of_stream`，`true` 会让 h2 在 HEADERS 帧上打 `END_STREAM`，
语义上等于「这个请求没有 body，后面也不会有任何东西」。而 `CONNECT` 的隧道
**本身就是那个 stream** —— 把 `END_STREAM` 打在它的 HEADERS 上，代理只能回
`400 Bad Request`。

慢速档对非 200/非 407 的处理是「代理已经表态，立刻结束」，
于是 180 秒的恢复窗口被一个布尔值变成了 0 秒。

**为什么之前没抓到**：这是全仓唯一的 `true`。主循环（`mux.rs:1239`）、
测试、以及 `7f3b2f5`/`245a3fb` 全部历史版本都是 `false`。引入它的是
`963a8bc` 新写的慢速档。而侦察 158 秒停顿（`flow_log` ids 256→312）那次
实际是第 4 次**快速**重试就拿到 200，根本没走进慢速档。

**验证**：不去断言调用参数，而是让 h2 服务端断言收到的请求
`RecvStream` 尚未 end-of-stream。canary 反证 —— 把测试改回 `true` 立刻失败
（`left: Some(true)` / `right: Some(false)`），确认测试钉的是线上行为。

### Added

- `BrowserSession::current_cookie_value()`（`src/control/cdp.rs`）：
  读取 profile 中 cookie 的当前值，供 `wait_for_cookie` 作为跳过种子。
- `token_cache::reload_from_disk()`（`src/dataplane/token_cache.rs`）：
  重新读取磁盘缓存并替换进程内副本，打通跨进程的 token 同步。
- 回归测试 × 4：
  - `a_stale_cookie_is_matched_by_its_whole_value`
  - `reload_picks_up_a_token_written_by_another_process`
  - `a_tunnel_connect_keeps_the_stream_open` —— 用 h2 服务端断言 CONNECT
    的请求流未带 `END_STREAM`，而不是断言调用参数
  - `redacted_headers_masks_the_challenge_too` —— 断言 `proxy-authenticate`
    里的账号名不外泄，且不依赖任何环境变量开关

### Changed

- **407 的语义从「认证失败」改为「重试提示」**（commit `245a3fb`，patch `0113`）。
  这是本轮最面向用户的行为变更：先前每次 407 都会走 `handle_challenge`，
  弹出浏览器、要求重新登录 —— 而官方客户端在同样场景下**不重认证**，
  只是在同一 `src_port` 上重发。
  现在 407 先免费重试 5 次（120/240/480/960/960ms），
  只有持续不收敛才进入慢速档、最后才考虑刷新凭证。
  观测依据：官方 16 次稳态 407 全部在 121–540ms 内以同端口 200 解决。
- `wait_for_cookie` 与 `read_cookie_from_target` 增加 `skip` 参数；
  `read_cookie_from_target` 额外接收 `stale_seen` 用于一次性告警，
  避免每秒轮询刷屏。
- **移除 `ZTA_DUMP_CHALLENGE`**（commit `d296446`，patch `0120`）。
  `redacted_headers` 原先在该变量存在时豁免 `proxy-authenticate` 的脱敏，
  以便看到代理要求的 OAuth 参数。但 407 的真正原因完全在客户端
  （复用授权码 + 跨进程不失效的 token 缓存），这个开关一次也没有为诊断
  贡献事实，剩下唯一的作用就是「设一个环境变量就能把账号名打进日志」。
  现在脱敏无条件生效，`proxy-authenticate` 与其他凭证一样被遮蔽。

### Verified

| 项目 | 结果 |
|---|---|
| `cargo test` | **209 + 17 全部通过，零失败** |
| `patches/windows/replay.sh v0.2.4` | `applied: 119, failed: [], tree: identical (116 files)` |
| 部署后实测 15 个目标 | **15/15 `REP=0`**，含曾 400 的 `10.51.114.12:25000`（0.4s） |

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

### 5. 一个布尔值的代价，取决于它在哪条路径上

慢速档的 400 只是把 `false` 写成了 `true`。它之所以能潜伏，是因为
它长在一条**平时不走的路径**上：侦察时那次 158 秒停顿，实际是第 4 次
快速重试就拿到了 200，慢速档根本没被执行。

同一个参数在主循环里写对了三百次，也不能保证它在慢速档里是对的 ——
**没被覆盖的路径等于没被检查过**。所以修完之后，测试不去断言调用参数，
而是让 h2 服务端断言线上行为（请求流是否带 `END_STREAM`），
并用一次 canary（改回 `true` 看它是否失败）证明这个测试真的会报警。

### 6. `replay.sh` 比对的是 HEAD，不是工作区

本轮第一次跑 `replay.sh v0.2.4` 得到：

```
tree: DIFFERS
-dc28c8bd... CHANGELOG.md
```

（`-` 是 HEAD，`+` 是 replay。）

第一反应是「patch 链有问题」，实际是 `CHANGELOG.md` 通过自己的 `docs:`
提交直接入库、从未进入任何 patch，而 replay 只从 `v0.2.4` tag 出发按
`series` 应用 patch。一个 HEAD 里有、但没有 patch 能产出的文件，
正是这个检查要抓的东西。

规矩：**先提交，再验证**。改动还在工作区时，replay 一定报 `DIFFERS`，
与 patch 排序无关。

---

## 相关文档

- `work/20261215-connect-header-compare/TOKEN-ALL-REJECTED.md` — 完整证据链
- `work/20261215-connect-header-compare/FLOWLOG-VERDICT.md` — 官方客户端 407 行为分析
- `work/20261215-connect-header-compare/SLOW-407-400-FIXED.md` — 慢速档 400 的根因与验证
- `work/20261215-connect-header-compare/IT-ACTION-LIST.md` — 需 IT 配合的授权清单

## 已知遗留

- `acsfwa-dev.intra.excelcom.co.id:443` 仍返回 `403`（`alert_code` 由 1013 变为 1014，
  `verdict_cache_interval` 由 30s 变为 300s）。这是账号缺少应用授权，
  与本次 407 修复无关，已列入 IT 清单。
- `verdict_cache_scope` 三档语义**未落地，已决定按低优先级处理**。
  官方对 403 的缓存策略按 scope 区分：`2601`=300s/`global`（协议不允许）、
  `1013`=30s/`process`（无权限，会变）、`1014`=300s/`process`（稳定拒绝）。

  不做的理由：错的是**覆盖面**，不是**方向**。当前实现把每个 verdict 都按
  authority 缓存，最坏结果是「同 IP 的其他端口多问服务端一次」，
  而不是误放行；而落地它需要区分 global 与 process 两级失效域，
  改动面大于收益。

  重新评估的条件：如果出现「某端口被 403 后，同 IP 的可用端口也被连带判死」
  的实测案例，就不再是低优先级。
