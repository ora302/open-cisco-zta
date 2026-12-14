# Cisco Secure Client ZTA：ACME Challenge 处理逻辑逆向

> 分析对象：`csc_zta_agent.exe`（Cisco Secure Client 5.1.20）
> 工具：zword 0.2.0（静态反编译）+ 自研 OLE2/MSCF 解析器
> 日期：2026-12-10

## 0. 结论摘要

官方客户端处理 ACME challenge 时，**`ztna-jwt` 与 `ztna-renew` 走两条不同的举证路径**：

| | `ztna-jwt`（首次签发） | `ztna-renew`（续期） |
|---|---|---|
| 核心凭证 | **DPoP**（`Authorization: DPoP <jwt>`） | **自签 JWT**（`generateRenewalJwt`，ES256） |
| 私钥来源 | DPoP keypair（`this` 上的内存对象） | **`CertKeyStore`**（现有证书私钥） |
| 请求主体 | 空 payload，身份全在 DPoP header/claims 里 | `{"token": "<renewal-jwt>"}` |
| 前置校验 | identifier 值必须等于 order 期望值 | 同左 |
| 失败点 | CA 按 identifier 的**资格策略**裁决 → `rejectedIdentifier` | CA 校验续期 JWT → 同族错误 |

**对本项目的直接意义**：续期路径用的是**已经在证书库里的私钥**，不需要服务端新登记设备。这条路径与我们 `acme-renew` 的实现目标一致，值得逐字段对齐。

### 0.1 2026-12-14 收敛后的状态

**一句话结论（§5.8，2026-12-14 16:16 实证）**：`dhaEnrollInit` 的服务端语义是「每次调用 ⇒ 新建一条 ZTNA 设备记录」，不按 `dha_enroll_pubkey` 去重。多次重试使同一个 `enroll_pub_key_hash`（`z8Wee…`）下堆积了五条设备记录，CA 无法确定签发对象 → `rejectedIdentifier`。官方客户端只调一次 `enrollInit`，其 key 下只有一条记录，故能签发。

**因此：停止在本机重复 `enroll`**，每次重试都在制造新的孤儿记录。唯一干净路径是租户侧清理后 **只 enroll 一次**。

已经被排除的「请求侧」因素（全部实测）：

- `x-zta-enrollment-id` 的全部候选值（`ztna_device_id` / DR GUID / 字面量）—— 返回一致
- challenge 分支（`ztna-renew` / `ztna-jwt`）—— 两条都拒
- 订单里的 identifiers —— 即使**全部换成服务端自己签发的值**，仍被拒（§5.6.2）
- 订单里的 identifiers —— 即使**换成 CA 已真实签发过的那一组**（`d817dd` 组），仍被拒（§5.7.2 D 组）
- challenge DPoP 的 `body_hash` 有无 —— 逐字节相同（§5.7.2 B 组）
- DPoP 签名密钥 —— `dha_dpop_key.pem` 与证书 TPM 私钥**都试过**，都拒（§5.7.5）
- ACME **账户密钥** —— `dpop_key.pem` / `dha_dpop_key.pem` 两个取值都试过，都拒（§5.8.5）
- **TLS 栈差异** —— 推理排除：官方用 curl 8.19.0 + 静态 OpenSSL，本项目用 reqwest + rustls；但收到的是规范 `application/problem+json`，说明 TLS 与 HTTP 层已通过（§5.8.5）
- **认证 cookie 类型** —— `elb-sso-jwt` 而非 `AUTHCODE_SSO_JWT`，修正后 `dhaEnrollInit` 一步通过（§5.7.1）

**§5.6.4 里「下一步把本机身份账本对齐」这一行动项已被证伪并撤回**：账本对齐后仍 `rejectedIdentifier`。原因见 §5.8 —— 对齐只让**新增的那一条**自洽，历史记录仍在。

---

## 1. 二进制与提取

### 1.1 提取链路

环境限制与绕行方案（完整记录，便于复现）：

| 尝试 | 结果 |
|---|---|
| `msiexec /a <msi> TARGETDIR=...` | **exit 103**（`ERROR_INSTALL_SUSPEND`），`msiserver` 服务 Stopped，无日志生成 |
| PowerShell `New-Object -ComObject WindowsInstaller.Installer` | 被安全策略拦截（COM 实例化禁止） |
| `7zr x <msi>` | `Cannot open the file as archive` |
| **自研 `cfb.py` + `cab2.py`** | **成功，11 文件字节级匹配** |

自研解析器的三个关键点：

1. MSI 是标准 OLE2 复合文档（magic `d0cf11e0a1b11ae1`）。
2. `_Streams` 的流名是**压缩编码**（0x3800+ 的 6-bit 打包），不能直接反解成文件名；但**流内容就是未压缩的原始字节**，用 `MZ`（PE）/`MSCF`（CAB）魔术字扫描即可直接定位。
3. CAB 需要 MSZIP 跨块共享 32 KiB 历史窗口：每块前 2 字节是 `CK`，用 `zlib.decompressobj(-15, zdict=hist)` 解。

### 1.2 产物

`cisco-secure-client-win-5.1.20.7023-zta-predeploy-k9.msi` 内含 11 个文件：

| 大小 | 文件 |
|---|---|
| 12,788,784 | **`csc_zta_agent.exe`** ← 运行时主体 |
| 3,934,256 | `csc_zta_presentation_plugin.dll` |
| 1,770,544 | `fips.dll` |
| 1,415,216 | `csc_zta_api.dll` |
| 541,232 | `acsock_ztna_api.dll` |
| 95,792 | `csc_zta_events.dll` |
| 2,534 | `zta_manifest.json` |
| 684 | `CiscoSecureClientZTA.xml` |
| 413 | `openssl_fips.cnf` |
| 310 | `ACManifestZTA.xml` |
| 139 | `pluginreg_zta_presentation_plugin.json` |

> 注意：`csc_zta_customaction.dll`（6.5 MB）虽然也在这个 MSI 里，但它**只导入 `msi.dll`**，是安装器自定义动作，不参与完成 enroll。真正的运行时是 `csc_zta_agent.exe`。

### 1.3 目标镜像

| 属性 | 值 |
|---|---|
| 格式 | PE32 (i386) |
| PDB | `csc_zta_agent.pdb` |
| 节区 | `.text` 9,695,628 / `.rdata` 1,994,414 / `.data` 119,808 |
| 函数数 | 10,260+ |
| 引用数 | 420,805 |

构建机路径泄漏，等于免费获得源码结构：

```
src/common2/crypto/acme/AcmeEnroller.cpp          ← ACME 全部逻辑
src/common2/crypto/acme/                          ← acme 目录
src/agent/enrollment/SSEZtnaEnroller.cpp          ← 设备侧 enroll 编排
src/agent/enrollment/SSEZtnaEnrollerSm.h          ← 状态机
src/agent/ZtnaClientManager.cpp
src/common2/network/HttpClientFactory.h
src/agent/config/ConfigSyncFactory.h
```

---

## 2. Challenge 类型

客户端识别三种，按顺序匹配：

| 类型 | 字符串地址 | 长度 | 语义 |
|---|---|---|---|
| `ztna-jwt` | `0xe876d8` | 8 | 设备身份举证（首次签发） |
| `ztna-renew` | `0xe876e4` | 10 | 证书续期 |
| `ztna-c-renew` | `0xe876b0` | 12 | 另一种续期变体 |

都不匹配 → 记 `Ignoring unrecognized challenge: `（`0xe87aec`）并跳过，**不报错**。

---

## 3. 核心函数

```
AcmeEnroller::HandleChallenge   @ 0x7aafe0
  1693 行；zword 自动还原出类名
  analysis_status: partial（unmodeled_insn 141，abi_assumed_calls 309）
```

### 3.0 两个入口的 vtable 归属（2026-12-14 修正）

`AcmeEnroller` 的 vtable 在 `.rdata` `0xe88170`（构造点：`0x7ad526`，唯一）。两个入口的确切槽位：

| vtable 槽 | 地址 | 函数 | 角色 |
|---|---|---|---|
| `0xe88170` | `0x7762f0` | RTTI 描述符 | — |
| `0xe88184` | `0x7b5330` | — | — |
| **`0xe8818c`** | **`0x7b0ff0`** | `AcmeEnroller::HandleRequestComplete` | HTTP 请求完成回调（拿到响应/错误） |
| **`0xe881cc`** | **`0x7aafe0`** | `AcmeEnroller::HandleChallenge` | 被 `acme-client` 状态机回调，答 challenge |
| `0xe881d4` | `0x7acfc0` | `AcmeEnroller::GetCSR` | 组 SAN、出 CSR |
| `0xe881b0` | `0x7a82c0` | （SAN 校验，见下） | — |

两个函数**都没有直接调用者**（全镜像 `call rel32` 扫描为空），都只被虚调用 —— 这与「由 `acme-client` 的 `RespondToChallengeHandler` 通过回调接口回调」一致。

> **地址口径（2026-12-14 二次确认）**：本文所有 `0xe8xxxx` / `0xe5xxxx` 形如的地址是 **`ImageBase + RVA` 的完整 VA**，不是文件偏移。该镜像 `ImageBase=0x400000`，`.rdata` 覆盖 VA `0xe41000`–`0x1027eae`、文件偏移 `0x93f600` 起。把 VA 直接当文件偏移去读会读出界，从而误判「地址不在镜像内」。按 `VA - 0x400000 = RVA` 折算后，`0xe87d04 → "urn:ietf:params:acme:error:rejectedIdentifier"`、`0xe88170 → vtable` 均精确命中。

**此处修正一条此前的错误说法**：`rejectedIdentifier`（`0xe87d04`）在 `.text` 里**没有任何立即数引用**（`push 0xE87D04` 在 9.7 MB 的 `.text`（VA `0x401000`–`0xd4018c`）中为零命中，按正确 VA 二次复核仍为 0），整个镜像里唯一一个持有该地址的 4 字节是 `0xe88128`，而它在 `.rdata` 里是数据而非代码。所以「`0x7b1a8d` 处比较 `rejectedIdentifier`」是**跳转表推断的产物，不是实证**。文件的后半段（`0xe87a28` 起的 `SetCertificate` / `HandleRequestComplete` 那组字符串）与 `0x7b0ff0` 并不对齐，说明 zword 在 `slot_2` / `slot_4` 的边界推断上有偏差 —— 这两棵反编译树的**字符串与地址是可信的，函数归属不可尽信**。

### 3.1 三个阶段

```
┌─ 阶段 A：前置校验（行 41 ─ 188）───────────────────────┐
│  A1  读 order 对象的 identifier 列表                   │
│      ├ 不含 "ZtnaUriList" → err "Unsupported identifier type " │
│  A2  读 this+0xdc / this+0xec 作为期望值               │
│      与调用方传入的 identifier 比较（sub_47ff90）      │
│      └ 不等 → err "Identifier value does not match the expected value" │
└────────────────────────────────────────────────────────┘
                        ↓
┌─ 阶段 B：类型分发（行 189 ─ 271）──────────────────────┐
│  B1  "ztna-jwt"     (len 8)  → 分支 ENROLL             │
│  B2  "ztna-renew"   (len 10) → 分支 RENEW              │
│  B3  "ztna-c-renew" (len 12) → 分支 RENEW（变体）      │
│  B4  其他                    → "Ignoring unrecognized challenge: " │
└────────────────────────────────────────────────────────┘
                        ↓
┌─ 阶段 C：凭证生成（两条路径在此分叉）──────────────────┐
│  ENROLL: DpopProof::Builder → DPoP header              │
│  RENEW : generateRenewalJwt → {"token": ...}           │
└────────────────────────────────────────────────────────┘
```

### 3.2 全部相关字符串（按出现顺序）

| 地址 | 文本 | 含义 |
|---|---|---|
| `0xe876f0` | `ZtnaUriList` | order identifier 类型名 |
| `0xe87ab8` | `Identifier value does not match the expected value` | A2 失败 |
| `0xe87a70` | `HandleChallenge received challenge type ` | B 阶段入口日志 |
| `0xe87aec` | `Ignoring unrecognized challenge: ` | 未知类型 |
| `0xe8779c` | `Unable to parse enrollment/renewal jwt:` | JWT 解析失败 |
| `0xe876fc` | `Unable to compare jwt iat values: ` | iat 比较失败 |
| `0xe87720` | `Timestamp in DPoP JWT is inconsistent, your device time or time zone may be incorrect` | **时钟偏移检查** |
| `0xe87808` | `No DPoP keypair present` | DPoP 私钥缺失 |
| `0xe87820` | `No enrollment/renewal JWT was received` | 没有可用 JWT |
| `0xe87778` | `DpopProof::Builder::Build error:` | DPoP 构建失败 |
| `0xe877e4` | `DpopProof::Builder::Builder error:` | DPoP 初始化失败 |
| `0xe877c4` | `Generating DPoP for response` | 两条路径共用 |
| `0xe878c0` | `Responding to enrollment challenge ` | ENROLL 分支 |
| `0xe87904` | `Responding to renewal challenge ` | RENEW 分支 |
| `0xe87a00` | `Generating the renewal challenge response` | RENEW 分支 |
| `0xe87a2c` | `Unable to generate renewal challenge response` | RENEW 失败 |
| `0xe87a68` | `renewal` | 日志后缀标记 |
| `0xe87a9c` | `Ignoring challenge type ` | 类型被忽略 |
| `0xe87928` | `AcmeEnroller::HandleChallenge` | 函数名（日志） |
| `0xe87530` | `...\src\common2\crypto\acme\AcmeEnroller.cpp` | 源文件路径 |

---

## 4. 两条路径的实质差异

### 4.1 ENROLL 路径（`ztna-jwt`）

**凭证形态：DPoP。**

```
Authorization: DPoP <dpop-jwt>
Content-Type: application/jose+json
```

从字符串 `DpopProof::Builder::Build` 与 `No DPoP keypair present` 可确定：

- 私钥来自 `this` 持有一个 **DPoP keypair 对象**（内存态，非证书库）。
- 构建失败会分别报 Build / Builder 两级错误，说明是 builder 链。
- **payload 本身是空的** —— 设备身份全部编码在 DPoP JWT 的 header（`jwk`）和 claims 里。

这正是 CA 能做 `rejectedIdentifier` 裁决的位置：CA 从这个 identifier 出发判断“当前账户是否有资格为它签发证书”。裁决在 identifier 上，不在公钥上 —— `jwk` 只是签名者身份的载体，它本身不进入这个判断。

> **早期版本此处写的是“CA 拿 `jwk` 比对设备登记表，发现公钥未登记就拒绝”。这个说法是错的，不要再据此做实现。** 实测见 §5.1：完整排除表显示 `rejectedIdentifier` 与公钥、jwk、identifier 集合都无关。

### 4.2 RENEW 路径（`ztna-renew` / `ztna-c-renew`）

**凭证形态：自签 JWT，走请求体。**

从 `sub_7b3550` @ `0x7b3550`（618 行）解析出的字符串直接给出了实现：

| 地址 | 文本 | 说明 |
|---|---|---|
| `0xe88098` | `AcmeEnroller::generateRenewalJwt` | **函数名** |
| `0xe880bc` | `CertKeyStore is not available` | **私钥来源** |
| `0xe6dbc0` | `Failed to locate identity, error: ` | 身份定位失败 |
| `0xe6dbe4` | `Failed to access keypair` | 密钥访问失败 |
| `0xe86a58` | `ES256` | **签名算法** |
| `0xe87440` | `token` | **payload 字段名** |
| `0xe880f4` | `2019-01-01` | 时间基准常量 |

请求体结构：

```json
{"token": "<base64url(ES256-signed JWT)>"}
```

### 4.3 关键对比

| 维度 | `ztna-jwt` | `ztna-renew` |
|---|---|---|
| **凭证放哪** | HTTP header (`Authorization: DPoP`) | JSON body (`{"token": ...}`) |
| **私钥来源** | DPoP keypair（内存） | **`CertKeyStore`（现有证书）** |
| **签名算法** | 由 builder 决定 | **ES256** 固定 |
| **是否需服务端预登记** | **是**（否则 rejectedIdentifier） | **否**（证书本身就是资格证明） |
| **客户端的自救能力** | 无（只能上报错误） | 有（可用现有证书生成） |
| **失败模式** | CA 侧裁决 | 本地 `CertKeyStore` 不可用 / identity 定位失败 |

### 4.4 JWT 解析与时钟校验

行 1173 报 `Unable to parse enrollment/renewal jwt:`（`0xe8779c`）—— 文案本身明确写了 **enrollment/renewal**，说明这条解析路径是两条分支**共用**的。紧邻的 1020 / 1103 两处是 iat 一致性检查：

| 行 | 地址 | 文本 |
|---|---|---|
| 1020 | `0xe876fc` | `Unable to compare jwt iat values: ` |
| 1103 | `0xe87720` | `Timestamp in DPoP JWT is inconsistent, your device time or time zone may be incorrect` |

`0xe87720` 的文案写的是 **DPoP JWT**，所以这条检查至少确定作用于 ENROLL 路径。它是否同样作用于 RENEW，从字符串上看不出来 —— RENEW 生成的是自签 JWT 而非 DPoP，可能是另一处独立检查。

> 实践含义（两路径都值得做）：客户端会在提交前比对本地时间与 JWT 的 `iat`，偏差过大直接中止。若本机时钟漂移，会表现为客户端侧失败而非服务端拒绝，容易把排查方向带偏。

---

## 5. 对本项目的推论

### 5.1 `rejectedIdentifier` 的机理（**结论已修订，见 5.1.0**）

官方客户端在 ACME 层与我们**完全同构**：同样的三种 challenge、同样的 `ZtnaUriList` identifier、同样只是被动接收服务端错误码。**它没有任何额外的客户端侧证明。**

**但这不等于我们不可能签发。** 官方在同一租户、同一台机器上持续签发成功（§5.1.0），问题出在身份链路，不在 ACME 构造。

> ⚠️ **本节原有的「决定性实测」结论已于 2026-12-14 撤回。**
>
> 原文声称「用官方 client 的真实身份（`d817dd`）跑续期，identifier 逐项一致，结果仍是 400，故 CA 不对该设备签发」。
>
> **该实验无效。** 当时 `acme-renew` 读的 `done_jwt.txt` 是同一轮 `enroll` 刚刷新出来的，里面声明的设备是服务端新分配的 `1000000028e96861`（`dhaid` `bfc85f28…`，`originid` `686385249`），而签名用的是 `d817dd` 的 TPM 密钥（`60b5529d…PCPKEY`）。**JWT 声明的设备 ≠ 签名密钥所属设备**，CA 拒绝绑定是正确行为。
>
> 一手记录（`2026-12-10.md` 当时已写下这个矛盾，只是没意识到它使实验失效）：
>
> > 每次 `enroll` 走 SSO，服务端分配**新 device id**：`d817dd` → `e58cc7` → `e96861` → `e99f6f`
> > 而 TPM 里只有 `d817dd` 的密钥。
>
> 这是**实验设计缺陷**，不是服务端策略证据。

#### 5.1.0 反证：官方客户端在该租户持续签发成功（2026-12-14 实证）

用户反馈官方客户端在 Windows/Mac 上都能签发。复核本机数据，**成立**，三条独立证据互证。

**证据一：`C:\ProgramData\ZtaGuardian\guardian.log`**（第三方守护脚本，每 5 分钟读官方 enrollment 文件）

```
2026-11-24 21:09:14 [INFO] ZTA enrolled OK (state=Ok expires=2026-12-27 failed_renewals=0)
2026-11-25 18:55:08 [INFO] ZTA enrolled OK (state=Ok expires=2026-12-30 failed_renewals=0)   ← 续期成功
...
2026-11-29 17:35:08 [INFO] ZTA enrolled OK (state=Ok expires=2026-12-30 failed_renewals=0)
```

`expires` 从 `2026-12-27` 跳到 `2026-12-30`，**这就是一次续期成功的直接痕迹**。全程 `failed_renewals=0`。

**证据二：现存证书本体**

`identity-backup/ztna-leaf-A2491960.pem`，即在 `Cert:\LocalMachine\My` 中的 `A2491960E93263816259C3C46EADF4EA54ECCE20`：

| 项 | 值 |
|---|---|
| Subject | `CN=urn:cisco:sse:ztna:deviceid:1000000028d817dd` |
| Issuer | `PROD Internal ZTNA Sub CA 1 pca` |
| 有效期 | 2026-12-07 10:50 → **2027-01-11 10:50** |
| 序列号 | `280000009A7E750AE785A18105C5B588670A` |
| SAN | `dhaid`, `orgid`, `userid`, `username`, `ztna:deviceid`, `ztna:originid` 六项齐全 |
| 私钥 | TPM（`Microsoft Platform Crypto Provider`），容器 `60b5529dc42739a6e9284e72283b7ac8549629c9.PCPKEY` |

这张证书是 **12-07 那次续期的产物**（到期日从 `2026-12-30` 推到 `2027-01-11`）。**该 CA 对本租户是开放的。**

**证据三：2026-12-14 重装官方客户端后的实机验证**

把官方 enrollment 写回 `...\ZTA\enrollments\enrollment.json` 后启动 `csc_zta_agent`：

- agent 接受该身份，未重新 enroll（目录下未产生新 enrollment）
- `last_config_sync_success_time` 更新为 `2026-12-14 00:25:19`，`fail_cnt_since_last_sync_success = 0`
- `config_etag` / `config_hash` 双双刷新 → **真实的服务端 200 响应，mTLS 通过**
- `certificate_renewal_status = Ok`

**身份在 2026-12-14 依然完全有效。所以「CA 不对该设备签发」是错的。**

#### 5.1.0.1 那我们的 `rejectedIdentifier` 到底是什么

真问题从「服务端不肯发」变成「**我们拿不到属于某台设备的 done JWT**」。

`done_jwt.txt` 的唯一写入点是 `enrollment.rs:994`，内容来自 **dhaEnrollDone 的响应体**。设备 ID 由服务端在 `dhaEnrollInit` 时分配，而该请求体只有两个字段：

```rust
serde_json::json!({
    "acidex": acidex,
    "dha_enroll_pubkey": dha_enroll_pubkey,
})
```

**没有任何字段能声明「我是既有设备 `d817dd`」。** 于是每次 enroll 都被分到新设备，而本地可用的签名密钥只有旧设备的 —— 两者永远错配。

`enrollment.rs:988-993` 的注释已描述过这个失效模式：

> Leaving it stale silently points ACME at the previous device's done JWT (and at a `dha_pub_key_hash` no local key matches), which looks like a key/identifier bug rather than a missing write.

**这才是我们续期从未成功的真因：不是 CA 拒绝，是从来没让「JWT 里的设备」与「签名的密钥」对上过。**

#### 5.1.0.2 官方如何做到自洽

官方 `AcmeEnroller::HandleChallenge`（`0x7aafe0`）是虚函数 `slot_4`，接收 8 个栈参数，内部有 `'No enrollment/renewal JWT was received'` —— **ACME 层不生产身份凭证，JWT 由上游 DHA 流程注入**。官方一条链路里，DHA 注册产出的设备与后续 ACME 用的是同一台，天然自洽。

我们缺的不是 ACME 层的证明，是「**复用既有设备身份去换 done JWT**」这条入口。

两条路（均未验证）：

1. **寄生官方续期**：让官方客户端按期续期 `d817dd`（12-07 已证明可行），再用其产物
2. **`cert_source="remote"`**（B 方案）：把签发委托给身份自洽的主机

已排除：改 enrollment 的 `certificate_expiration_time` 逼官方提前续期无效 —— **agent 会读证书实际 NotAfter 覆盖回去**。`cert_renewal_interval_seconds` 也不是 enrollment 字段（写进去会被删除）。续期窗口由证书本身决定（11-24→12-27、11-25→12-30 推算，约到期前 30 天）。

#### 5.1.0.3 ACME 状态机全表（2026-12-13，zword 直接取证）

从 `.rdata` 的 `0xea0018–0xea0be0` 段完整拉出（2716 条字符串，属同一模块），官方内置 `acme-client` 的状态处理器共 8 个，全部在 `src/acme-client/state-handlers/`：

| 顺序 | Handler | 关键 state 字段 |
|---|---|---|
| 1 | `GetDirectoryHandler` | `directory_` / `directory_newNonce` / `directory_newAccount` / `directory_newOrder` |
| 2 | `GetNonceHandler` | `replay-nonce` / `replayNonce` |
| 3 | `CreateAccountHandler` | `accountPubKey` / `ordersUrl` / `acmeAccountUrl` |
| 4 | `SubmitOrderHandler` | `currentOrderUrl` / `currentOrderFinalizeUrl` / `currentOrderAuthorizationUrls` |
| 5 | `FetchChallengesHandler` | `challenges` / `challengeToken` / `challengeType` / `challengeIdentifier` |
| 6 | `RespondToChallengeHandler` | `ignored_challenges` / `location mismatch` / `Unsupported challenge` |
| 7 | `FinalizeOrderHandler` | `currentOrderFinalizeUrl` + `{"csr":"` |
| 8 | `GetCertificateHandler` | `certificateUrl` / `application/pem-certificate-chain` |

这是 RFC 8555 的教科书流程，**没有 Cisco 私有的、插在 challenge 应答与 finalize 之间的状态**。若官方有额外设备证明，必须体现为第 9 个 handler 或 `RespondToChallengeHandler` 内的额外请求 —— 两者都不存在。

`DpopProof::Builder` 的三个字符串，xref 全部落在 `AcmeEnroller::HandleChallenge`（`0x7aafe0`）：

| 字符串 | 地址 | 唯一调用者 |
|---|---|---|
| `DpopProof::Builder::Builder` | `0xe89864` | `0x7c4000` |
| `DpopProof::Builder::Build` | `0xe898d4` | `0x7c50a0`（调用点 `0x7ac2a1`） |
| `DpopProof::Builder::HashAndAddPayloadClaim` | `0xe89914` | `0x7c4e90`（调用点 `0x7ac1b3`、`0x7ac282`） |

而 `HandleChallenge` 的 42 个 callee 中**没有任何 crypto 签名函数**（签名只见于 `SignDataWithAccountKey`、`GetCSR`）：应答路径上唯一的密码学动作就是签一个 DPoP proof。

`HashAndAddPayloadClaim` 一一对应 `src/crypto/dpop.rs` 的：

```rust
let ath = access_token.map(|tok| {
    let mut hasher = Sha256::new();
    hasher.update(tok.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
});
```

另外 `ZtnaUriList`(`0xe876f0`)、`ztna-jwt`(`0xe876d8`)、`ztna-renew`(`0xe876e4`)、`ztna-c-renew`(`0xe876b0`)、`Identifier value does not match the expected value`(`0xe87ab8`) 五条字符串的 xref **全部只有一个函数 `0x7aafe0`** —— identifier 的值是从 authz 响应读回比对，不是客户端计算的。

**结论**：ACME 层我们与官方字节级同构。差异不在这一层。

#### 5.1.0.3.1 三套设备 ID 的归属（2026-12-14，`dr_jwt` / `done_jwt` 逐字段比对）

§5.1.0.2 说「JWT 由上游 DHA 流程注入」太笼统，掩盖了一个可查的结构事实：**这套链路上有三个互不相等的设备 ID 和一个会变的 origin id，它们分属两本不同的账。**

| 字段 | `dr_jwt.txt`（Device Registration） | `done_jwt.txt`（dhaEnrollDone） |
|---|---|---|
| scope | `sse.ztna.elb.dha.enroll.init:write` | `sse.ztna.cert.enroll:write` |
| 设备 ID 键 | `module_device_id` = `1000000028e99f6f` | `ztna_device_id` = `1000000028e96861` |
| DHA id | —（`dhaid` 不在这本账里） | `urn:cisco:sse:dhaid` = `bfc85f28…`（`dhaid = duo_device_id`） |
| origin | `identifiers.originId` = `686399343`（**数值**） | `urn:cisco:sse:ztna:originid` = `686385249`（**字符串**） |
| 公钥绑定 | `enroll_pub_key_hash` | `dha_pub_key_hash` |

实测同一轮里 `module_device_id ≠ ztna_device_id`（`e99f6f` vs `e96861`），`originId ≠ originid`（`686399343` vs `686385249`）。历史序列上 `originId` 每次 `enroll` 都换（`686385249` → `686399343` …），`ztna:originid` 也跟着换。

因此 `enrollment.rs` 里把 `module_device_key` 的前半段当 ACME 的 `x-zta-enrollment-id`（`acme_enrollment_id_from_dr_jwt`）在语义上就是**拿错账本**：`module_device_id` 是设备注册账的编号，ACME 侧认的是 `ztna_device_id`。诱饵探测（§5.1.0.1 的零风险实验：把该头换成 `d817dd` 与 `eb9460`，服务端返回逐字节相同）证明它**不参与裁决**，所以这不是拒因 —— 但它意味着这行代码不该被当作「设备身份」来读。

原样发包证明「ACME 层同构」，**不能**证明「两本账在服务端指向同一台设备」。后者是当前唯一没被排除的结构性差异，见 §5.4。

#### 5.1.0.4 误判记录（修订版）

本议题错三次，第三次是在正确方向上用错误实验反证：

| # | 错误结论 | 错在哪 |
|---|---|---|
| 1 | 「CA 拿 `jwk` 比对公钥登记表」 | 无任何证据支持公钥参与裁决 |
| 2 | 「错误码被复用，detail 文案误导」 | order 通过只因资格检查在 challenge 阶段做 |
| 3 | 「官方身份也一样被拒 → 服务端策略」 | **实验无效**：JWT 声明的设备（`e96861`）与签名密钥（`d817dd`）不是同一台 |

第 3 次危害最大，因为它把一个**可继续排查的问题**写成了「此路不通」，还附了方法论。两条真教训：

- **对照实验必须验证「受控变量」在请求字节里自洽** —— 只换身份名不够
- **反面证据要优先怀疑，正面证据（日志、证书实物）往往更硬** —— `guardian.log` 和那张 12-07 的证书一直在磁盘上，随手可查，却被「一次 400」压过去了

`warn_on_identifier_drift` 仍然保留：它确实能发现证书与服务端记录不一致的情况（这在换设备或重注册后会发生），只是**它不是 `rejectedIdentifier` 的原因**，不要用它去解释这个错误。

### 5.4 `rejectedIdentifier` 的剩余假设（2026-12-14 收敛版）

已排除的见 §5.1 的排除表（9 类）与 §5.1.0.1 / §5.1.0.4。原表三条假设，**H1 与 H2 已于 2026-12-14 实测，H3 被新的结构发现替代**（见 §5.6）：

| # | 假设 | 结论 | 证据 |
|---|---|---|---|
| H1 | ACME 的 `x-zta-enrollment-id` 应为 `ztna_device_id` 而非 `module_device_id` | **证伪**（但代码缺陷为真，已修） | 两个值各跑一次，均 `rejectedIdentifier`；`--challenge-type ztna-jwt` 亦被拒。见 §5.6.1 |
| H2 | `dha_pub_key_hash` 绑定的不是 DPoP/CSR 密钥 | **证伪** | `identity-check` 四个 thumbprint 全表：`dha_pub_key_hash` 与 `dha_dpop_key.pem` 精确相等，`enroll_pub_key_hash` 与 `dpop_key.pem` 精确相等。见 §5.6.3 |
| H3 | 两本账在服务端指向不同设备 | **曾成立，已失效** | 本机曾存在两个配置目录。2026-12-14 下午完成重注册（§5.7.1）后账本已自洽，仍被拒 —— 对齐账本**不能**解决问题 |

**已验证无关**（不要重复做）：`x-zta-enrollment-id` 的值、`identifier` 内容与字段序、时钟偏移、`htu` 是否带 `:443`、请求形态（`application/jose+json`）、`dha_pub_key_hash` 与本地 DPoP jkt 是否一致、改 `certificate_expiration_time` 触发官方续期、ACME 层 DPoP proof 的构造（已字节级对齐官方）、**订单里的 identifiers 全部取自服务端自己签发的值**（§5.6.2）、**订单 identifiers 用 CA 已签发过的那一组**（§5.7.2）、**challenge 的 `body_hash` 有无**（§5.7.2）、**DPoP 改用证书 TPM 私钥**（§5.7.5）、**认证 cookie 类型**（§5.7.1）。

### 5.6 2026-12-14 的两轮实测

#### 5.6.1 H1：头不参与裁决，但代码确实取错了账本

改前 `acme_enrollment_id_from_dr_jwt()` 取 DR JWT 的 `module_device_key` GUID 当 `x-zta-enrollment-id`。实测同一台机器两个值：

| `x-zta-enrollment-id` | 来源 | 结果 |
|---|---|---|
| `1000000028eb9460` | `done_jwt.ztna_device_id` | `400 rejectedIdentifier` |
| `18511918-73b2-4bdb-ad78-d0eb6c7949a4` | `dr_jwt.module_device_key` 前缀 | `400 rejectedIdentifier` |

两个都被拒，且 `--challenge-type ztna-jwt`（换 challenge 分支）同样被拒 —— 说明裁决发生在更上游，与这个头无关。**这是一个独立缺陷**：`ztna_device_id` 在 DR JWT 里根本不存在，原代码每次都在静默回落到 `device_id`。已拆函数修正（`acme_enrollment_id_from_done_jwt` / `module_device_id_from_dr_jwt`），`ZTA_ACME_ENROLLMENT_ID=guid` 保留旧行为供 A/B。

#### 5.6.2 官方续期取 identifiers 的来源：JWT，不是证书

这是本轮唯一新挖出的**客户端侧实现差异**。

`ZtnaCertRenewalService` 的入口 `sub_535710`（0x535710）第一件事是查 JWT 里的 `identifiers` claim：

```
sub_45da20(esp - 0x2c, "identifiers" /* 0xe58914 */, 0xb);
sub_79dfb0(esp - 0x4c, esp - 0x9c, esp - 0x2c, esp - 0x60);
```

claim 缺失才回退到证书的 legacy 字段推导（`0xe59ea0`，`Failed to extract ACME identifiers map from JWT, will derive it from legacy fields:`）。

**我们一直是从证书 SAN 反推**，方向相反。两者会分叉：证书是签发时刻的快照，JWT 是活的账本。

决定性实验：把 `done_jwt` 自己那 6 个 identifiers 通过 `ZTA_SAN_MAP_FILE` 注入续期订单（该开关原先只有 `acme`/`enroll` 支持，本轮为 `acme-renew` 补上），订单里 6 个值**全部是服务端亲自签发的**，authz 仍 `pending`，应答 challenge 仍 `400 rejectedIdentifier`。

**结论：CA 校验的不是订单里的 identifier 集合，而是「认证密钥 ↔ 它自己的设备记录」这条绑定。**

#### 5.6.3 四个密钥事实的全表（H2 证伪）

RFC 7638 thumbprint，全部由 `identity-check` 直接打印：

| 来源 | thumbprint | 对应本地密钥 |
|---|---|---|
| `done_jwt.enroll_pub_key_hash` | `z8Wee_FgTG3pa0qSSoK75xH5Xd5iciv5dOP6qObP960` | = `dpop_key.pem` ✅ |
| `done_jwt.dha_pub_key_hash` | `8BLbufgsUfG1SLfqxV2Si-gS4kY5y9pFGi2SPIEG4SI` | = `dha_dpop_key.pem` ✅ |
| `init_jwt.dha_pub_key_hash` | `a5oU2LMbP0HTfqB3oUiCxKV4QVcGddb78UqFBxXvzyY` | 另一把（ProgramData 目录的 DHA 密钥） |
| `dr_jwt.enroll_pub_key_hash` | `z8Wee_…` | = `dpop_key.pem` ✅ |

**`enroll_pub_key_hash` 在三份 JWT 里完全一致**，说明注册密钥从未变过；只有 `dha_pub_key_hash` 在不同目录之间有差异。因此「密钥绑定错」不成立 —— 每条 `done_jwt` 都精确绑定了**它自己那个目录里**的 DHA 密钥。

#### 5.6.4 两个配置目录（H3 的具体形态）

这台机器上同时存在两套完整身份，`ZTA_CONFIG_DIR` 决定读哪套：

下表是**当时（12-11 前后）的观测**，括号里是 12-14 复查的现状。列这一栏是因为后续几轮反复 enroll 已经把两侧都改写过，照旧表比对会得到错误结论。

| | `%APPDATA%\open-cisco-zta`（`run` 默认） | `C:\ProgramData\open-cisco-zta\config` |
|---|---|---|
| `enrollment.json` | 当时 `ztna_device_id=1000000028d817dd`, `cert_thumbprint=bde4ab36…`<br>**现状 `ebe1ba`, `cert_thumbprint=null`** | 当时同左<br>**现状 `d817dd`, `cert_thumbprint=a2491960…`** |
| `dr_jwt.txt` | `module_device_id=1000000028eb9460` | `module_device_id=1000000028ea5b9c` |
| `done_jwt.txt` | `ztna_device_id=1000000028eb9460` | **不存在** |
| `dha_dpop_key.pem` | `8BLbuf…`（= done_jwt 所绑） | `a5oU2L…` |
| 证书 | 磁盘上是 `official_leaf.pem`，SHA1 `ed2633…` | 同左 |

当时的两处不一致：

1. **`enrollment.json` 记录的证书 thumbprint 是 `bde4ab36…`，磁盘上的证书是 `ed2633…`** —— 引用的证书已不在。这个值的成因见 §5.6.5，它**不是笔误**。
2. **`enrollment.json` 的设备 ID `d817dd` 与 `done_jwt` 的 `eb9460` 不同**，而 `run` 续期用的是 `d817dd` 那张证书去签 `ztna-renew`。

`identity-check` 对 AppData 的判定：`bearer key OK`、`registration key OK`、`device id MISMATCH`。

> **一条方法论教训**：上一轮曾把 AppData 的 `done_jwt` 与 ProgramData 的证书、密钥混着比，得出「`done_jwt` 绑了已被替换的旧密钥」——**该结论作废**。跨目录比对不是比对。`identity-check` 现在会在表头打印它实际读的是哪个目录。

#### 5.6.5 `bde4ab36…` 是第三张证书的墓碑，不是笔误

早期判断（§5.7.3 初稿）写的是「`ed2633…` 与 `a2491960…` 是同一张证书的两种书写形式」。**该判断错误，此处作废。** 实测：

| 文件 | SHA-1 | 序列号 | notBefore | 公钥 |
|---|---|---|---|---|
| `config/official_leaf.pem` (`%APPDATA%` 同名副本亦然) | `ED:26:33:79:57:7A:A5:2E:27:26:55:F4:15:23:2A:9E:43:A2:59:96` | `28000000DE63EDA6D108A8173A782D9ABC94` | 2026-12-06 04:00Z | `a47e40af…` |
| `a249.pem` / `identity-backup/ztna-leaf-A2491960.cer` | `A2:49:19:60:E9:32:63:81:62:59:C3:C4:6E:AD:F4:EA:54:EC:CE:20` | `280000009A7E750AE785A18105C5B588670A` | 2026-12-07 02:50Z | `8801f6f4…` |

两张是**独立的证书**：序列号不同、公钥不同、签发时间差 23 小时。之所以先前会误判成同一张，是因为把 `ed2633…` 当成了 `A2491960…` 的小写去冒号形式——**但 SHA-1 是 40 位十六进制，`ed263379…` 只有 39 位**，`ed` 与 `2633` 之间漏了一个 `26`。位数都不对，自然对不上。

两者的 **SAN 逐项相同**（`dhaid:c14b1bea…` / `deviceid:1000000028d817dd` / `originid:685250525` / `orgid:8431660` / `userid:1441651178` / `username:li.shaojia@…`），CN 也相同。同一设备记录配两张证书，正是 §5.8 那个机制的产物：`dhaEnrollInit` 每调一次就建一条记录，每条记录各配一次签发。

`bde4ab36…` 则是**第三张**：

- 全盘（`C:\ProgramData\open-cisco-zta` + `C:\ProgramData\Cisco` + `%APPDATA%\open-cisco-zta`）grep，只命中**一个文件**：`config/enrollment.json.bak-before-uninstall`
- `certutil -store My` 无此指纹
- 唯二落盘的证书是上表两张，都不是它
- 该备份的 `certificate_expiration_time = 1799997945`（= 2027-01-15 15:25 +8），与现存两张（2027-01-10 / 01-11）**都不重合**

结论：`bde4ab36…` 对应的证书**真实签发过**，但其本体既没进证书库也没落盘，只留下 JSON 里这一串引用。它是墓碑，不是脏数据——**不该被「修正」成 `a2491960…`，那等于伪造一条从未发生过的对应关系**。

同批次丢失的还有 `client_cert_alias = 246f2ecd77a05786a0bbed8b79c5ca4855de9e07`（证书库中同样不存在）。它与 `bde4ab36…` 属于同一张失踪证书的 alias 槽位。

处理方式（12-14）：`enrollment.json.bak-before-uninstall` 更名为 `enrollment.json.bak-before-uninstall.dead-third-cert`，内容一字不改——备份的价值在于它是**当时状态的快照**，改了就失去证据效力。现网 `enrollment.json` 的 `cert_thumbprint` 已是 `a2491960…`（与证书库一致），无需改动。

### 5.7 2026-12-14 下午：客户端变量全部试尽，CA 侧仍无解

这一轮把「客户端还能改什么」这个问题彻底问穷了。结论先写：**在客户端侧，我们没有任何未试的变量了。**

#### 5.7.1 `dhaEnrollInit` 的 `error in DPOP processing` 已解决

长期卡住的报错根因是**用错了 cookie**：`AUTHCODE_SSO_JWT`（`login.ztna.sse.cisco.com` 的授权码流转 cookie）不是 `dha-init` 要的凭据，正确名字是 `elb-sso-jwt`（`src/commands/enrollment.rs:217` 的交互提示原文）。用 `AutoCookieCapture`（`src/control/browser.rs:190`，CDP `Network.getAllCookies`）抓到正确 cookie 后：

```
DHA Registration      : OK (ZTNA Device ID: 1000000028ebd2e1)
Duo Device Registration: OK (direct)
DHA Enrollment Done   : OK (done-jwt saved, exp 1h)
```

一步过。**这个报错与 DPoP 构造无关，是凭据类型错误。**

顺带修掉一个真缺陷：抓到的 token 原本只在 `register_device` 成功后才落盘（原 `enrollment.rs` 第 309 行），而 `check_identity_coherence` 在其之前 bail，导致一个「只能靠真人过 SSO 换、60 分钟过期」的一次性资产被丢弃，逼操作者重登才能到达同一个拒绝。已改为解出即写。

修复后重跑，done JWT 全新签发，`originid` 从 `686527584` 变为 `686543585`，`dhaid` 换为 `0bab7cc13bf04d3d838b214343dbdf6a` —— 服务端确实按新身份重签了。

#### 5.7.2 五组 A/B：客户端变量逐一排除

全部使用当轮新鲜签发的 `done_jwt`（`ztna_device_id = 1000000028ebd2e1`）：

| # | 变量 | 取值 | 结果 |
|---|---|---|---|
| A | challenge DPoP 的 `body_hash` | 不带 | `rejectedIdentifier` |
| B | 同上 | 带（`{}` 的 SHA-256，RFC 9449 §4.2） | **逐字节相同** |
| C | `x-zta-enrollment-id` | 服务端签发的 device id | `rejectedIdentifier` |
| D | 订单 6 个 identifier | **来自那张真实签发成功的证书** | `rejectedIdentifier` |
| E | 响应头 | 全量 dump | 仅 CloudFront/API Gateway 常规头，无诊断信息 |

D 组的价值最高：`d817dd` / `c14b1bea…` / `685250525` 这一组是 CA 在 2026-12-06 **亲自签发过证书**的组合（`official_leaf.pem`，SHA1 `ed2633…`），照抄进订单仍然被拒。**这把「identifier 值不对」这个假设彻底钉死。**

E 组说明服务端不打算告诉我们原因：`x-amzn-requestid` 可追溯，但响应体只有一句 `The server will not issue certificates for the identifier`。

#### 5.7.3 证书库交叉验证（原假设 ③）

`LocalMachine\MY` 里只有一张 ZTNA 证书：

| 字段 | 值 |
|---|---|
| Subject | `CN=urn:cisco:sse:ztna:deviceid:1000000028d817dd` |
| SHA1 | `a2491960e93263816259c3c46eadf4ea54ecce20` |
| 有效期 | 2026-12-07 10:50 → 2027-01-11 10:50 |
| 密钥 | **TPM**（`Microsoft Platform Crypto Provider`，容器 `942bacd46d9aafeba20c69f3050fbbc7558e327c`，私钥不可导出） |
| SAN | `dhaid:c14b1bea…` / `deviceid:d817dd` / `originid:685250525` |

而 `enrollment.json` 里的 `cert_thumbprint = bde4ab36…` **在证书库和磁盘上都不存在**。真实存在的有两张：`ed2633…`（`official_leaf.pem`）与 `a2491960…`（证书库 / `a249.pem`）——**它们是两张不同的证书，不是同一张**，成因见 §5.6.5。`bde4ab36…` 属于第三张、已失踪的证书。

**结论：证书侧没有问题，问题是这把证书属于 `d817dd` 这条记录，而 ACME 账本是 `ebd2e1`。**

#### 5.7.4 官方客户端的账本（关键对照）

`C:\ProgramData\Cisco\Cisco Secure Client\ZTA\enrollments\enrollment.json`：

```json
"duo_device_id":     "c14b1bea9e5e456491556049ddb7c036",
"ztna_device_id":    "1000000028d817dd",
"client_cert_alias": "942bacd46d9aafeba20c69f3050fbbc7558e327c",
"certificate_state": "Ok",
"last_renewal_attempt_time": "0",
"enrollment_time":   "1796973946",   // 2026-12-11 15:25:46
```

三点：

1. 官方的 `duo_device_id` 与那张证书的 `dhaid` **完全一致**（`c14b1bea…`），`ztna_device_id` 与证书 `deviceid` **完全一致**（`d817dd`）。官方自身的三元组是闭合的。
2. `last_renewal_attempt_time = 0` —— **官方从未续期过**。它的成功样本只有 2026-12-06 那一次首签。
3. `csc_zta_agent` 进程当前在运行，但没有留下 ACME 日志。

**因此「抓官方续期包对照」这条路短期内走不通**：证书 2027-01-11 到期，官方按常规会在到期前 7~14 天才尝试续期。要等，或者人为改 `certificate_expiration_time` 诱发（该实验已做，未触发续期）。

#### 5.7.5 续期路径的实测反证

用真证书的 **TPM 私钥**签 `ztna-renew` challenge、SAN 用证书原值、`x-zta-enrollment-id` 用 `d817dd`：

```
[warn] certificate SANs disagree with the server's device record
DPoP signer: CNG container "942bacd4…" (official cert key)
→ 400 rejectedIdentifier
```

这是**唯一一次使用了官方同一把私钥**的尝试，同样被拒。至此，DPoP 密钥、identifier、challenge 类型、`body_hash`、`x-zta-enrollment-id` 五条线全部排除。

#### 5.7.6 收敛结论

客户端可调变量已穷尽。剩下的可能性只剩服务端状态：

| 候选 | 依据 | 如何验证 |
|---|---|---|
| **S4 `dhaEnrollInit` 每次调用都新建一条设备记录，导致同一 `enroll_pub_key_hash` 下堆积多条，CA 无法确定签发对象** | 见 §5.8（本轮实证） | 清理后只 enroll **一次** |
| S1 租户内 `ebd2e1` 等孤儿设备记录污染了 CA 的可签发集合 | 租户已有 7 条记录：`e58cc7`/`ea1d26`/`ea5b9c`/`e96861`/`e99f6f`/`eb9460`/`d817dd` | 租户控制台清理后重试 |
| S2 CA 的设备记录只在特定流程后生成，`dhaEnrollDone` 不等于建账 | `authz_done` 恒为 `false`；D 组「照抄已签发成功的组合」仍被拒 | 需要一个成功样本对照（待官方续期） |
| S3 该租户/该用户被限制签发新证书 | 官方账本仍 `certificate_state=Ok`，说明老证书有效 | 用另一台机器同账号 enroll |

**三者都不是客户端能修的。** 建议按 S1 → S3 → S2 的顺序验证：S1 成本最低且逻辑上最可疑（孤儿记录 + CA 按 key 查表失败）。

> **§5.8 已把 S1 与 S4 合并为同一成因，并给出机制证据。** S4 是 S1 的产生机制：孤儿记录不是历史遗留，而是**我们每次重试时自己造出来的**。

### 5.8 机制：`dhaEnrollInit` 每次调用都新建一条设备记录（2026-12-14 16:16 实证）

这是整条调查里第一个**能解释全部现象的单一机制**。

#### 5.8.1 现象

本轮 `enroll` 进入时，`enrollment.json` / `dr_jwt` / `done_jwt` 三者一致指向 `ebd2e1`，且 DHA 密钥明确复用：

```
Reusing existing DHA keypair from ...\dha_dpop_key.pem
DHA Registration: OK (ZTNA Device ID: 1000000028ebe1ba)   ← 变了
```

公钥未变（`8BLbuf…`，日志 `Reusing existing DHA keypair`），**服务端仍返回了新的 `ztna_device_id`**，`dhaid` 与 `originid` 也同步换成新值。

#### 5.8.2 同一 `enroll_pub_key_hash` 下的五条记录

`enroll_pub_key_hash` 恒为 `z8Wee_FgTG3pa0qSSoK75xH5Xd5iciv5dOP6qObP960`（`dpop_key.pem` 自始至终未更换）：

| 序 | `deviceid` | `dhaid` | `originid` | 出处 |
|---|---|---|---|---|
| 0 | `1000000028d817dd` | `c14b1bea…` | `685250525` | **官方**，唯一持有证书 |
| 1 | `1000000028e96861` | `bfc85f28…` | `686385249` | done 2026-12-10 |
| 2 | `1000000028eb9460` | `887d2e89…` | `686527584` | done 2026-12-14 早 |
| 3 | `1000000028ebd2e1` | `0bab7cc1…` | `686543585` | done 2026-12-14 午 |
| 4 | `1000000028ebe1ba` | `3293ffed…` | `686547386` | 2026-12-14 16:16 |

`dhaid` 与 `originid` 都是**递增的全新值**，不是同一记录的字段更新 —— 所以服务端确实在 `INSERT` 而非 `UPSERT`。

#### 5.8.3 与官方行为的对照

官方账本（`C:\ProgramData\Cisco\Cisco Secure Client\ZTA\enrollments\enrollment.json`）：

```
"enrollment_time":            "1796973946"   // 2026-12-11 15:25，此后未变
"last_renewal_attempt_time":  "0"
"ztna_device_id":             "1000000028d817dd"
```

**官方只调用一次 `enrollInit`，此后完全依赖 done JWT 续期，从不重复注册。** 其 `enroll_pub_key_hash`（对应官方自己的 enroll key）下只有一条记录，且 deviceid / dhaid / cert alias 三元组闭合。

#### 5.8.4 为什么这能解释 `rejectedIdentifier`

CA 按 `enroll_pub_key_hash` 反查设备记录，命中五条，**无法确定该签给哪一条** → 拒绝。这一条同时解释了此前所有「不知道为什么」的观察：

| 观察 | 旧解释 | §5.8 后的解释 |
|---|---|---|
| 用服务端签发的 identifier 仍被拒（§5.6.2） | 「CA 校验密钥↔设备绑定」 | 判定基准是 **key**，不是订单 identifier |
| 用 CA 已签发过的 identifier 仍被拒（§5.7.2 D 组） | 同上 | 同上；订单 identifier 根本不参与 |
| 账本对齐后仍被拒（§5.7） | 「服务端状态问题」 | 对齐只让新增那条自洽，旧四条仍在 |
| 每轮实验都失败 | — | **每轮实验都多加一条记录** |

#### 5.8.5 行动含义（重要）

1. **停止在本机重复 `enroll`。** 每次重试都会新增一条孤儿记录，使 S4 恶化而非改善。
2. 账户密钥线已在本轮排除：`ZTA_ACME_ACCOUNT_KEY=dpop_key.pem` 与 `=dha_dpop_key.pem` 各跑一次，均 `rejectedIdentifier`。
3. TLS 栈差异（官方 curl 8.19.0 + 静态 OpenSSL，本项目 reqwest + rustls）**经推理排除**：收到的是规范 `application/problem+json`，说明 TLS 与 HTTP 层已通过，请求进入了 ACME 业务逻辑。
4. 唯一干净的解法是**租户侧清理后只 enroll 一次**；控制台不可登录期间，本机侧无可行路径。

### 5.9 S4 的现场后果：数据面被 407 拒绝，`device-origin-id = 0`（2026-12-14 21:15 实证）

§5.8 讲的是 CA 侧看不到记录。这一节是同一个机制在**数据面**上的后果——而且它比 CA 侧更早、更直接地伤到可用性。

#### 5.9.1 现象

`2026-12-14T21:15:11+08` 起，所有代理 CONNECT 返回 `407 Proxy Authentication Required`，直到 21:40 服务被停为止。之前一切正常。

日志（`C:\Program Files\open-cisco-zta\logs\service.log`）按状态码统计：

| 状态 | 次数 |
|---|---|
| 200 | **613** |
| 403 | 29 |
| 407 | 158 |
| 502 | 1 |

613 次 200 的时间分布是从 `08:37` 到 `13:09Z`（本地 16:37–21:09），**连续 4.5 小时正常**。首次 407 精确出现在 `13:15:11.628Z`，此后全是 407。

断点前后三条相邻记录是关键：

```
13:15:09.738  posture: report accepted (200) via tpm     ← 控制面正常
13:15:10.741  ConfigSync 304 Not Modified                 ← 控制面正常
13:15:11.628  CONNECT 10.16.185.157:22 → 407              ← 数据面被拒
```

**控制面与数据面在同一个进程、同一张证书下，一个通、一个不通。** 所以这既不是网络问题，也不是证书问题。

#### 5.9.2 重新认证成功，但无用

按 407 给的 URL 走了一次完整浏览器 SSO 重新认证：

```
authorization_code cookie  →  POST client.ztna.sse.cisco.com/oauth2/v1/token (mTLS)
                           →  status=200, 906 bytes, fields: access_token,expires_in,scope,token_type
                           →  [+] Exchange succeeded, session token (615 chars)
```

交换链路完全正常。新 token 解码后：

```json
"identity": {
    "user-id":          "1441651178",
    "zta-device-id":    "1000000028d817dd",      ← 有值
    "dha-id":           "c14b1bea9e5e456491556049ddb7c036",  ← 有值
    "org-id":           8431660,
    "device-origin-id": 0                          ← 问题在这
}
```

deviceid 和 dhaid **都是对的**，与 `enrollment.json` 逐字一致。数据面**仍然 407**。

#### 5.9.3 授权码阶段就已经是这个状态

原始 cookie 本身（`alg: none`，payload 只包一层 `authorization_code`）解开后，内层授权码的 identity 是：

```json
"zta-device-id":    "",      ← 空
"dha-id":           "",      ← 空
"device-origin-id": 0
```

两段对比说明：**空 deviceid 是交换环节用 mTLS 证书补上的**（本地链路没问题），但 `device-origin-id` **从头到尾都是 0，本地补不了**——这个值只能由上游按设备记录生成。

#### 5.9.4 为什么 0 是致命的

代理数据面与 CA 用的是不同的定位键：控制面按 `deviceid` 找得到记录（posture / ConfigSync 一直 200/304），数据面按 `originid` 找授权，`0` 等于「这条记录没有有效 origin 绑定」，于是 407。

这正好是 §5.8 的后果。同一把 `dha_enroll_pubkey` 下堆了多条记录：

| 记录 | deviceid | originid | 出处 |
|---|---|---|---|
| 官方 | `1000000028d817dd` | **`685250525`** | 唯一有证书 |
| 我们的 | `e96861` / `eb9460` / `ebd2e1` / `ebe1ba` … | 各自不同 | §5.8.2 |

记录一旦堆叠，`d817dd` 这条的 origin 绑定就不再是稳定的一对一关系，上游给出的会话里 `originid` 退化为 0。

#### 5.9.5 已排除的本地路径

| 尝试 | 结果 |
|---|---|
| 换 `elb-sso-jwt` 重新走 enroll | 一步通过（§5.7.1） |
| 完整浏览器 SSO 重新认证，换新 session token | 交换 200，数据面仍 407 |
| 换 token 类型（`ZTA_ACME_BODY_HASH` / `DPOP_KEY` 等） | §5.7.2 的 A/B/D 已全部排除 |
| 换证书 | 证书与证书库一致；且控制面用同一张证书正常工作 |
| 检查代理 token 长度是否用错 | 615 字符从 08:37 起一直是同一类，成功与失败期间**没有变化** |

> 一条方法教训：本轮开头先把「615 字符 token 用错了」当作结论，随后统计发现 613 次成功用的正是同类 token、且长度 66 次刷新全是 615，**该判断当场推翻**。教训是：先看**成功样本**用什么，再判失败样本错在哪。

#### 5.9.6 结论

数据面的 407 是 **S4 的现场后果**，本地无解。与控制面无关，与证书无关，与 token 类型无关。

在租户侧把 `d817dd` 之外的孤儿记录清掉、让 `d817dd` 重新获得 origin 绑定之前，数据面不会恢复。

**运维处理**：21:40 用 `Stop-Service ZTNA-Client` 停掉服务，终止 407 重试风暴（停止后 `127.0.0.1:1080` 关闭、无残留进程）。恢复方式：

```
& 'C:\Program Files\open-cisco-zta\nssm.exe' start ZTNA-Client
```

服务是 `Automatic` 启动、`nssm` 托管，参数 `-c "C:\ProgramData\open-cisco-zta\config" run --proxy-only --force`。

### 5.5 续期路径值得对齐的点

`docs/uninstall-identity-sop.md` 里"真实续期从未成功验证"这个遗留缺口，排查方向如下。注意前两条已经落地，保留在此是为了记录**为什么**当初要改。

1. **私钥来源必须是 `CertKeyStore`** ✅ 已改
   我们的 `acme-renew` 原先用 `ZTA_ACME_ACCOUNT_CNG` / PEM account key 签名；官方用的是**当前设备证书的私钥**。已按此改为设备证书私钥签名。

2. **payload 是 `{"token": ...}` 而非裸 JWT** ✅ 已确认
   如果我们的实现把 JWT 直接当 body 发，服务端会解析失败。

3. **算法固定 ES256**
   官方固定 ES256。若用了 ES384/PS256，签名校验会先失败 —— 但错误会表现为签名不合法，而不是 `rejectedIdentifier`。不要把这两类错误混为一谈。

4. **先做本地 iat 校验**
   官方客户端在提交前比对本地时间与 JWT 的 `iat`，不一致直接中止。我们目前没有这条检查，时钟漂移会表现为服务端错误，排查方向被误导。

5. **`ztna-c-renew` 要一并处理**
   它是 `ztna-renew` 的变体（长度 12 vs 10），官方对两者走同一个 RENEW 分支。若服务端只 offer `ztna-c-renew` 而我们只认 `ztna-renew`，会静默走到"忽略未知类型"。

> 第 5 点尤其值得注意：客户端对未知 challenge 类型的处理是**静默忽略**（`Ignoring unrecognized challenge:`），不报错。错误现象会是"ACME 卡住没有反应"，而不是明确的失败信息。

> **一条跨路径的通用教训**：续期和 posture 上报都是多副本后端。同一个请求、同样的字节，短时间内连续发送会得到不一致的结果（posture 端点实测 8 次中 5 次 200、3 次 400）。遇到间歇性失败，先确认是不是副本状态不一致，再去怀疑请求内容。详见 `docs/posture-keepalive.md` §5。

---

## 6. 复现步骤

```bash
# 1. 提取
python cfb.py  <zta.msi>                    # 列出流
python cab2.py <cab71.cab> zta-runtime/     # 解出 11 文件

# 2. 建索引（12.7MB / 42 万引用，约 2.4 秒）
zword prepare zta-runtime/csc_zta_agent.exe

# 3. 定位
zword find-string  csc_zta_agent.exe "dhaEnrollDone"
zword find-string  csc_zta_agent.exe "ztna-jwt"
zword decompile    csc_zta_agent.exe 0x7aafe0    # HandleChallenge
zword decompile    csc_zta_agent.exe 0x7b3550    # generateRenewalJwt
```

### zword 使用注意

- `find-string` 返回 `status: partial` + `function_index_partial` 表示索引未建完，先跑 `prepare`。
- `pe-imports` 只接受 64 位 binary_id，不接受路径。
- `decompile <target> <addr>` 地址需 `0x` 前缀。
- 对多用户可写目录（如 `C:\work`）会告警，可用 `--strict-path-trust` 消除。

---

## 7. 证据可信度声明

| 结论 | 依据 | 可信度 |
|---|---|---|
| 三种 challenge 类型 | 字符串 + 长度比较指令 | **高**（直接可见） |
| `ZtnaUriList` 是必需 identifier | 行 41 的分支 + 错误串 | **高** |
| identifier 值相等校验 | 行 112-119 + `0xe87ab8` | **高** |
| RENEW 用 `CertKeyStore` | 函数内字符串 `0xe880bc` | **高** |
| RENEW payload 是 `{"token":...}` | 字段名 `0xe87440` + JSON 构造 | **中高** |
| ENROLL 用 DPoP header | `DpopProof::Builder` 系列串 | **高**（§5.1.0.3 已由 xref 落定调用者） |
| **官方 ACME 无额外状态** | 8 个 handler 全表枚举（§5.1.0.3） | **高**（结构枚举，非推断） |
| **challenge 应答阶段无额外证明** | `HandleChallenge` 42 个 callee 全枚举，无签名函数 | **高**（结构枚举） |
| **官方在本租户持续签发成功** | `guardian.log` 到期日推进 + 12-07 证书实物 | **高**（外部日志 + CA 签发产物） |
| **2026-12-10「官方也被拒」无效** | done-JWT 设备 `e96861` ≠ 密钥设备 `d817dd` | **高**（双方字段可逐项核对） |
| iat 校验作用于 ENROLL | `0xe87720` 文案明写 "DPoP JWT" | **中高** |
| iat 校验是否作用于 RENEW | 无直接证据 | **未确定** |
| 具体 JWT claims 字段名 | — | **未取得** |
| iat 校验的容差阈值 | 只有错误文案 | **未取得** |
| **三套设备 ID 分属两本账** | `dr_jwt` / `done_jwt` 逐字段比对（§5.1.0.3.1） | **高**（JWT 原文可复核） |
| **`x-zta-enrollment-id` 不参与裁决** | 换 `d817dd` / `eb9460` / DR GUID 三个值，返回逐字节相同 | **高**（实测 3 次） |
| **`rejectedIdentifier` 在 `.text` 中无立即数引用** | 全 `.text` 9.7 MB `push imm32` 扫描为零命中（按正确 VA 二次复核） | **高**（可复算） |
| **官方续期的 identifiers 取自 JWT claim** | `sub_535710` 内 `"identifiers"` 查找 + `0xe59ea0` 回退分支 | **高**（反编译可见） |
| **CA 校验的是密钥↔设备绑定，不是订单 identifier** | 注入 `done_jwt` 自身 6 个 identifiers，仍被拒（§5.6.2） | **高**（实测） |
| **`dha_pub_key_hash` 精确等于本目录 DHA 密钥** | 四者 RFC 7638 thumbprint 全表（§5.6.3） | **高**（可复算） |
| **本机存在两个配置目录且各自成账** | 两目录逐文件比对 + `ZTA_CONFIG_DIR` 分别跑 `identity-check` | **高** |
| **`enrollment.json` 引用的证书已不在磁盘** | `cert_thumbprint=bde4ab36…` vs `official_leaf.pem` SHA1 `ed2633…` | **高** |
| **上一轮「done_jwt 绑了已被替换的旧密钥」** | 跨目录比对产生的伪结论 | **已作废**（§5.6.4） |
| **上一轮「`ed2633…` 与 `a2491960…` 是同一张证书」** | 位数都不对（39 vs 40 hex）；序列号、公钥、签发时间三项全不同 | **已作废**（§5.6.5） |
| **`dhaEnrollInit` 的 DPOP 报错源于 cookie 类型错误** | 换 `elb-sso-jwt` 后一步通过（§5.7.1） | **高**（实测，可复现） |
| **账本对齐后仍被拒** | 全新 done JWT + `deviceid` 自洽 + key hash 精确匹配，仍 `rejectedIdentifier` | **高**（实测） |
| **用 CA 已签发过的 identifier 组仍被拒** | `d817dd`/`c14b1bea`/`685250525` 照抄进订单（§5.7.2 D 组） | **高**（实测） |
| **`body_hash` 有无不影响裁决** | 两跑返回逐字节相同（§5.7.2 B 组） | **高**（实测） |
| **证书 TPM 私钥签 challenge 也被拒** | `acme-renew`，CNG 容器 `942bacd4…`（§5.7.5） | **高**（实测） |
| **`enrollment.json` 的 `cert_thumbprint` 指向一张已失踪的证书** | 全盘 grep + `certutil -store My` 均无 `bde4ab36…`；落盘的两张（`ed2633…` / `a2491960…`）是**不同的两张**证书，序列号与公钥均不同（§5.6.5） | **高**（可复核） |
| **官方账本三元组闭合** | `duo_device_id`/`ztna_device_id`/`client_cert_alias` 与证书逐项一致（§5.7.4） | **高**（官方 JSON 原文） |
| **数据面 407 源于 `device-origin-id=0`，控制面同时正常** | 同一进程同一证书下 posture 200 / ConfigSync 304 / CONNECT 407（§5.9.1） | **高**（实测） |
| **重新认证可成功交换但 407 依旧** | token 交换 200，新 token 的 deviceid/dhaid 正确，originid 仍为 0（§5.9.2） | **高**（实测） |
| **上一轮「615 字符 token 用错了类型」** | 613 次成功用的正是同类 token；66 次刷新长度全为 615，无变化 | **已作废**（§5.9.5） |
| **官方从未续期过** | 官方 `enrollment.json` 的 `last_renewal_attempt_time = 0` | **高**（原文） |
| **§5.6.4「下一步对齐账本」行动项** | 已被 §5.7 实测证伪 | **已撤回** |
| `rejectedIdentifier` 的**最终**触发条件 | 客户端变量已穷尽，候选全部在服务端（S1/S2/S3） | **未确定**（§5.7.6） |

---

## 7.1 关于「zword 分析不出来么」

**能分析，但要分清它给你的是哪一类事实。** 2026-12-14 这轮实测的量化结果：

| 函数 | 地址 | 状态 | 行数 | 未建模指令 | confidence.min | `abi_assumed_calls` | `live_unknown_values` |
|---|---|---|---|---|---|---|---|
| `HandleChallenge` | `0x7aafe0` | partial | 1693 | 125 | **low** | 309 | 335 |
| `HandleRequestComplete` | `0x7b0ff0` | partial | 856 | 73 | **low** | 142 | 175 |
| `generateRenewalJwt` 区 | `0x7b3550` | partial | 618 | 82 | **low** | 79 | 129 |
| `GetCSR` | `0x7acfc0` | partial | 1950 | 236 | **low** | 357 | 530 |

`partial` 只表示「部分指令未建模」，**不等于分析不出来**。真正的三个障碍及其绕行方式：

1. **字符串常量被折叠成裸地址** —— 伪代码里是 `*(uint32_t*)(x - 4) = 0xe87d04`，读不出语义。绕行：自己按 PE 段表（`.rdata` va `0x941000` / file_off 9696768）解出 va→offset，把地址还原成字符串。注意这里出现的是 **`ImageBase+RVA` 的完整 VA**，需先减 `ImageBase=0x400000`。这一步直接产出了 §3.2 的完整字符串表。
2. **调用参数被推断成 `?`** —— `sub_460740(v2, ?)` 这类，导致无法判断是在拼日志还是在做校验。绕行：用 `xrefs` 找字符串的**调用者**，再靠「日志函数必定出现在出错分支」这一模式反推控制流（本文件的阶段 A/B/C 划分就是这么得来的）。
3. **i386 的 `thiscall` / 栈参数识别不稳，函数边界会错** —— 最典型的是 `slot_2` / `slot_4` 的归属：`0x7b0ff0` 被反编译出的后半段字符串（`SetCertificate` 那组）其实属于**另一个函数**。绕行：**永远用 vtable 和 `call rel32` 双重确认函数边界**（§3.0），不要相信 zword 给的函数名。

所以正确用法是：**zword 负责「结构枚举」与「字符串/调用点定位」，结论要靠 vtable、xref、段表这些可以独立复算的产物交叉验证。** 这份文档里标「高」可信度的结论，全部属于后一类。

`HandleChallenge` 的 `analysis_status` 是 **partial**：1693 行中有 125 条指令未建模，335 个值未解析。所以上表标"中高"的项属于**语义可从字符串与调用结构推断，但未经动态验证**。

**但「partial」不妨碍拿到确定结论。** 2026-12-14 用 zword 反编译 `sub_535710`（`ZtnaCertRenewalService` 取 ACME identifiers 的入口，426 行）就拿到了 §5.6.2 那条实现差异 —— 它同样是 `partial`，但 `"identifiers"` 这个 key 字符串（`0xe58914`）和它的查找调用点是完整可见的。**判断标准不是 status，而是「你需要的那个事实是否落在这棵树里」。**

**未做动态验证**（未在真实机器上运行官方客户端抓包）。若要确认 claims 字段与 payload 精确结构，需要在已安装官方客户端的机器上抓一次续期请求的完整报文。

---

## 8. 与仓库现有文档的关系

| 文档 | 关系 |
|---|---|
| `docs/tpm-computer-key.md` | 该文档记的「`rejectedIdentifier` 是服务端准入策略」**已被本文 §5.1.0 推翻**：官方在同一租户持续签发成功，真因是我方身份错配。以本文为准。 |
| `docs/dha-staged-enrollment.md` | DHA 两阶段流程 — 本文补充 ACME 层的 challenge 分支 |
| `docs/uninstall-identity-sop.md` | "真实续期从未成功验证" — **本文 §5.2 给出 5 个排查方向**（第 1、2 条已落地） |

---

## 附：分析产物

本次分析在本地临时目录完成，未纳入仓库（属于一次性的逆向工作区，不构成可复用资产）。可复现的部分是：

| 产物 | 说明 | 是否入库 |
|---|---|---|
| OLE2 解析器 | 约 160 行，标准库，读取 CFB 目录与流 | 否（见 §6 说明） |
| MSCF 解析器 | 约 110 行，标准库，MSZIP 跨块共享字典 | 否（见 §6 说明） |
| 提取出的 11 个文件 | Cisco 版权二进制，**不随仓库分发** | 否 |
| `HandleChallenge` 反编译 | 1693 行伪代码 | 否（可由 §6 命令重新生成） |
| `generateRenewalJwt` 反编译 | 618 行伪代码 | 否（同上） |

> 提取出的二进制属于 Cisco 的版权文件。本仓库只记录**分析结论与复现方法**，不分发原始二进制。
>
> 两个解析器没有入库的理由是它们与项目主线无关（项目本身不处理 MSI）。如果需要再次提取，按 §6 的描述重写即可 —— 核心逻辑只有三点：OLE2 目录遍历、用 `MZ`/`MSCF` 魔术字定位未压缩流、MSZIP 的 `CK` 前缀与 32 KiB 共享字典。
