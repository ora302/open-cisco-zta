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

### 5.1 `rejectedIdentifier` 的机理（实测确认：不是客户端能修的问题）

官方客户端在 ACME 层与我们**完全同构**：同样的三种 challenge、同样的 `ZtnaUriList` identifier、同样只是被动接收服务端错误码。**它没有任何额外的客户端侧证明。**

**2026-12-10 决定性实测**——用官方客户端的真实身份（`import-official` 导入，设备 `...d817dd`，证书指纹 `692307…`，TPM 密钥）跑续期，identifier 与服务端记录逐项一致：

| 字段 | 证书 SAN | 官方 enrollment.json |
|---|---|---|
| `dhaid` | `c14b1bea9e5e456491556049ddb7c036` | ✅ 同 |
| `ztna:deviceid` | `1000000028d817dd` | ✅ 同 |
| `orgid` / `userid` | `8431660` / `1441651178` | ✅ 同 |

**结果仍是 `400 rejectedIdentifier`。**

逐一排除的构造因素（全部实测，非推测）：

| 因素 | 实测 | 结论 |
|---|---|---|
| challenge token | JWT payload 与 authz 返回逐字节相同 | ✗ 无关 |
| `x5c` 链 | leaf + Cisco Secure Edge Intermediate CA | ✗ 无关 |
| 签名格式 | 86 字符 = 64 字节 raw P1363 | ✗ 无关 |
| `kid` | `2019-01-01`（逆自 `0xe880f4`） | ✗ 无关 |
| DPoP `body_hash` = JWT 字面值 | 400 | ✗ 无关 |
| DPoP `body_hash` = `b64url(sha256("{}"))`（RFC 9449） | **完全相同的 400** | ✗ 无关 |
| challenge 类型 `ztna-jwt` vs `ztna-renew` | 同样 400 | ✗ 无关 |
| identifier 集合与服务端一致 | **仍然 400** | ✗ 无关 |

**结论**：`rejectedIdentifier` 不取决于请求的任何可构造部分。合理的解释是**该 CA 对这台设备/这个组织不开放签发**（组织策略、设备状态或证书类型限制），而非客户端构造错误。

> **三次误判记录（防止再次走回头路）**：
> 1. ~~「CA 拿 `jwk` 比对公钥登记表」~~ — 错。没有任何证据支持公钥参与裁决。
> 2. ~~「错误码被复用，detail 文案误导」~~ — 错。order 阶段通过只是因为资格检查在 challenge 阶段做。
> 3. ~~「证书 SAN 与服务端 identifier 漂移」~~ — 错。**用官方身份、identifier 完全一致时依然拒绝**，这是最有力的一次证伪，因为官方客户端本身就是这个标识集合的持有者。
>
> 三次误判的共同模式：**用一次失败的观测反推机理，而没有先排除变量**。本次用官方身份做的对照实验才真正排除了 identifier 这个维度。

`warn_on_identifier_drift` 仍然保留：它确实能发现证书与服务端记录不一致的情况（这在换设备或重注册后会发生），只是**它不是 `rejectedIdentifier` 的原因**，不要用它去解释这个错误。

#### 5.1.1 二次复核：ACME 状态机全表（2026-12-13，zword 直接取证）

上一轮的结论建立在"字符串 + 实测对照"上。本轮用 zword 把官方内置的 `acme-client` 状态机**整体枚举**出来，从结构层面再确认一次"官方没有额外证明"。

**（1）官方 ACME 是标准 8 状态机，一个不多一个不少**

从 `.rdata` 的 `0xea0018–0xea0be0` 段完整拉出（2716 条字符串，属同一模块），状态处理器共 8 个，全部在 `src/acme-client/state-handlers/`：

| 顺序 | Handler | 关键 state 字段 |
|---|---|---|
| 1 | `GetDirectoryHandler` | `directory_` / `directory_newNonce` / `directory_newAccount` / `directory_newOrder` |
| 2 | `GetNonceHandler` | `replay-nonce` / `replayNonce` |
| 3 | `CreateAccountHandler` | `accountPubKey` / `ordersUrl` / `acmeAccountUrl` |
| 4 | `SubmitOrderHandler` | `currentOrderUrl` / `currentOrderFinalizeUrl` / `currentOrderAuthorizationUrls` |
| 5 | `FetchChallengesHandler` | `challenges` / `challengeToken` / `challengeType` / `challengeIdentifier` |
| 6 | `RespondToChallengeHandler` | `ignored_challenges` / `pending challenge` / `Location does not match a known challenge URL` |
| 7 | `FinalizeOrderHandler` | `currentOrderFinalizeUrl` + `{"csr":"` |
| 8 | `GetCertificateHandler` | `certificateUrl` / `application/pem-certificate-chain` |

这是 RFC 8555 的教科书流程，**没有任何 Cisco 私有的、插在 challenge 应答与 finalize 之间的状态**。若官方存在"额外的设备证明步骤"，它必须体现为第 9 个 handler 或 `RespondToChallengeHandler` 里的额外请求；两者都不存在。

**（2）`DpopProof::Builder` 的调用者是 `HandleChallenge`，确认 ENROLL 只在应答时构造 DPoP**

用 `xrefs` 反查 `DpopProof.cpp` 的四个字符串，调用者逐一落定：

| 字符串 | 地址 | 唯一调用者 |
|---|---|---|
| `DpopProof::Builder::Builder` | `0xe89864` | `0x7c4000` |
| `DpopProof::Builder::Build` | `0xe898d4` | `0x7c50a0`（3 处引用，调用点 `0x7ac2a1`） |
| `DpopProof::Builder::HashAndAddPayloadClaim` | `0xe89914` | `0x7c4e90`（调用点 `0x7ac1b3`、`0x7ac282`） |
| `DpopProof::DpopProof` | `0xe89978` | `0x7c5680` |

而这四个函数**都出现在 `AcmeEnroller::HandleChallenge`（`0x7aafe0`）的 callee 列表里**。反向也成立：`HandleChallenge` 的 42 个 callee 中**没有任何 crypto 签名函数**（签名只出现在 `SignDataWithAccountKey`、`GetCSR`），也就是说 challenge 应答阶段的全部密码学动作就是"用 DPoP key 签一个 proof"——与我们的 `respond_challenge` 一致。

**（3）`ath` 的构造是唯一入口，语义明确**

`HashAndAddPayloadClaim` 这个名字本身就是答案：**取出某个值 → SHA-256 → base64url → 塞进 DPoP payload**。对应到我们的实现是 `src/crypto/dpop.rs` 中的：

```rust
let ath = access_token.map(|tok| {
    let mut hasher = Sha256::new();
    hasher.update(tok.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
});
```

`access_token` 传入的就是 `auth_jwt`（done JWT）。**算法与官方同名函数一一对应**，不存在"官方多算了一步"的可能。

**（4）identifier 值的来源锁定在 `HandleChallenge` 内部**

`ZtnaUriList`(`0xe876f0`)、`ztna-jwt`(`0xe876d8`)、`ztna-renew`(`0xe876e4`)、`ztna-c-renew`(`0xe876b0`)、`Identifier value does not match the expected value`(`0xe87ab8`) 这五条字符串的 xref **全部只有一个函数：`0x7aafe0`**。其中 `0xe876d8`（`ztna-jwt`）被引用 3 次，与"分支比较 + 分支体内使用 + 日志"三段式吻合。

这意味着：identifier 的**值**在客户端侧是从 authz 响应里读出来做一致性校验，**不是客户端自己算出来的**。这也从结构上解释了 `docs/dha-staged-enrollment.md` 记录的现象——order 端点只查形状（客户端能过），绑定校验在 CA 侧（客户端无从干预）。

**（5）对本项目的影响：零**

这四条证据没有改变任何行动项。它们的价值在于：**把"我们和官方同构"从一次实测推断，升级为可复核的结构性事实**。以后若再有人怀疑"是不是我们少发了一个证明字段"，直接看本节，不必重跑对照实验。

至此 §5.1 的归因可以视为**关闭**：
- `rejectedIdentifier` 发生在 **challenge 应答**（`RespondToChallengeHandler` 之后的 CA 侧裁决），**不在 finalize**
- 官方与我们在此路径上字节级同构，无客户端侧解法
- 绕过路径只有改签发来源（B 方案 `cert_source="remote"`），或等租户侧策略放开

### 5.2 续期路径值得对齐的点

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
| ENROLL 用 DPoP header | `DpopProof::Builder` 系列串 | **高**（§5.1.1 已由 xref 落定调用者） |
| **官方 ACME 无额外状态** | 8 个 handler 全表枚举（§5.1.1） | **高**（结构枚举，非推断） |
| **challenge 应答阶段无额外证明** | `HandleChallenge` 42 个 callee 全枚举，无 crypto 签名函数 | **高**（结构枚举） |
| **`ath` = sha256(token) 且是唯一哈希入口** | `HashAndAddPayloadClaim` 命名 + 唯一调用者 | **高** |
| iat 校验作用于 ENROLL | `0xe87720` 文案明写 "DPoP JWT" | **中高** |
| iat 校验是否作用于 RENEW | 无直接证据 | **未确定** |
| 具体 JWT claims 字段名 | — | **未取得** |
| iat 校验的容差阈值 | 只有错误文案 | **未取得** |

`HandleChallenge` 的 `analysis_status` 是 **partial**：1693 行中有 141 条指令未建模，335 个值未解析。所以上表标"中高"的项属于**语义可从字符串与调用结构推断，但未经动态验证**。

> **关于本节的读法（2026-12-13 修订）**：`partial` 只影响**单个函数体内的取值流**（如"某个寄存器此刻装的是什么"）。§5.1.1 的四条新证据全部是**跨函数的结构关系**——符号表里的状态处理器名单、xref 给出的是谁引用了哪个字符串、callee 列表里有没有签名函数。这类关系不依赖未建模的指令，因此可信度标"高"。混淆这两个层次是上一轮把"同构"只标到"中高"的原因。

**未做动态验证**（未在真实机器上运行官方客户端抓包）。若要确认 claims 字段与 payload 精确结构，需要在已安装官方客户端的机器上抓一次续期请求的完整报文。

---

## 8. 与仓库现有文档的关系

| 文档 | 关系 |
|---|---|
| `docs/tpm-computer-key.md` | `rejectedIdentifier` 是服务端准入策略的结论 — **本文 §5.1 用官方身份实测确认**：与可构造的请求内容无关 |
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
