# 自建 TPM computer key：DHA 可用，ACME 仍拒绝

> 2026-12-08 实测。结论：**Duo 的 SSE computer key 可以由本客户端在本机 TPM 上自建，DHA 设备注册会接受；但 Cisco ACME 仍拒绝为从未官方登记过的设备签发证书。** 因此自建 key 是 DHA/posture 方向的可用能力，不是全新机器 Rust-only 自举的完整方案。

## 背景

`open-cisco-zta enroll` 的 DHA 设备注册要读本机 TPM 的 computer key：`C:\ProgramData\Duo\Keys\privatekey-*`（配对的 `publickey-*`）。此前的理解是这对密钥只能由官方 Duo/ZTA 首次登记创建，所以 `enroll` 在全新机器上过不了 DHA。

阶段 3 用 TBS 直接调用 TPM 2.0 验证了这个前提不成立。

## 密钥规格

Duo 的 storage primary 是确定性的：相同的模板在同一块 TPM 上总是派生出同一个 primary，因此可以在其下重建密钥层级。

| 项 | 值 |
|---|---|
| parent | `TPM2_CreatePrimary`，attrs `0x0003_0072`（FixedTPM\|FixedParent\|SensitiveDataOrigin\|UserWithAuth\|Restricted\|Decrypt），AES-128-CFB，P-256 |
| 新密钥 | `TPM2_Create`，attrs `0x0004_0072`（FixedTPM\|FixedParent\|SensitiveDataOrigin\|UserWithAuth\|Sign） |
| 算法 | ECC P-256，nameAlg SHA-256，scheme ECDSA + SHA-256 |
| 产物 | 96 B `privatekey-*`（TPM2B_PRIVATE，含 2 B 长度前缀）；88 B `publickey-*`（TPMT_PUBLIC，不含前缀） |

88 B 公钥与 Duo 原生产物等长；ECDSA scheme 比 scheme NULL 多用 2 B。`tpm_sign()` 会在内存里给公钥补 u16 长度前缀，正好还原 TPM2B_PUBLIC 的线上形式。

## 复现

客户端内置了创建命令（patch `0008-tpm-create-key`）：

```powershell
open-cisco-zta tpm-create-key --out-dir C:\ProgramData\Duo\Keys --sign-test
```

流程：`Tbsi_Context_Create` → `TPM2_CreatePrimary`（Duo 模板）→ `TPM2_Create`（签名模板，空的 `TPMS_PCR_SELECTION` 是 4 B 的 `count=0`，不是 CreatePrimary 里 6 B 的空选择）→ 解析 `outPrivate`/`outPublic` → 写盘。`--sign-test` 会用新密钥签一条测试消息，确认 `TPM2_Load` + `TPM2_Sign` 可用。

实验时先用独立探针 `C:\tmp\tpmkey\tpmkey.rs` 验证签名与 DER 输出，再换入客户端自注册流程。

## 实测结果

用自建 key 跑 `enroll`（等待式 SSO，用户浏览器完成登录后投放 JWT）：

- `Duo Device Registration: OK (direct)`——`register_duo_device` 只在 HTTP 2xx 时返回 Ok。
- `DHA Enrollment Done: OK`——`dhaEnrollDone` 成功。
- ACME：order 与 authz 均被接受，回答 `ztna-jwt` challenge 时返回 `urn:ietf:params:acme:error:rejectedIdentifier`。

标识集合是完整的：`dhaid`、`orgid`、`userid`、`username`、`ztna:deviceid`、`ztna:originid` 都在。此前的实验里“借用官方 device id”也被同样拒绝，说明这是 CA 服务端的签发策略，不是标识拼错或密钥格式问题。

## 结论与边界

- **TPM 密钥不再是 DHA 门槛。** 缺 Duo 密钥的机器可以自建，注册能过。非 Windows 平台没有 TBS，`enroll` 改用持久化的软件 P-256 密钥（`duo_computer_key.pem`）签同一摘要链；`registration/complete` 与 `dhaEnrollDone` 同样会成功。
- **证书只能来自官方 enrollment。** 全新机器仍必须先官方登记一次；之后可用 `provision.ps1 -SkipEnroll` 全程不装官方客户端。
- 自建 key 后 DHA 会创建一条新的服务端设备记录（本次为 `1000000028e702c1`），但没有证书。若用它去“恢复”已有设备的 posture，会得到与现有证书标识不一致的新 deviceid，风险高，未验证。
- `C:\ProgramData\Duo\Keys` 下同时存在多对 `privatekey-*` 时，`enroll` 取**最旧**的一对。测试自建 key 前应先把官方 key 移走，否则仍会用官方的。

## 仍可做的客户端 parity 排查（不改变边界）

下面几项是首次签发路径上尚未充分验证的“官方对齐”开关；它们只是排查客户端差异，不代表能绕过 CA 策略：

- `ZTA_ACME_ACCOUNT_CNG=<container>`：让首次签发的 ACME JWS 也使用持久化 CNG/TPM account key，对齐官方 `GetAccountPubKey` / `SignDataWithAccountKey`。此前只有续期路径暴露该开关。
- `ZTA_ACME_CSR_KEY=<pem>`：用已有私钥构造 CSR，验证服务端是否要求 CSR 公钥与设备持久化密钥一致。此前也只有续期路径暴露该开关。
- `ZTA_ACME_ACCOUNT_ONLY_EXISTING=1`：用 ACME `onlyReturnExisting` 探测给定 account key 是否已被 CA 接受。
- `ZTA_SAN_DHAID` / `ZTA_SAN_MAP_FILE`：对齐 DHA done JWT 中的权威标识，排除标识拼装差异。

任何一项若仍返回 `rejectedIdentifier`，都按服务端签发策略处理，不要替换在用身份或反复创建新设备记录。

> ⚠️ `dev-reg` 不是幂等的：每调用一次都会新建一条 `module_device_id`（实测递增 `…e96ec3` → `…e96ec9` → `…e96ecc` → `…e96ece`）和对应的 `originId`，留下没有证书的服务端设备记录。而 `ConfigSync` 仍用原始证书正常同步，所以问题不易察觉。分阶段排查的完整清单见 [`dha-staged-enrollment.md`](dha-staged-enrollment.md)。

## 相关文档

- `packaging/windows/DEPLOY.md`——部署前提与 `tpm-create-key` 用法；明确区分"已有身份"与"全新机器"两类目标机。
- `docs/uninstall-identity-sop.md`——已有身份的备份/恢复 SOP，以及「证书到期续期」章节（`renewal-status` / `acme-renew` 的边界）。
- `docs/enrollment.md`——完整 enroll 流程与 ACME 细节。
