# ZTA/Duo 卸载后保留 mTLS 身份的 SOP

> 2026-12-07 实测成功。结论：**官方 ZTA MSI 卸载会删除证书 + TPM key blob + 中间证书，但只要提前备份这三样并在卸载后恢复，身份可完全复活，无需 ACME 自签发。**

## 路径约定（2026-12-08 标准化）

安装/运行路径以 `packaging/windows/install.ps1` 的默认为准：

| 项 | 路径 |
|---|---|
| 安装目录 | `C:\Program Files\open-cisco-zta`（exe、`nssm.exe`、`logs\service.log`、`verify.ps1`、`uninstall.ps1`） |
| 配置目录（`-c`） | `C:\ProgramData\open-cisco-zta\config`（enrollment、token、`proxy_auth_token_inbox.txt`） |
| 姿态密钥 | `C:\ProgramData\open-cisco-zta\keys`（`ZTA_POSTURE_PRIVKEY` / `ZTA_POSTURE_PUBKEY` 由安装器指定） |
| 服务名 | `ZTNA-Client`（LocalSystem） |

下文 2026-12-07 的历史记录里，`C:\tmp\ztna-svc` 是旧安装目录、`%APPDATA%\open-cisco-zta` 是旧配置目录、`C:\ProgramData\open-cisco-zta\posture-keys` 是旧姿态密钥目录，分别对应上表的安装目录、配置目录、姿态密钥目录。`C:\tmp` 只作临时备份/草稿用途。

## 原理

ZTA MSI 卸载时（`{CBC16A25-09E5-4C8D-B84B-96CF8AD0915A}`）删除三样身份材料：
1. `Cert:\LocalMachine\My` 的客户端证书（指纹 `A2491960…`）
2. 对应的 TPM key blob：`C:\ProgramData\Microsoft\Crypto\PCPKSP\<device-guid>\<hash>.PCPKEY`（804 B）
3. `Cert:\LocalMachine\CA` 里的中间证书 `PROD Internal ZTNA Sub CA 1 pca`（DER 603 B）

关键证据：卸载日志**没有** NCryptDeleteKey / cert-store 删除 action；`Stop-Service csc_zta_agent` 不会删 key。删除来自 MSI 卸载流程的 custom action，且是**文件级删除**（PCPKEY 可被复制恢复），不是 TPM 内不可逆销毁。

所以：**卸载前备份这三样 → 卸载后原样恢复 → repairstore 重建证书↔容器关联 → 身份复活。**

## 卸载前：备份（一次性，约 1 分钟）

```powershell
$bk = 'C:\tmp\zta-identity-backup-<timestamp>'
New-Item -ItemType Directory -Path $bk -Force | Out-Null

# 1. TPM key blob（按当前证书容器名定位）
certutil -csp "Microsoft Platform Crypto Provider" -key   # 找到 40 位 hex 容器名
Copy-Item 'C:\ProgramData\Microsoft\Crypto\PCPKSP\<device-guid>\<hash>.PCPKEY' "$bk\tpm_key.PCPKEY"

# 2. 公钥证书（只导公钥，不含私钥——私钥在 TPM 里，靠 blob 恢复）
$c = Get-ChildItem Cert:\LocalMachine\My | Where-Object {$_.Subject -like '*ztna:deviceid*'}
Export-Certificate -Cert $c -FilePath "$bk\cert.cer" -Type CERT

# 3. 中间证书（从 CA store 导出；或从 leaf 证书 AIA URL 下载）
$ica = Get-ChildItem Cert:\LocalMachine\CA | Where-Object {$_.Subject -like '*ZTNA Sub CA*'}
Export-Certificate -Cert $ica -FilePath "$bk\intermediate.cer" -Type CERT

# 4. enrollment JSON（含 cached_configs，供服务发现容器/SAN）
robocopy 'C:\ProgramData\Cisco\Cisco Secure Client\ZTA\enrollments' "$bk\enrollments" /E
```

备份目录本次实测：`C:\tmp\zta-identity-backup-20261207_110057`

## 卸载

```powershell
# Duo（先卸，低风险）
Start-Process msiexec -ArgumentList '/x {EB65F1DC-4205-413B-BE14-8D798552CA89} /qn /norestart' -Wait
# ZTA agent（会删证书/blob/中间证书，已备份）
Start-Process msiexec -ArgumentList '/x {CBC16A25-09E5-4C8D-B84B-96CF8AD0915A} /qn /norestart' -Wait
```

## 卸载后：恢复身份（约 2 分钟）

```powershell
$bk = '<备份目录>'

# 1. 恢复 TPM key blob 到原路径（目录可能被删，需重建）
$destDir = 'C:\ProgramData\Microsoft\Crypto\PCPKSP\<device-guid>'
New-Item -ItemType Directory -Path $destDir -Force | Out-Null
Copy-Item "$bk\tpm_key.PCPKEY" "$destDir\<hash>.PCPKEY"

# 2. 导入公钥证书 + 中间证书
certutil -addstore -f My "$bk\cert.cer"
certutil -addstore -f CA "$bk\intermediate.cer"
# 若中间证书没备份：从 leaf AIA 下载（见下方）

# 3. 关键：重建证书 ↔ CNG 容器的私钥关联
certutil -repairstore My <证书指纹>
# 必须看到 "密钥容器 = <container>" 和 "通过了签名测试"

# 4. 恢复 enrollment JSON
robocopy "$bk\enrollments" 'C:\ProgramData\Cisco\Cisco Secure Client\ZTA\enrollments' /E

# 5. 重启我们的服务（强制从磁盘重建身份）
& 'C:\Program Files\open-cisco-zta\nssm.exe' stop ZTNA-Client; Start-Sleep 2
& 'C:\Program Files\open-cisco-zta\nssm.exe' start ZTNA-Client
```

中间证书 AIA 下载（若未备份）：
```
http://ssepki-prd.pureca.cryptosvcs.cisco.com/ca-rest/public/v1/cacert?caid=40&caname=PROD%20Internal%20ZTNA%20Sub%20CA%201%20pca
```

## 验证清单

```bash
# fresh-process sync（关键：必须新进程，排除内存句柄假象）
open-cisco-zta.exe -c 'C:\ProgramData\open-cisco-zta\config' sync
# 期望 ConfigSync: 304 Not Modified

# 门户
curl -sk --proxy socks5h://127.0.0.1:1080 https://10.51.132.10:25000/portal/
# 期望 HTTP 200, MD5 fda01b76e631ebb8251b2882cf9be845

# 证书关联
certutil -store -v My <指纹>   # 期望 "密钥容器=942bacd4…" + "通过了签名测试"
```

## 本次实测结果（2026-12-07 11:00-11:15）

| 阶段 | 结果 |
|---|---|
| 卸载 ZTA MSI | exit 0，证书/blob/enrollment 全删，agent 服务消失 |
| 恢复 blob + cer + enrollment | certutil 列出 TPM key `942bacd4…` |
| repairstore | `密钥容器=942bacd4…` + `通过了签名测试` ✅ |
| 首次 fresh sync | ❌ `10054 远程主机强迫关闭`（中间证书缺失，只发 leaf） |
| 从 AIA 下载中间证书 + 导入 CA | DER 603 B，与原始一致 |
| 再次 fresh sync | ✅ **304 Not Modified**（连续 3 次） |
| 重启 ZTNA-Client 服务 | ✅ 门户 200/MD5 一致、posture 200 `{"stat":"OK"}`、CONNECT 200 |
| 卸载 Duo | ✅ 无 Duo 服务/目录，门户与 sync 仍全绿 |

**最终状态：ZTA MSI 已卸载、Duo 已卸载、仅 ZTNA-Client 服务运行，全流程自给自足。**

## 注意事项 / 风险

- 备份必须在卸载**之前**做；卸载后 blob 被删无法恢复（除非从更早备份拿）。
- blob 与 TPM 绑定，只能在同一台机器恢复；换机器需重新注册。
- 证书 2027-01-11 到期，到期后仍需 ACME 自签发（续期窗口自动化 id `b0a75e56` 在跑）。但卸不卸 ZTA 不影响这一点。
- Duo 不装回也行——posture 的 payload 由客户端本地采集生成（`posture_inventory` + `posture_payload`），用自有密钥在进程内 TPM 签名，已多次验证；不再依赖 Duo 桌面端进程内存或冻结的 payload 文件。
- 若 `repairstore` 后 fresh sync 报 10054，先查 `Cert:\LocalMachine\CA` 有没有中间证书。

## 残留服务定性：csc_vpnagent（2026-12-07 11:25 复核）

卸载 ZTA/Duo 后，服务层面只剩 **`csc_vpnagent`**（AnyConnect VPN 主程序 `{E0099D46-8D5D-4069-BE1A-1CEFEFAD9DF2}`）与我们的 **ZTNA-Client**。`csc_zta_agent` 与 3 个 Duo 服务全部消失，`Program Files (x86)\Duo Desktop` 目录也没了。`csc_vpnagent` **不是**目标清除对象（它是 VPN 组件，不属于 ZTNA/Duo），且经以下证据确认**不构成自给依赖、无自愈拉回 ZTA 风险**：

| 检查项 | 结果 | 含义 |
|---|---|---|
| Cisco AnyConnect 虚拟网卡 | `Disabled` | 无 VPN 隧道承载 |
| `10.51.0.0/16` 路由 / 到 `10.51.132.10` 的 Established 连接 | 无 | **不是内网访问底座**；门户经我们的 SOCKS5h 1080 数据面转发 |
| `csc_vpnagent` TCP 连接 | 仅 2 个本地 `Listen`（62825/62522） | 无 headend 会话，无法从服务端下载模块 |
| `VPNManifestClient.xml` | 只列 `VPNCore`，`action=install` | 组件清单**不含 ZTA 模块**，自愈只会重装 VPN 核心，不会拉回 ZTA |
| `UpdateComponentManifest.json` | 仅 downloader | 无 ZTA 条目 |

**可逆停服实验（11:30）**：`Stop-Service csc_vpnagent` 后，身份材料四项完好、门户 200/MD5 一致、fresh sync 304、posture 200 + 合成归因 200——证明运行时连它都不需要。实验后已恢复 `Running/Automatic`。

结论：**保留即可**（它是无关的 VPN 核心，卸载它反而可能影响其他 VPN 功能）；要"服务层面只剩我们的服务"也可以停用它，但不必要。

## 分发包加固（2026-12-07 11:35）

分发包随本次终态同步修正（旧版为 `C:\tmp\ztna-svc\open-cisco-zta-deploy.zip`，9.7 MB / 7 文件；标准化后由 `scripts/windows/build.ps1` 输出到 `C:\build\dist\open-cisco-zta-0.2.4-win-r1-<stamp>`）：

- `install.ps1`：删除被实测推翻的"卸载官方客户端后证书会存活"误导提示，改为**明确的卸载删证警告 + 指向本 SOP 的备份/恢复流程**；Duo 密钥目录降级标注为 legacy bootstrap（ZTA/Duo 卸载后已不存在）。
- `verify.ps1`：新增**第 8 节 IDENTITY MATERIAL**，动态检查 4 项恢复态身份材料（leaf 证书 / 中间 CA / TPM PCPKEY blob / enrollment `client_cert_alias`）——这是全流程自给最脆弱的环节，原脚本完全没验它。收尾语从"停 csc_zta_agent 20 分钟"改为"重启服务后 fresh-process sync 必须 304 + csc_zta_agent/Duo 必须不存在"。
- 全量验收：**21 OK / 0 FAIL / 1 WARN**（WARN 为日志尾部历史 posture 失败记录，非当前）。
- 长期自动化 `b0a75e56` 在新终态冒烟通过（容器从恢复的 enrollment 正确探测到 `942bacd4…`，窗口未开正确跳过矩阵）。

## csc_vpnagent / Duo 残留彻底清除（2026-12-07 11:45-12:05）

上节"保留即可"的结论已被用户决策推翻：要求服务层彻底只剩 `ZTNA-Client`。已用 `msiexec /x {E0099D46-...} /qn` 卸载 Cisco Secure Client - AnyConnect VPN 5.1.20.333（exit 0），并手动删除残留 `vpnva` 服务注册表键、`C:\Program Files (x86)\Cisco`、`C:\ProgramData\Cisco`、`C:\ProgramData\Duo\Keys`（30 个 Duo 密钥）和 `HKCU Run\Duo Desktop.exe`。备份在 `C:\tmp\anyconnect-duo-cleanup-backup-20261207_115205`。最终仅 `ZTNA-Client` Running，门户 200。注意：`vpnva64-6.sys`、`vpnva` 驱动键、Cisco PnP 设备、驱动包均已清空。

## 门户 407 = SSO 重认证（2026-12-07 14:00-14:20）

访问门户返回 000/407 且日志出现 `proxy requires SSO re-authentication (407)` / `current token was rejected or expired` 时，是服务端 `policy-based` 强制重认证（token payload 里 `reauth-trigger: policy-based`），**不是**证书/mTLS/posture 问题（这些仍 200/304）。新 token 实际上有 365 天有效期，但会被策略提前撤销。

注意：Windows 自带 curl 8.22 的 `--socks5-hostname` 参数**不生效**（会走直连导致误判"连不上"），测 ZTNA 代理必须用 `-x socks5h://127.0.0.1:1080`。

### 自动刷新（推荐，auth-watch + auto-reauth）

r1 起有两层自动机制：

- **auto-reauth**（`src/control/auto_reauth.rs`，默认开，`ZTA_AUTO_REAUTH=0` 关闭）：数据面收到 407 后自己去重、退避（5/10/20/30 分钟），并用 `WTSQueryUserToken` + `CreateProcessAsUserW` 把 `open-cisco-zta.exe reauth --timeout 900` 投递到已登录用户会话执行。服务本身在 session 0 没有桌面，所以浏览器这一步必须在用户会话里跑；持久化 profile 里的 IdP 会话通常能让它静默完成，需要 MFA 时会在用户桌面弹出登录页（给足 15 分钟人工操作，超时后按退避继续弹窗，不再一次性停摆）。
- **hold + replay**（`src/dataplane/mux.rs`，`ZTA_REPLAY_HOLD_SECS` 控制挂起时长，默认 90s）：收到 407 时不再立即把用户的 CONNECT 打断，而是把这次请求挂住，等 auto-reauth 换到新 token 后**用新 token 自动重放同一请求**——成功后用户根本感知不到发生过 407。仅当 `ZTA_AUTO_REAUTH` 开启、且还有重试预算时生效；挂起超时或无交互会话才如实报错。`ZTA_REPLAY_HOLD_SECS=0` 回到旧的"立即失败"行为。每次重试的请求头都从当前 token 重建，所以重放一定带的是刷新后的 `Proxy-Authorization`。
- **session-age refresh**（提前量默认 60 分钟，`ZTA_REAUTH_MARGIN_MINS` 改分钟数）：成功认证后读取新 token 的 `data.time-of-authn`，在 `time-of-authn + 24h - 提前量` 的时刻排一次静默 reauth，提前 1 小时弹出浏览器以便人工完成 Duo 登录。

  **不要再按 `exp` 排。** 早先的实现读 `exp`，这是一个实测过的错误：Cisco 下发的 `exp` 约在一年后，而代理会话在 `time-of-authn` 之后 **24 小时**就失效。现场对照 —— 最后一次成功 `21:09:41`，首次 407 `21:15:11`，`time-of-authn` 是前一天 `21:14:03`，相差 24 小时零 1 分；而此时 `exp` 仍指向 365 天后。按 `exp` 排的结果是：定时器睡到一年后，会话在 24 小时处静默死亡，直到有请求真正需要代理才暴露。`exp` 只在 token 没有 `time-of-authn` 时作为回退。

  407 始终立即触发、优先级高于定时器；失败沿用同一退避链。日志里主动刷新（无 407 参与）的完成行带 `(proactive)` 后缀，与 `407 detected` 驱动的刷新区分。
- **auth-watch**：`run` 模式下 spawn 的后台任务，每 3s 轮询配置目录下的 `proxy_auth_token_inbox.txt`，用于手工兜底：

1. 浏览器打开 `proxy_reauth_url.txt` 里的地址，完成企业 SSO 登录，等跳到 `login.ztna.sse.cisco.com/callback`。
2. 从浏览器 Cookie 复制 `AUTHCODE_SSO_JWT` 的值，**原样写入** `C:\ProgramData\open-cisco-zta\config\proxy_auth_token_inbox.txt`（ASCII、无换行也行）。
3. watch 自动检测 → decode `authorization_code` → 用 TPM 设备证书 mTLS 到 `client.ztna.sse.cisco.com/oauth2/v1/token` 交换 → 写入 `proxy_auth_token` → 运行中客户端下次请求自动重载；成功后 inbox 自动归档为 `.done-<unix_ts>`，失败则留文件每 3s 重试。

验证：`powershell -File packaging\windows\test-auth-watch.ps1 -CookieFile <你的cookie文件> -Portal <门户地址>`（仓库内脚本；检查 token 刷新、inbox 归档、门户 200）。日志 `C:\Program Files\open-cisco-zta\logs\service.log` 里搜 `auth-watch`。

### 手动刷新（备用）

```powershell
<TOKEN> | Set-Content -Path C:\tmp\sso_token.txt -Encoding ascii
& 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe' -c 'C:\ProgramData\open-cisco-zta\config' auth --token-file C:\tmp\sso_token.txt
```

技术边界（已实测，勿重复踩坑）：token 交换无 `refresh_token`（无法标准静默续期）；服务端锁定 `redirect_uri` 为 `login.ztna.sse.cisco.com/callback`（本地回调 400 拒绝）；Edge 158 cookie 库被进程独占锁死、无 CDP 端口（读不到浏览器 cookie）。因此"全自动无人值守"不可行，但写入 inbox 后无需再发 token 或敲命令。

## 证书到期续期（2026-12-10 更新为自动装回 store）

```powershell
# 只读检查（dry-run）
& 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe' -c 'C:\ProgramData\open-cisco-zta\config' renewal-status
# 手动生成候选证书（写入 client_cert_renewed.pem + client_key_renewed.pem）
& 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe' -c 'C:\ProgramData\open-cisco-zta\config' acme-renew
# 把候选装回 LocalMachine\MY 并校验（--dry-run 只校验不动 store）
& 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe' -c 'C:\ProgramData\open-cisco-zta\config' acme-install --dry-run
& 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe' -c 'C:\ProgramData\open-cisco-zta\config' acme-install
```

**设计边界（勿越界）**：
1. 续期由 Cisco CA 策略决定，全新设备 `rejectedIdentifier`，只有已有官方证书的 device 有机会。续期是 best-effort，验证前不要替换生产身份。
2. `acme-renew` 产出的是软件 PEM key/cert，**不是** TPM 身份。`acme-install` 会把这一对以**不可导出**的 PFX 方式导入 `LocalMachine\MY`（`certutil -importpfx My ... NoExport`），私钥落在 Software KSP 里，因此新身份的私钥不再受 TPM 保护——这是拿"自动续期"换来的取舍，安全策略不接受时请设 `ZTA_AUTO_INSTALL_RENEWED=0` 只生成候选。
3. 安装前会把 store 里所有 ZTNA 叶子证书导出到 `<config>\identity-backup\<unix-time>\`（只有公钥证书可导出）。安装后按数据面同一查找路径校验；新证书没胜出就自动 `certutil -delstore` 回滚，旧身份不受影响。
4. 守护进程默认只检测+告警；设 `ZTA_AUTO_RENEW=1` 才在窗口内自动续期（退避 30min→12h，状态存 `renewal_state.json`）。`ZTA_AUTO_INSTALL_RENEWED` 默认跟随 `ZTA_AUTO_RENEW`，显式设 `0` 可只生成候选。`ZTA_RENEW_WINDOW_DAYS` 可调窗口（默认 30）。
5. 新证书在**下一次重建隧道**时生效；守护进程安装成功后会主动丢弃缓存连接，因此不必重启服务。
6. 新机器仍需官方登记一次拿证书——`tpm-create-key` 只解决 DHA 注册，不解决 ACME 签发（`docs/tpm-computer-key.md`）。此边界已固化，不再反复攻 ACME。
