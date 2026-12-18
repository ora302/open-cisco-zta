# macOS 远程复用 TPM 身份（`cert_source = "remote"`）

有些租户只给 Windows 设备签发了 ZTNA 证书，而私钥在 TPM/CNG 里不可导出；同时
macOS 的独立客户端会在 `dhaEnrollInit` 被 `400 unsupported OS` 拒绝，在 ACME 又被
`rejectedIdentifier` 拒绝。此时客户端侧唯一能闭环的做法不是伪造证书，而是**把 TLS
签名委托给持有私钥的那台机器**：私钥始终留在 TPM，Mac 只拿到签名结果。

管理员必须明确批准“同一设备身份从第二台主机使用”。该模式不是默认行为，只有
`cert_source = "remote"` 才启用。

## 1. 结构

```
macOS open-cisco-zta                          Windows（私钥所在主机）
  rustls ClientConfig
   ├─ client chain: CN=urn:cisco:sse:ztna:deviceid:<id>
   └─ RemoteSigningKey
        │  frame: u32 LE len | CertificateVerify message
        └── ssh -p <port> <user>@<host> ──► powershell signer-serve.ps1
                                              └─ ECDsaCng.SignHash(SHA-256(msg))
        ◄── frame: u32 LE len | 64-byte P1363 signature
  验证签名后才能交给 rustls
```

- 数据面（HTTP/2）和 ConfigSync（HTTP/1.1）走同一条签名通道。
- 407 换 token 也走同一条：`exchange_auth_code` / `probe_grant` 在
  `cert_source=remote` 时使用远程身份。
- Mac 侧对每个签名都用 leaf 公钥 `verify_prehash` 校验；通道损坏或 helper 被替换
  会让握手失败，而不是产生一个无效的 `CertificateVerify`。

## 2. 前置条件

1. 私钥所在主机（Windows）上的 ZTNA 证书仍在有效期内，且 `enrollment.json` 里的
   `cert_thumbprint` 指向它。`find_ztna_cert` 会在续期后优先选最新证书，因此
   helper 必须按 thumbprint 精确选钥。
2. 运行 `signer-serve.ps1` 的账户能访问该证书的私钥：
   - `LocalMachine\My` 里的 CNG 私钥通常允许 `SYSTEM` 和 `Administrators`；
   - 通过 SSH 以管理员身份登录（High integrity）即可，实测
     `ECDsaCertificateExtensions::GetECDsaPrivateKey` 返回 `ECDsaCng`；
   - 若私钥 ACL 不允许该账户，改为用 SYSTEM 计划任务运行 helper，并通过
     `ssh -L` 转发本地端口。
3. `ssh` 免交互登录（BatchMode）可用。

## 3. 部署 helper

```powershell
# 在私钥主机上
scp signer-serve.ps1 <user>@<host>:'C:/ProgramData/open-cisco-zta/signer-serve.ps1'
```

脚本只接受 `-Thumbprint`，从 `LocalMachine\My` 精确选择证书，读取
`u32 LE` 长度帧，返回 64 字节 P1363 签名（P-256）。它不导出、不持久化密钥。

## 4. 准备 Mac 的证书链

leaf 必须与 helper 使用的 thumbprint 一致。不要直接使用
`official_leaf.pem`——它可能是旧证书；从证书库导出当前 thumbprint 对应的那张：

```powershell
$c = Get-Item Cert:\LocalMachine\My\<THUMBPRINT>
$b64 = [Convert]::ToBase64String($c.RawData, 'InsertLineBreaks')
"-----BEGIN CERTIFICATE-----`n$b64`n-----END CERTIFICATE-----" |
  Set-Content -Encoding ascii C:\ProgramData\open-cisco-zta\remote_leaf.pem
```

在 Mac 上把 leaf 与同一 Sub CA 拼接（Mac 现有 `client_cert.pem` 的第 2 张证书就是
`PROD Internal ZTNA Sub CA 1 pca`）：

```bash
cp ~/.config/open-cisco-zta/client_cert.pem \
   ~/.config/open-cisco-zta/client_cert.pem.bak-$(date +%s)
scp -P 8022 <user>@<host>:'C:/ProgramData/open-cisco-zta/remote_leaf.pem' /tmp/remote_leaf.pem
awk '/BEGIN CERTIFICATE/{n++} n==2' ~/.config/open-cisco-zta/client_cert.pem.bak-* > /tmp/subca.pem
cat /tmp/remote_leaf.pem /tmp/subca.pem > ~/.config/open-cisco-zta/client_cert.pem
```

## 5. `enrollment.json`

```json
{
  "org_id": "<org_id>",
  "duo_device_id": "<duo_device_id>",
  "ztna_device_id": "<device_id>",
  "user_id": "<user_id>",
  "config_sync_url": "https://proxy-<org_id>.zpc.sse.cisco.com/.well-known/zta-config/cisco/v2",
  "cert_source": "remote",
  "cert_thumbprint": "<sha1_thumbprint>",
  "os_profile": "windows",
  "remote_signer": "user@host:8022",
  "remote_signer_script": "C:\\ProgramData\\open-cisco-zta\\signer-serve.ps1",
  "remote_signer_thumbprint": "<sha1_thumbprint>"
}
```

- `os_profile` 必须与设备记录一致（通常是 `windows`）：ConfigSync 和
  `x-acidex-*` 头描述的是那台持有身份的机器。
- `client_cert_file` / `client_key_file` 不需要修改；`client_key.pem` 可以不存在。
- `remote_signer_thumbprint` 省略时回退到 `cert_thumbprint`。

## 6. 运行

```bash
open-cisco-zta run --proxy-only --socks-addr 127.0.0.1:1080 --no-ipv6
```

启动时会在后台预热签名通道（一次 `prewarm`，不阻塞启动）。日志应出现：

```
Using remote mTLS identity: cert .../client_cert.pem via user@host
Using remote (SSH-delegated) TPM identity for mTLS
```

407 的浏览器捕获在 macOS 上同样可用（`reauth` 会拉起一个专用的 Chromium
profile 并等待 `AUTHCODE_SSO_JWT`）；本机没有 Chromium 家族浏览器时，用
`auth` 粘贴 `AUTHCODE_SSO_JWT`，或 `reauth --no-browser` 走手动路径。

## 7. posture 归谁

`cert_source = "remote"` 时客户端**不启动**本地 `posture_report`：设备记录属于私钥
主机，由那台机器上的官方客户端（或本项目的 Windows 服务）维持 posture。让 Mac
用本机事实给 Windows 设备 ID 报 posture 会自相矛盾，服务端也会按不同的 OS 判决。

代价：私钥主机的 posture keepalive 必须保持运行。只要设备记录还在有效窗口内，
Mac 的数据面不依赖 Windows 客户端建立连接，只依赖它在握手时能签名。

## 8. 失败模式与排查

| 现象 | 原因 | 处理 |
|---|---|---|
| `remote signer prewarm failed` + `ssh` 错误 | SSH 不可达 / 密钥不可用 | 先跑 `ssh -p <port> <user>@<host> "powershell -File ...signer-serve.ps1 -Thumbprint <hex>"` 手工验证 |
| `certificate ... has no accessible ECDsa private key` | helper 账户没有私钥 ACL | 用 SYSTEM 计划任务运行，或调整 ACL；不要导出私钥 |
| `remote signature rejected` | leaf 与 helper 选的 thumbprint 不一致 | 重新导出 leaf；检查 `remote_signer_thumbprint` |
| 握手 403/401，日志显示身份正确 | 租户按源 IP/会话绑定设备 | 停掉私钥主机的数据面（保留 posture），或回退 SSH 隧道 |
| 续期后握手失败 | Mac 的 leaf 过期，helper 已选新证书 | 重新导出 leaf，更新 `cert_thumbprint` |

## 9. 验证

```bash
# 构建与单测
cargo test --release

# 签名通道（在 Mac 上构造一帧，用 leaf 公钥校验）
# 参考 packaging/windows/signer-serve.ps1 的帧格式；返回 64 字节 P1363

# 端到端
curl -s -o /dev/null -w '%{http_code}\n' -x socks5h://127.0.0.1:1080 \
  http://<portal-host>:443/portal-web/
open-cisco-zta status   # ConfigSync 200/304、cert source、flow 计数
```
