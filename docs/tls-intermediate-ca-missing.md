# 中间 CA 缺失导致 mTLS 全线失败（`UnknownCA`）

这份文档来自一次真实排查：客户端进程活着、配置齐全、令牌未过期，但**每一个** mTLS 连接都
被代理端以 `received fatal alert: UnknownCA` 拒绝。根因是 `LocalMachine\CA` 里少了那张签发
客户端证书的中间 CA，客户端因此只发出叶子证书。

记下来是因为两件事值得复用：一是**证书自己带着取回中间 CA 的地址**，不需要去别的机器拷文件；
二是这类故障在日志里长得像"证书坏了"，而实际证书完全有效，只是链没发全。

## 0. 先看结论

| 层 | 现象 | 判定方法 | 结论 |
| :-- | :-- | :-- | :-- |
| TCP / TLS 建连 | 连接能建立，随即被 RST 或收到 alert | `openssl s_client` 看 `Verify return code` | 建连正常，失败在**握手**阶段 |
| 客户端证书 | 证书有效、私钥在、未过期 | `renewal-status`、`certlm.msc` | **证书完全有效**（到期 2027-01-11） |
| **证书链** | 代理端回 `UnknownCA` | 查 `LocalMachine\CA` 是否有 issuer | **根因：中间 CA 不在本机** |
| 服务端策略 | `403 compliance_issue` | 修好链之后再看 | 独立的第二个问题，见 §5 |

**关键判别器：`UnknownCA` 是代理端不认我们的链，不是我们不认代理的证书。**

- `UnknownCA`（fatal alert）→ 我们发出去的证书链不完整，代理无法把叶子连到受信根
- `certificate verify failed` / `Verify return code: 20`（本地报）→ 是我们不认对方的证书

两者方向相反，修法完全不同。只看 `curl` 的报错很容易混淆，必须看 alert 是谁发的。

## 1. 实测记录

排查时拿到的事实（命令输出，不是推测）：

```
# 现象：所有 mTLS 连接统一失败
$ open-cisco-zta.exe -c "C:\ProgramData\open-cisco-zta\config" sync
INFO  open_cisco_zta::control::sync: Connecting to ConfigSync server proxy-8431660.zpc.sse.cisco.com:443 (mTLS)
INFO  open_cisco_zta::crypto::rustls_cng: ZTNA client identity: EC curve P256, cert A2491960E93263816259C3C46EADF4EA54ECCE20
ConfigSync error: received fatal alert: UnknownCA
```

```
# 失败次数：254 次，首次出现在配置刚被改动之后
$ grep -c "UnknownCA" service.log
254

# 时间线：22:16 还正常，22:24 开始全断
2026-12-10T22:16:08  SOCKS5 request for 10.16.185.157:22 ... (正常)
2026-12-10T22:24:54  ... UnknownCA (首次)
```

```
# 证书本身：有效、私钥在、到期日很远
$ renewal-status
  cert expires in 31 day(s) [OK]; window=30d; source=windows-store; device=1000000028d817dd
```

```
# 关键证据：issuer 不在本机任何存储里
$ openssl x509 -in official_leaf.pem -noout -subject -issuer
subject=CN=urn:cisco:sse:ztna:deviceid:1000000028d817dd
issuer=CN=PROD Internal ZTNA Sub CA 1 pca, OU=Internal, O=Cisco

$ # LocalMachine\CA 只有 6 张证书，全是 Windows 自带的
$ Get-ChildItem Cert:\LocalMachine\CA | Measure-Object | Select -Expand Count
6
```

## 2. 为什么代码只发了叶子证书

`src/crypto/rustls_cng.rs` 的 `client_cert_chain()` 负责组链，它只在
`LocalMachine\CA` 里按 subject 找到 issuer 时才把它追加进去：

```rust
fn client_cert_chain(cert: &CertContext) -> Vec<CertificateDer<'static>> {
    let mut chain = vec![CertificateDer::from(cert.to_der().to_vec())];
    // ...
    if let Ok(store) = CertStore::open_local_machine("CA") {
        // 找不到 issuer 就退出，chain 里只剩叶子
    }
    chain
}
```

`find_issuer_der()`（`schannel_identity.rs`）搜索 `CA` / `MY` / `Root` 三个存储，
三个都没有，于是 `--intermediate-cert` 也没法自动补齐。

这段逻辑本身是"尽力而为"的：链不全不算错误，照常继续握手。所以在本地没有任何报错，
只有对端会拒绝。这正是这个故障难查的地方——客户端侧一切"正常"。

## 3. 恢复途径：证书自己带着下载地址

叶子证书的 `Authority Information Access` 扩展里就有 CA Issuers 地址：

```
$ openssl x509 -in official_leaf.pem -noout -text | grep -A3 "Authority Information Access"
            Authority Information Access:
                OCSP - URI:http://ssepki-prd.pureca.cryptosvcs.cisco.com/va-ocsp-responder/public/ocsp
                CA Issuers - URI:http://ssepki-prd.pureca.cryptosvcs.cisco.com/ca-rest/public/v1/cacert?caid=40&caname=PROD%20Internal%20ZTNA%20Sub%20CA%201%20pca
```

直接取：

```bash
curl -sS -o subca.pem \
  "http://ssepki-prd.pureca.cryptosvcs.cisco.com/ca-rest/public/v1/cacert?caid=40&caname=PROD%20Internal%20ZTNA%20Sub%20CA%201%20pca"
```

**装之前必须校验 AKI 与 SKI 一致**，否则等于把一个无关的 CA 塞进信任存储：

```bash
# 叶子证书的 Authority Key Identifier
openssl x509 -in official_leaf.pem -noout -text | grep -A1 "Authority Key Identifier" | tail -1
#   9B:D4:ED:68:47:64:3E:92:BB:A6:93:AC:BB:21:C7:56:22:80:45:FD

# 中间 CA 的 Subject Key Identifier
openssl x509 -in subca.pem -noout -text | grep -A1 "Subject Key Identifier" | tail -1
#   9B:D4:ED:68:47:64:3E:92:BB:A6:93:AC:BB:21:C7:56:22:80:45:FD
```

两者相同才说明签名关系成立。取回的证书应当长这样：

```
subject=O=Cisco, OU=Internal, CN=PROD Internal ZTNA Sub CA 1 pca
issuer=O=Cisco, OU=Circinus, CN=Cisco Secure Edge Intermediate CA
notBefore=Mar 25 03:17:54 2025 GMT
notAfter =Mar 25 03:17:50 2035 GMT
```

装进机器级中间证书存储（需要管理员权限）：

```powershell
Import-Certificate -FilePath subca.pem -CertStoreLocation Cert:\LocalMachine\CA
```

## 4. 验证顺序

装完**先不要重启服务**，用单条命令验证，失败时容易回退：

```bash
# 1. mTLS 是否恢复：不要出现 UnknownCA
open-cisco-zta.exe -c "C:\ProgramData\open-cisco-zta\config" sync
#   期望：ConfigSync: 304 Not Modified

# 2. 令牌交换是否恢复（同样走 mTLS 设备身份）
open-cisco-zta.exe -c "C:\ProgramData\open-cisco-zta\config" reauth
#   期望：SSO token exchange response: status=200
```

实测结果：

```
修复前  UnknownCA × 254
修复后  UnknownCA × 0（服务重启后统计）
        ConfigSync: 304 Not Modified
        SSO token exchange response: status=200
```

## 5. 链修好不等于业务通了

`UnknownCA` 消失后，连接才真正走到策略层，此时暴露出**完全独立的第二个问题**：

```
CONNECT response status for 10.51.115.22:25000: 403 Forbidden
  proxy-status: error="compliance_issue"
  zta_details="<redacted-jwt>"
```

`403` + `compliance_issue` 表示**令牌已被接受，是策略判决**，客户端改不了。
它的成因是 posture 报不上来：

```
WARN posture: report failed: HTTP 400 Bad Request:
  {"errors": [{"code": 400001, "error": "INVALID_BASE64_PAYLOAD",
               "message": "Payload does not match signature"}], "stat": "FAIL"}
```

这两件事必须分开处理。把 `403` 当成链的问题继续修，会一直在错误的方向上打转。

判断 posture 失败是"密钥不对"还是"身份不对"，看这一行：

```
Error: computer key for device 1000000028e58cc7 not found:
  expected privatekey-zo-1000000028e58cc7-8431660 in ...\posture-keys
```

**上报声称的设备 ID 与本机实际持有的密钥设备 ID 不一致**时，是身份世代错配，
不是签名算法问题。这类错配换密钥内容无解，必须让两端回到同一个设备记录。

## 6. 顺带发现：本机二进制可能是旧的

排查中遇到一个独立问题，值得单独记：

```
旧二进制: computer key : zo-selftest-000000            ← 自测密钥，必然签名失败
新二进制: computer key : zo-1000000028d817dd-8431660   ← 真密钥
```

`6270443`（"stop selecting the TPM self-test key as the computer key"）的修复只存在于源码，
`C:\Program Files` 下的安装产物是旧构建。安装过的客户端不会因为仓库更新而自动变新，
排查任何"签名不对"的问题前，先确认运行的是哪个构建：

```powershell
(Get-Item "C:\Program Files\open-cisco-zta\open-cisco-zta.exe").LastWriteTime
```

## 7. 排查清单

按顺序做，每一步都能独立判定：

1. **看 alert 是谁发的**。`received fatal alert: UnknownCA` → 我们的链不全；
   `certificate verify failed` → 对方的证书不被我们接受。
2. **确认证书本身有效**：`renewal-status`，看到期日与 `source=windows-store`。
3. **查 issuer 是否在本机**：`Get-ChildItem Cert:\LocalMachine\CA`，对照叶子的 issuer。
4. **校验 AKI == SKI**，再从 AIA 取回，不要凭 CN 猜。
5. **装完先跑 `sync` 单条验证**，通了再重启服务。
6. **链通了才看 `403`**，此时 `proxy-status` 才是真正要解决的问题。
7. **确认二进制时间戳**，排除"修复没装上"。
