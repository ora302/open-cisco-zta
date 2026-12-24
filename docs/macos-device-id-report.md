# macOS 客户端如何上报设备标识（`csc_zta_agent` 5.1.20.333 逆向结论）

这份文档回答一个问题：**官方 macOS ZTNA 客户端在注册与姿态上报时，究竟用什么标识「这台设备」？**

答案决定了我们在 macOS 上能不能复刻它的行为，也决定 `DHA unsupported OS` 这类报错该往哪里归因。

## 样本来源

从官方发行包中就地提取，全程未挂载、未运行 macOS 代码：

| 层 | 工具 | 结果 |
|---|---|---|
| `cisco-secure-client-macos-5.1.20.333-predeploy-k9.dmg` | `zword inspect` + `materialize-dmg-volume 4` | 227,897,344 B HFS+ 卷 |
| HFS+ 卷 | `hfs-catalog` → `materialize-hfs-file` | `Cisco Secure Client.pkg`，223,663,713 B |
| xar 归档 | 解析 TOC（头 28 B，zlib，53,219 B） | `zta_module.pkg/Payload`，29,368,830 B |
| cpio（odc） | `bsdtar -xf` | 71,501,824 B 文件树 |
| Mach-O | `zword macho-slice-select 1`（arm64） | `csc_zta_agent`，15,035,136 B |

产物路径：`payload/opt/cisco/secureclient/zta/bin/Cisco Secure Client - Zero Trust Access.app/Contents/MacOS/csc_zta_agent`。
Universal 二进制（x86_64 `0x1000007` / arm64 `0x100000C`），本次分析固定 arm64 slice（`binary_id` 前缀 `29808040`）。

## 结论一：设备标识不是 UUID 本身，是 UUID 的 SHA-1

取值链一共四层，每一层都有可核对的符号或字符串：

```
IOPlatformExpertDevice            (IOServiceMatching)
  └─ CFSTR("IOPlatformUUID")      (IORegistryEntryCreateCFProperty)
       └─ COpenSSLHash::HashString(sha1)
            └─ AnyConnectDeviceID::GetDeviceUniqueIDHash
```

反证方式：`gethostuuid` 在符号表里只有**一个**调用者 `0x1000e1ac0`，那条路径读的是 `pread(fd, buf, 0x411, 0)`（1,041 B）后与内嵌 UUID 逐字节比较，属于磁盘标识校验，**不参与注册上报**。真正喂给注册请求的是 `AnyConnectDeviceID.cpp` 这条链。

**`AnyConnectDeviceID` 这个类名是关键**：macOS ZTNA 客户端复用了 AnyConnect 时代的设备唯一 ID 算法（`GetDeviceUniqueIDHash`，源文件 `src/common2/device/AnyConnectDeviceID.cpp`，错误串 `COpenSSLHash::HashString returned error `）。也就是说这不是 ZTNA 新设计的标识，是**继承来的**。

## 结论二：注册请求的字段结构

`actionSendDeviceRegRequest`（`0x100562fcc`，源文件 `src/agent/enrollment/SSEZtnaEnroller.cpp`）构造的注册体：

```json
{
  "client_generated_id": "...",
  "module_type_id": "...",
  "module_independent_device_id": "...",
  "timestamp": "..."
}
```

关键点：**`client_generated_id` 是客户端自己生成的**。服务端不分配主键，只做登记。这解释了为什么重新 `enroll` 会换出一个新 device id —— 新生成就得到新值，没有回写。

失败分支抛 `failed to generate device ID: `（`0x100c6b584`）后接 `std::error_code`，最终 `throw runtime_error("failed to generate device ID")`。

## 结论三：DHA 姿态上报的设备指纹是另一套，且字段全在里面

`0x1007fdb08`（源文件 `src/agent/posture/dha/DhaPostureClient.cpp` 一侧，boost::json 序列化）构造的姿态上报体：

```json
{
  "system": {
    "hostname": "...", "os": "...", "arch": "...",
    "hardware_vendor": "...", "hardware_model": "...", "hardware_serial": "...",
    "global_udid": "...", "te_machine_id": "...",
    "udid": "...", "private_ip": "...", "logon_user_count": 0
  },
  "client": { "name": "...", "version": "...", "platform": "...",
              "sub_name": "...", "sub_version": "...", "sub_platform": "..." },
  "network": { ... },
  "user": { ... }
}
```

取值实现可逐条对应：

| 字段 | 实际来源 | 地址 |
|---|---|---|
| `hardware_serial` | `IOPlatformExpertDevice` → `CFSTR("IOPlatformSerialNumber")` → `[NSString UTF8String]` | `0x100869560` |
| `udid` / `global_udid` | 同服务 → `CFSTR("IOPlatformUUID")` | `0x10086971c` |
| `hardware_vendor` / `hardware_model` | 同类 IOKit 属性读取（第三个调用点） | `0x10093722c` 内 |

**注意这里有 `hardware_serial`。** 这是 macOS 客户端主动上报的硬件序列号，明文，不走哈希。注册用的 `client_generated_id` 走了 SHA-1，但姿态上报里的序列号没有。

## 结论四：macOS 的姿态层只有 DHA 一根管道

整个 `src/agent/posture/` 目录在二进制里只留下 **5 个**源文件路径：

```
IPostureCallbacks.h
common/PostureClientConfiguration.cpp
dha/DhaPostureClient.cpp
dha/DhaPostureClient.h
dha/DhaPostureClientFactory.cpp
```

对应的类名：`CDhaPostureClient`、`CDhaPostureClientFactory`、`DataplanePostureHandler`、`PostureResponseStatusCategory`、`PostureNoHardwareSecurityError`。

而按已知 macOS 安全检查概念逐个检索，**全部零命中**：

`firewall` / `FileVault` / `SIP` / `csrutil` / `disk_encryption` / `screen_lock` / `antivirus` / `Defender` / `osquery`

对比 Windows 版 `csc_zta_agent.exe` 有完整的 CNG/TPM/Duo/证书链姿态签名体系，macOS 版**没有本地检查器**。它不做「防火墙开没开」这种判断，只负责向 DHA 服务注册、回报、排队（`PosturePending`）。

`unsupported_os` / `UnsupportedOS` / `os_type` / `device_type` / `PostureResponse` 这些串在二进制里**一个都没有**。所以 `DHA unsupported OS` 不是客户端说的话，是服务端返回的错误码被原样转述。

## 对我们的意义

1. **2026-12-24 修订：此前把 `unsupported OS` 归为“租户平台能力边界、客户端无解”的结论已撤回。** 官方 macOS 客户端在同一租户可以注册成功；对比 arm64 二进制里的 `ZtnaClientInfoRetriever`、`OsInfoRetriever`、`Acidex` 序列化函数后确认，Rust 版本此前发的是混合了 Linux/Windows 拼写的载荷：`client.platform=mac-aarch64`、`os.name=macOS`、`os.arch=aarch64`、`os.platform=mac`、`client.version=5.1.17.5300`、`client.global_udid` 未经 SHA-1。官方值分别是 `mac-arm`（Intel 为 `mac-intel`）、`Mac OS X`、`arm64`、`darwin`、`5.1.20.7023`、`SHA1(IOPlatformUUID)` 大写 hex。2026-12-13 的字段矩阵虽然尝试过若干词，但没有按官方整组精确值一起发送，不能据此推出“服务端不读这些字段”。

   官方 macOS 仍没有本地 FileVault/防火墙姿态检查器；租户若下发 Windows 专属检查项，可能确实无法满足。但“官方 Mac 注册成功而 Rust 客户端 `unsupported OS`”这一现象首先由上述载荷字段错配解释。`--os-profile windows` 的旧 workaround 会伪造 Windows 硬件并破坏后续设备身份一致性，不应再作为 macOS 默认路径。
2. **设备标识必须复刻 SHA-1(IOPlatformUUID) 这个算法**，否则同一台机器在不同实现下会被登记成两个设备。这条对我们在 macOS 上做身份对齐是硬约束。
3. **`client_generated_id` 由客户端生成**，所以「换实现 = 换设备 id」是必然的，除非刻意复用同一条哈希链。Windows 侧遇到的 `done_jwt` 与 `enrollment.json` 生成代不匹配（见 `posture-400-identity-generation.md`），在 macOS 上会是同一个问题的另一种表现。

## 结论五：输出编码是**大写 hex，40 字符**

这一层是 `COpenSSLHash::HashString`（`sub_10088b060`，`src/common2/crypto/Hash.cpp`）内部的最后一步，可逐指令核对。

**编码循环**（`0x10088b060` 内，紧接 `DigestFinal` 之后）：

```c
/* v126 = 摘要长度；sp-0xc0 = 摘要原始字节 */
if (v125 != 0) {
    v127 = sp - 0x100;                       /* 指向原始摘要 */
    while (true) {
        uint64_t v128 = *(uint8_t*)v127;     /* b = 一个字节 */
        uint64_t v129 = *(uint64_t*)(sp - 0x1a0);   /* x3 = 出参数 std::string* */
        uint64_t v130 = *(uint8_t*)((v128 & 0xf) + 0x100c20a00);  /* 低 4 位 */
        push_back(v129, *(uint8_t*)((v128 >> 4) + 0x100c20a00));  /* 高 4 位先 */
        push_back(v129, v130);                                   /* 低 4 位后 */
        v127 = v127 + 1;
        if (v126 == 1) break;
        v126 = v126 - 1;
    }
}
```

两个特征同时确认：

1. **高半字节先出**（`b >> 4` 在 `b & 0xf` 之前），即正常的、网络序的十六进制。
2. **查表基址 `0x100c20a00`** 的 16 字节内容是：

```
$ read-native-bytes 0x100c20a00 --length 32
0123456789ABCDEF\x00<NULL>\x00crypto/b
              ^
              表到 'F' 结束，后面就是别的字符串
```

即 **`0123456789ABCDEF` —— 大写**。表只有 16 字节，`0x100c20a10` 起就是 `\x00<NULL>\x00crypto/bio/...`，没有小写变体。

**交叉验证**：同一基址在二进制里被至少三个函数引用。除 `HashString` 外，`0x1004c31b8`（`\xHH` 字符串转义）用的是**完全相同**的两行——`(v5 >> 4) + 0x100c20a00` 与 `(v5 & 0xf) + 0x100c20a00`。这是全局共用的 hex 表，不是局部特例。

二进制里确实存在 10 处 `0123456789abcdef` 小写串，但它们分别属于 OpenSSL 内部、boost filesystem 和解析器，**基址都不是 `0x100c20a00`**，与本链路无关。

### 所以设备标识的确切形态是

```
client_generated_id = uppercase_hex( SHA1( IOPlatformUUID_UTF8 ) )
                    = 40 个大写十六进制字符
```

例：`IOPlatformUUID` = `7B2C9F4A-1D3E-5A6B-8C7D-9E0F1A2B3C4D`（含连字符，36 字符 UTF-8），
做 SHA-1 后取二十字节摘要，输出形如 `4A1F...E9`（40 字符大写）。

**两个容易踩的点：**

- **连字符参与哈希**。取的是 `CFSTR("IOPlatformUUID")` 经 `[NSString UTF8String]` 得到的完整字符串，**不剥离 `-`**，也不转小写。
- **大写**。Windows 侧若用 `format!("{:x}")` 会得到小写，服务端会认成另一个设备。

## 未验证项

- 姿态上报体的 `network` / `user` 两个子对象字段未展开（本次只追设备标识）。
- `te_machine_id` 的取值来源未追（它不是 IOKit 属性，可能是 ThousandEyes 组件的自有标识）。
- 上述结论来自静态分析，未在真机 macOS 上抓包比对。编码部分有三个独立证据（编码循环、表内容、跨函数交叉验证），可信度最高；`client_generated_id` 是否原样透传、有无二次包装，需要抓一次真实注册请求才能最终确认。

## 实现状态（2026-12-24）

`commands/enrollment.rs` 的首次注册/`dev-reg` 新设备路径已按本报告实现：

```
IOPlatformUUID (ioreg -rd1 -c IOPlatformExpertDevice)
  -> SHA1(UTF-8 bytes, hyphens kept)
  -> uppercase hex, 40 chars
  -> client_generated_id
```

Windows/Linux 仍使用随机 UUID v4。macOS 的 `AcidexPayload` 中，`system.udid`
保持原始 `IOPlatformUUID`（带连字符），`client.global_udid` 使用上述 SHA-1 大写
结果；二者是不同字段，不能互相代替。`ZtnaClientInfoRetriever` 还给出官方 Acidex
常量的其余差异：

| 字段 | 官方 macOS arm64 值 | Rust 旧值 |
|---|---|---|
| `client.name` | `Zero Trust Access` | 相同 |
| `client.version` | `5.1.20.7023` | `5.1.17.5300` |
| `client.platform` | `mac-arm`（Intel 为 `mac-intel`） | `mac-aarch64` |
| `os.name` | `Mac OS X` | `macOS` |
| `os.version` | `NSProcessInfo.operatingSystemVersion` 的 `major.minor.patch` | `sw_vers` 原串，可能少 patch |
| `os.arch` | `arm64` | `aarch64` |
| `os.platform` | `darwin` | `mac` |

这些值已按反编译结果修正到 `plugins/acidex.rs`。旧值很可能是 DHA 将 Rust 客户端
判为 unsupported OS 的直接原因：平台白名单按官方常量做精确字符串匹配，而不是
接受任意合法的 OS 描述。真机注册请求的抓包对照仍待完成。
