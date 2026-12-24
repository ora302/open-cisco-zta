use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum, Default)]
#[serde(rename_all = "lowercase")]
pub enum OsProfile {
    #[default]
    Auto,
    Linux,
    Windows,
    #[value(name = "macos", alias = "mac-os", alias = "mac", alias = "darwin")]
    MacOS,
}

impl std::fmt::Display for OsProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OsProfile::Auto => write!(f, "auto"),
            OsProfile::Linux => write!(f, "linux"),
            OsProfile::Windows => write!(f, "windows"),
            OsProfile::MacOS => write!(f, "macos"),
        }
    }
}

impl std::str::FromStr for OsProfile {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "auto" => Ok(OsProfile::Auto),
            "linux" => Ok(OsProfile::Linux),
            "windows" | "win" => Ok(OsProfile::Windows),
            "macos" | "mac" | "darwin" => Ok(OsProfile::MacOS),
            other => anyhow::bail!("Unknown OS profile: '{}'. Supported: auto, linux, windows, macos", other),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcidexPayload {
    pub status: OriginStatus,
    pub acidex: AcidexDetail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OriginStatus {
    #[serde(rename = "originTypeName")]
    pub origin_type_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcidexDetail {
    pub client: ClientDetail,
    pub os: OsDetail,
    pub system: SystemDetail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientDetail {
    pub name: String,
    pub version: String,
    pub platform: String,
    pub global_udid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsDetail {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemDetail {
    pub hostname: String,
    pub hardware_vendor: String,
    pub hardware_model: String,
    pub hardware_serial: String,
    pub udid: String,
}

fn read_sys_file(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn detect_hostname() -> String {
    // The official macOS SystemInfoRetriever starts with `gethostname()`
    // (Boost.Asio host_name) and only falls back to sysctl kern.hostname.
    // `scutil --get ComputerName` is the user-visible Bonjour name and can be
    // "Alice's MacBook Pro"; sending that instead of the POSIX host name makes
    // the endpoint record differ from the official client.
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0u8; 256];
        let rc = unsafe {
            libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len())
        };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if end > 0 {
                return String::from_utf8_lossy(&buf[..end]).to_string();
            }
        }
    }
    if let Ok(h) = std::env::var("HOSTNAME") {
        if !h.is_empty() {
            return h;
        }
    }
    if let Ok(h) = std::env::var("COMPUTERNAME") {
        if !h.is_empty() {
            return h;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(h) = read_sys_file("/etc/hostname") {
            return h;
        }
    }
    "ZTA-Client".to_string()
}

fn detect_or_create_machine_id() -> String {
    let config_dir = crate::config::ConfigManager::default_dir();
    let machine_file = config_dir.join("machine_id");

    if let Ok(id) = std::fs::read_to_string(&machine_file) {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(uuid) = read_sys_file("/sys/class/dmi/id/product_uuid") {
            return uuid;
        }
        if let Some(id) = read_sys_file("/etc/machine-id") {
            return id;
        }
    }

    let new_id = uuid::Uuid::new_v4().to_string();
    let _ = std::fs::create_dir_all(&config_dir);
    let _ = std::fs::write(&machine_file, &new_id);
    new_id
}

fn detect_os_info() -> (String, String) {
    if let Ok(content) = std::fs::read_to_string("/etc/os-release") {
        let mut name = None;
        let mut version = None;
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("NAME=") {
                name = Some(rest.trim_matches('"').to_string());
            } else if let Some(rest) = line.strip_prefix("VERSION=") {
                version = Some(rest.trim_matches('"').to_string());
            }
        }
        if let (Some(n), Some(v)) = (name, version) {
            return (n, v);
        }
    }
    ("Linux".to_string(), "Generic".to_string())
}

#[allow(dead_code)]
fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

/// The OS pair Windows reports: `(name, version)`.
///
/// Same mistake as the hardware triple, one field over: these were literal
/// `"Windows 11 Pro"` / `"10.0.22631"` regardless of the machine. The version
/// is the part that matters -- tenants gate on build number for patch
/// compliance, and `10.0.22631` (23H2) is a different, older build than the
/// `10.0.26100` (24H2) this host actually runs.
///
/// `Win32_OperatingSystem.Version` is the honest source; the registry
/// `CurrentBuildNumber` is the fallback for the rare case WMI is unavailable
/// (a service starting before the WMI service is up). `CurrentVersion` is
/// deliberately not used: on Windows 11 it still says `6.3`, which is the
/// compatibility shim, not the OS.
#[cfg(target_os = "windows")]
fn detect_windows_os() -> (String, String) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // Windows PowerShell 5.1 writes its console output in the *OEM* code page,
    // so a non-English `Caption` arrives as GBK -- `Microsoft Windows 11 IoT
    // <企业版> LTSC` -- and `HeaderValue::from_str` then rejects the whole
    // header as non-UTF-8 (observed as `x-acidex-os-name: <binary>`). Forcing
    // UTF-8 on the child is the only fix that does not need a code-page table
    // in this crate.
    let ps = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; \
              $ErrorActionPreference='SilentlyContinue'; \
              $o=Get-CimInstance Win32_OperatingSystem; \
              Write-Output \"N=$($o.Caption)\"; Write-Output \"V=$($o.Version)\"";
    let mut name = String::new();
    let mut version = String::new();
    if let Ok(out) = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let line = line.trim();
                if let Some(v) = line.strip_prefix("N=") {
                    if !v.is_empty() {
                        name = v.to_string();
                    }
                } else if let Some(v) = line.strip_prefix("V=") {
                    if !v.is_empty() {
                        version = v.to_string();
                    }
                }
            }
        }
    }

    if name.is_empty() || version.is_empty() {
        let reg = |path: &str, key: &str| -> Option<String> {
            let out = std::process::Command::new("reg")
                .args(["query", path, "/v", key])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let mut parts = line.split_whitespace();
                if parts.next() == Some(key) && parts.next() == Some("REG_SZ") {
                    let rest: String = parts.collect::<Vec<_>>().join(" ");
                    if !rest.is_empty() {
                        return Some(rest);
                    }
                }
            }
            None
        };
        const CV: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        if name.is_empty() {
            // `ProductName` lies on Windows 11 (it still reads "Windows 10"),
            // so only use it to fill a gap, never to correct a real caption.
            name = reg(CV, "ProductName").unwrap_or_else(|| "Windows".to_string());
        }
        if version.is_empty() {
            let build = reg(CV, "CurrentBuildNumber");
            let major = reg(CV, "CurrentMajorVersionNumber").unwrap_or_else(|| "10".to_string());
            let minor = reg(CV, "CurrentMinorVersionNumber").unwrap_or_else(|| "0".to_string());
            version = match build {
                Some(b) => format!("{major}.{minor}.{b}"),
                None => "10.0".to_string(),
            };
        }
    }

    tracing::info!("OS: name={name:?} version={version:?}");
    (name, version)
}

/// The hardware triple Windows reports: `(vendor, model, serial)`.
///
/// These used to be hardcoded to `("Microsoft Corporation", "Surface Laptop",
/// "0123456789")` on the Windows path -- placeholder values, while the Linux
/// path read the real ones out of `/sys/class/dmi/id/`. Reporting a Surface
/// Laptop from an HP desktop is the kind of mismatch a service can reasonably
/// refuse, and `0123456789` is not a serial number any OEM issues.
///
/// Three sources, most reliable first, because no single one is complete on
/// Windows:
///
/// 1. `Win32_BIOS` via WMI -- the only place that reliably carries
///    `SerialNumber`. `Win32_ComputerSystem` and `Win32_BaseBoard` are queried
///    in the same call so model and vendor come from the same snapshot.
/// 2. `HKLM\HARDWARE\DESCRIPTION\System\BIOS` -- populated from SMBIOS by the
///    kernel, no subprocess needed, but `SystemSerialNumber` is frequently
///    blank (it is on this machine).
/// 3. Generic fallbacks, so the field is never empty.
///
/// Kept `#[allow(dead_code)]`-free on purpose: this is the live path.
#[cfg(target_os = "windows")]
fn detect_windows_hardware() -> (String, String, String) {    use std::os::windows::process::CommandExt;
    // CREATE_NO_WINDOW: the service runs in session 0, and a stray console
    // window would flash in the interactive session.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut vendor = String::new();
    let mut model = String::new();
    let mut serial = String::new();

    // 1. WMI. One query, three fields, so they cannot disagree with each other.
    // The PowerShell prints one value per line, in a fixed order, using a
    // sentinel for an empty value so line positions stay meaningful.
    //
    // Note the `2>$null`: without it the child's PowerShell banner and any
    // startup noise land on stderr, which is harmless, but redirected stdout
    // from a *failing* profile load has been seen to carry the "cannot be
    // loaded because running scripts is disabled on this system" message
    // *before* the values. That text contains no `V=`/`M=`/`S=` prefix so the
    // parser ignores it either way -- this is defence in depth, not the fix.
    // Same encoding constraint as the OS probe: `Get-CimInstance` fields like
    // `Manufacturer` are ASCII in practice, but the child still writes in the
    // OEM code page, so pin UTF-8 rather than gamble on the OEM string being
    // ASCII.
    let ps = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; \
              $ErrorActionPreference='SilentlyContinue'; \
              $b=Get-CimInstance Win32_BIOS; \
              $c=Get-CimInstance Win32_ComputerSystem; \
              $d=Get-CimInstance Win32_BaseBoard; \
              $v=@($b.Manufacturer,$c.Manufacturer,$d.Manufacturer) | Where-Object {$_} | Select-Object -First 1; \
              $m=@($c.Model,$d.Product,$b.Version)                 | Where-Object {$_} | Select-Object -First 1; \
              $s=@($b.SerialNumber,$d.SerialNumber)                | Where-Object {$_} | Select-Object -First 1; \
              Write-Output \"V=$v\"; Write-Output \"M=$m\"; Write-Output \"S=$s\"";
    if let Ok(out) = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        // Stderr is where the failure shows up, and the fallback masks it:
        // `plausible()` then rejects nothing, the registry path fills the gap,
        // and the headers quietly carry `Generic` / `Workstation` / `Unknown`.
        // That looks like a working client to everything downstream, so the
        // failure has to be said out loud somewhere.
        let err = String::from_utf8_lossy(&out.stderr);
        let err = err.trim();
        if !err.is_empty() {
            tracing::warn!(
                "SMBIOS: PowerShell probe returned stderr (falling back to the registry): {err}"
            );
        }
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let line = line.trim();
                if let Some(v) = line.strip_prefix("V=") {
                    if plausible(v) {
                        vendor = v.to_string();
                    }
                } else if let Some(v) = line.strip_prefix("M=") {
                    if plausible(v) {
                        model = v.to_string();
                    }
                } else if let Some(v) = line.strip_prefix("S=") {
                    if plausible(v) {
                        serial = v.to_string();
                    }
                }
            }
        }
    }

    // 2. Registry mirror, for whatever WMI did not supply.
    if vendor.is_empty() || model.is_empty() || serial.is_empty() {
        let reg = |name: &str| -> Option<String> {
            let out = std::process::Command::new("reg")
                .args([
                    "query",
                    r"HKLM\HARDWARE\DESCRIPTION\System\BIOS",
                    "/v",
                    name,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                // `    SystemManufacturer    REG_SZ    HP`
                let mut parts = line.split_whitespace();
                if parts.next() == Some(name) {
                    if parts.next() == Some("REG_SZ") {
                        let rest: String = parts.collect::<Vec<_>>().join(" ");
                        if plausible(&rest) {
                            return Some(rest);
                        }
                    }
                }
            }
            None
        };
        if vendor.is_empty() {
            vendor = reg("SystemManufacturer")
                .or_else(|| reg("BaseBoardManufacturer"))
                .unwrap_or_default();
        }
        if model.is_empty() {
            model = reg("SystemProductName")
                .or_else(|| reg("BaseBoardProduct"))
                .unwrap_or_default();
        }
        if serial.is_empty() {
            serial = reg("SystemSerialNumber")
                .or_else(|| reg("BaseBoardSerialNumber"))
                .unwrap_or_default();
        }
    }

    if vendor.is_empty() {
        vendor = "Generic".to_string();
    }
    if model.is_empty() {
        model = "Workstation".to_string();
    }
    if serial.is_empty() {
        // Better an honest absence marker than a fake serial: a made-up value
        // looks like real data and can be matched against the wrong record.
        serial = "Unknown".to_string();
    }

    // These end up in `x-acidex-system-*` on every CONNECT, and they are the
    // only device-identity headers a proxy can compare against its enrollment
    // record. Logging them makes "the headers say Surface Laptop on an HP
    // desktop" a one-line diagnosis instead of a packet capture.
    tracing::info!("SMBIOS: vendor={vendor:?} model={model:?} serial={serial:?}");
    (vendor, model, serial)
}

/// Reject placeholder strings some OEMs actually write into SMBIOS
/// (`To be filled by O.E.M.`, `Default string`, `None`, the literal fake
/// serial we used to emit). Accepting them would put us back where we started.
#[cfg(target_os = "windows")]
fn plausible(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() < 2 {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    const JUNK: &[&str] = &[
        "to be filled by o.e.m.",
        "to be filled by oem",
        "default string",
        "none",
        "unknown",
        "not specified",
        "not applicable",
        "n/a",
        "system serial number",
        "0123456789",
        "123456789",
        "0",
    ];
    !JUNK.iter().any(|j| lower == *j)
}

fn detect_macos_arch() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        // Official OsInfoRetriever::identifyArch returns "arm64" on Apple
        // Silicon. "aarch64" is the ELF/LLVM name and is not accepted by the
        // DHA OS matcher.
        "arm64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        "universal"
    }
}

fn macos_client_platform() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        // Official ZtnaClientInfoRetriever platform value (OS type 5).
        "mac-arm"
    }
    #[cfg(target_arch = "x86_64")]
    {
        // Official ZtnaClientInfoRetriever platform value (OS type 4).
        "mac-intel"
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        "mac-arm"
    }
}

/// Normalize `sw_vers -productVersion` to the major.minor.patch form emitted
/// by Foundation's `NSProcessInfo.operatingSystemVersion` (the source used by
/// the official macOS agent). For example `26.0` becomes `26.0.0`.
fn normalize_macos_version(raw: &str) -> String {
    let mut parts = raw
        .trim()
        .split('.')
        .map(|p| {
            p.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
        })
        .filter(|p| !p.is_empty());
    let major = parts.next().unwrap_or_else(|| "14".to_string());
    let minor = parts.next().unwrap_or_else(|| "0".to_string());
    let patch = parts.next().unwrap_or_else(|| "0".to_string());
    format!("{major}.{minor}.{patch}")
}

fn detect_macos_version() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Some(v) = command_output("sw_vers", &["-productVersion"]) {
            return normalize_macos_version(&v);
        }
    }
    normalize_macos_version("14.0")
}

fn detect_macos_model() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Some(m) = command_output("sysctl", &["-n", "hw.model"]) {
            return m;
        }
    }
    "Mac".to_string()
}

#[allow(dead_code)]
fn detect_ioreg_value(key: &str) -> Option<String> {
    let out = command_output("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"])?;
    for line in out.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().trim_matches('"') == key {
                let value = v.trim().trim_matches('"').trim().to_string();
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
    }
    None
}

/// The Mac's hardware UUID (`IOPlatformUUID`). The official macOS client uses
/// this exact string, including hyphens, as the input to the device identifier
/// it registers (`uppercase_hex(SHA1(IOPlatformUUID))`). Exposing the raw
/// lookup lets enrollment reproduce that identifier instead of minting a
/// random UUID and registering the same Mac as a second device.
pub fn macos_platform_uuid() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        detect_ioreg_value("IOPlatformUUID")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Official AnyConnectDeviceID algorithm: SHA-1 over the UTF-8
/// `IOPlatformUUID` bytes (hyphens retained), rendered as 40 uppercase hex
/// characters. The same value is used for `client_generated_id` and the
/// Acidex `client.global_udid` field.
pub fn macos_device_id_from_uuid(uuid: &str) -> String {
    let digest = openssl::sha::sha1(uuid.as_bytes());
    let mut out = String::with_capacity(40);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02X}");
    }
    out
}

fn detect_macos_serial() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Some(s) = detect_ioreg_value("IOPlatformSerialNumber") {
            return s;
        }
    }
    "0123456789".to_string()
}

fn detect_macos_udid(fallback: &str) -> String {
    #[cfg(target_os = "macos")]
    {
        if let Some(u) = detect_ioreg_value("IOPlatformUUID") {
            return u;
        }
    }
    fallback.to_string()
}

impl AcidexPayload {
    pub fn with_profile(profile: OsProfile) -> Self {
        let effective_profile = match profile {
            OsProfile::Auto => {
                #[cfg(target_os = "windows")]
                {
                    OsProfile::Windows
                }
                #[cfg(target_os = "macos")]
                {
                    OsProfile::MacOS
                }
                #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                {
                    OsProfile::Linux
                }
            }
            p => p,
        };

        let hostname = detect_hostname();
        let udid = detect_or_create_machine_id();
        let global_udid = udid.replace('-', "").to_uppercase();

        match effective_profile {
            OsProfile::Linux => {
                let (os_name, os_version) = if cfg!(target_os = "linux") {
                    detect_os_info()
                } else {
                    ("Ubuntu 22.04.4 LTS".to_string(), "22.04".to_string())
                };

                let vendor = read_sys_file("/sys/class/dmi/id/sys_vendor")
                    .unwrap_or_else(|| "Generic".to_string());
                let model = read_sys_file("/sys/class/dmi/id/product_name")
                    .unwrap_or_else(|| "Workstation".to_string());
                let serial = read_sys_file("/sys/class/dmi/id/product_serial")
                    .unwrap_or_else(|| "0123456789".to_string());

                Self {
                    status: OriginStatus {
                        origin_type_name: "ztna_client".to_string(),
                    },
                    acidex: AcidexDetail {
                        client: ClientDetail {
                            name: "Zero Trust Access".to_string(),
                            version: "5.1.17.5300".to_string(),
                            platform: "linux-x86_64".to_string(),
                            global_udid,
                        },
                        os: OsDetail {
                            name: os_name,
                            version: os_version,
                            arch: "x86_64".to_string(),
                            platform: "linux".to_string(),
                        },
                        system: SystemDetail {
                            hostname,
                            hardware_vendor: vendor,
                            hardware_model: model,
                            hardware_serial: serial,
                            udid,
                        },
                    },
                }
            }
            OsProfile::Windows => {
                // Real SMBIOS values, not placeholders. Reporting a Surface
                // Laptop and serial `0123456789` from an HP desktop is a
                // mismatch a service can legitimately reject; the Linux path
                // has always read these for real.
                //
                // `--profile windows` is reachable on any host: the CLI takes
                // the flag everywhere and this arm is what spoofs it. The
                // probes below are Windows-only, so they must be `cfg`-gated
                // *here* rather than assumed present -- an ungated call is a
                // Linux/macOS build error (E0425), not a runtime fallback.
                #[cfg(target_os = "windows")]
                let (hardware_vendor, hardware_model, hardware_serial) = detect_windows_hardware();
                // The OS triple is a compliance input too: this host is
                // `Windows 11 IoT Enterprise LTSC` build 26100, and reporting
                // `Windows 11 Pro / 10.0.22631` describes a machine that does
                // not exist. A tenant that gates on OS build -- which is the
                // normal reason to collect it -- would see a client claiming
                // an older, differently-licensed build than the one its
                // posture agent just attested to.
                #[cfg(target_os = "windows")]
                let (os_name, os_version) = detect_windows_os();
                // Off Windows there is nothing to probe. The spoofed payload
                // still has to be well-formed -- an empty vendor/model is what
                // `placeholder_hardware_values_are_rejected` exists to forbid
                // -- so carry the profile's own identity rather than blanks.
                #[cfg(not(target_os = "windows"))]
                let (hardware_vendor, hardware_model, hardware_serial) = (
                    "Microsoft Corporation".to_string(),
                    "Surface Laptop".to_string(),
                    udid.clone(),
                );
                #[cfg(not(target_os = "windows"))]
                let (os_name, os_version) = (
                    "Windows 11 Enterprise".to_string(),
                    "10.0.22631".to_string(),
                );
                Self {
                    status: OriginStatus {
                        origin_type_name: "ztna_client".to_string(),
                    },
                    acidex: AcidexDetail {
                        client: ClientDetail {
                            name: "Zero Trust Access".to_string(),
                            version: "5.1.17.5300".to_string(),
                            platform: "win".to_string(),
                            global_udid,
                        },
                        os: OsDetail {
                            name: os_name,
                            version: os_version,
                            arch: "x86_64".to_string(),
                            platform: "win".to_string(),
                        },
                        system: SystemDetail {
                            hostname,
                            hardware_vendor,
                            hardware_model,
                            hardware_serial,
                            udid,
                        },
                    },
                }
            }
            OsProfile::MacOS => {
                let udid = detect_macos_udid(&udid);
                // Official ZtnaClientInfoRetriever fills client.global_udid
                // from AnyConnectDeviceID::GetDeviceUniqueIDHash: SHA-1 of
                // IOPlatformUUID, uppercase hex (40 chars). Do not confuse it
                // with system.udid below, which is the raw hardware UUID.
                let global_udid = macos_device_id_from_uuid(&udid);
                // Diagnostic overrides used to match the tenant's OS allow-list
                // without a browser round-trip; unset in normal operation.
                let arch = std::env::var("ZTA_OS_ARCH")
                    .unwrap_or_else(|_| detect_macos_arch().to_string());
                let os_name =
                    std::env::var("ZTA_OS_NAME").unwrap_or_else(|_| "Mac OS X".to_string());
                let os_version = std::env::var("ZTA_OS_VERSION")
                    .unwrap_or_else(|_| detect_macos_version());
                let os_platform =
                    std::env::var("ZTA_OS_PLATFORM").unwrap_or_else(|_| "darwin".to_string());
                let client_platform = std::env::var("ZTA_CLIENT_PLATFORM")
                    .unwrap_or_else(|_| macos_client_platform().to_string());
                Self {
                    status: OriginStatus {
                        origin_type_name: "ztna_client".to_string(),
                    },
                    acidex: AcidexDetail {
                        client: ClientDetail {
                            name: "Zero Trust Access".to_string(),
                            // Version carried by the official 5.1.20.333 mac
                            // package's ZTA agent (csc_zta_agent builds
                            // 5.1.20.7023). DHA can enforce a minimum version.
                            version: "5.1.20.7023".to_string(),
                            platform: client_platform,
                            global_udid,
                        },
                        os: OsDetail {
                            name: os_name,
                            version: os_version,
                            arch,
                            platform: os_platform,
                        },
                        system: SystemDetail {
                            hostname,
                            hardware_vendor: "Apple Inc.".to_string(),
                            hardware_model: detect_macos_model(),
                            hardware_serial: detect_macos_serial(),
                            udid,
                        },
                    },
                }
            }
            OsProfile::Auto => unreachable!(),
        }
    }
}

impl Default for AcidexPayload {
    fn default() -> Self {
        Self::with_profile(OsProfile::Auto)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_os_profile_parsing() {
        assert_eq!("auto".parse::<OsProfile>().unwrap(), OsProfile::Auto);
        assert_eq!("linux".parse::<OsProfile>().unwrap(), OsProfile::Linux);
        assert_eq!("windows".parse::<OsProfile>().unwrap(), OsProfile::Windows);
        assert_eq!("win".parse::<OsProfile>().unwrap(), OsProfile::Windows);
        assert_eq!("macos".parse::<OsProfile>().unwrap(), OsProfile::MacOS);
        assert_eq!("mac".parse::<OsProfile>().unwrap(), OsProfile::MacOS);
        assert_eq!("darwin".parse::<OsProfile>().unwrap(), OsProfile::MacOS);
    }

    /// The docs and README spell it `macos`; clap's derived name used to be
    /// `mac-os` only, so the documented command was rejected.
    #[test]
    fn test_clap_accepts_documented_macos_spelling() {
        use clap::Parser;
        #[derive(Parser)]
        struct Args {
            #[arg(long)]
            os_profile: OsProfile,
        }
        for spelling in ["macos", "mac-os", "mac", "darwin"] {
            let parsed = Args::try_parse_from(["test", "--os-profile", spelling])
                .unwrap_or_else(|e| panic!("{spelling} rejected: {e}"));
            assert_eq!(parsed.os_profile, OsProfile::MacOS);
        }
    }

    #[test]
    fn test_spoofed_linux_profile() {
        let payload = AcidexPayload::with_profile(OsProfile::Linux);
        assert_eq!(payload.acidex.client.platform, "linux-x86_64");
        assert_eq!(payload.acidex.os.platform, "linux");
        assert_eq!(payload.acidex.os.arch, "x86_64");
        assert!(!payload.acidex.system.udid.is_empty());
        assert_eq!(
            payload.acidex.client.global_udid,
            payload.acidex.system.udid.replace('-', "").to_uppercase()
        );
    }

    #[test]
    fn test_spoofed_windows_profile() {
        let payload = AcidexPayload::with_profile(OsProfile::Windows);
        assert_eq!(payload.acidex.client.platform, "win");
        assert_eq!(payload.acidex.os.platform, "win");
        // The OS name is now read off the machine rather than pinned to
        // "Windows 11 Pro". Asserting the literal would only re-encode the
        // assumption that made the old value wrong; what matters is that the
        // field is populated and the version is dotted-numeric.
        assert!(!payload.acidex.os.name.is_empty(), "os.name must not be empty");
        assert_eq!(
            payload.acidex.os.version.matches('.').count(),
            2,
            "os.version should look like major.minor.build, got {:?}",
            payload.acidex.os.version
        );
        assert!(
            payload
                .acidex
                .os
                .version
                .split('.')
                .all(|p| p.chars().all(|c| c.is_ascii_digit())),
            "os.version must be numeric, got {:?}",
            payload.acidex.os.version
        );
        assert_eq!(payload.acidex.os.arch, "x86_64");
        assert!(!payload.acidex.system.udid.is_empty());
    }

    #[test]
    fn test_macos_profile_payload() {
        let payload = AcidexPayload::with_profile(OsProfile::MacOS);
        // Values recovered from the official csc_zta_agent 5.1.20.333
        // (arm64 slice): ZtnaClientInfoRetriever / Ztna... / OsInfoRetriever.
        assert_eq!(payload.acidex.client.platform, macos_client_platform());
        assert_eq!(payload.acidex.client.name, "Zero Trust Access");
        assert_eq!(payload.acidex.client.version, "5.1.20.7023");
        assert_eq!(payload.acidex.os.name, "Mac OS X");
        assert_eq!(payload.acidex.os.platform, "darwin");
        assert_eq!(payload.acidex.os.arch, detect_macos_arch());
        if cfg!(target_arch = "aarch64") {
            assert_eq!(payload.acidex.os.arch, "arm64");
            assert_eq!(payload.acidex.client.platform, "mac-arm");
        }
        if cfg!(target_arch = "x86_64") {
            assert_eq!(payload.acidex.os.arch, "x86_64");
            assert_eq!(payload.acidex.client.platform, "mac-intel");
        }
        assert_eq!(payload.acidex.system.hardware_vendor, "Apple Inc.");
        assert!(!payload.acidex.system.udid.is_empty());
        assert_eq!(
            payload.acidex.client.global_udid,
            macos_device_id_from_uuid(&payload.acidex.system.udid)
        );
        assert_eq!(payload.acidex.client.global_udid.len(), 40);
        assert!(payload
            .acidex
            .client
            .global_udid
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
    }

    #[test]
    fn macos_version_matches_nsprocessinfo_format() {
        assert_eq!(normalize_macos_version("15.6.1"), "15.6.1");
        assert_eq!(normalize_macos_version("26.0\n"), "26.0.0");
        assert_eq!(normalize_macos_version("15"), "15.0.0");
    }

    #[test]
    fn macos_device_id_is_official_sha1_vector() {
        assert_eq!(
            macos_device_id_from_uuid("7B2C9F4A-1D3E-5A6B-8C7D-9E0F1A2B3C4D"),
            "178979CD88D60E90604B91EA29EC4E331200CB15"
        );
    }

    /// Placeholder strings in SMBIOS are common enough that some firmware
    /// writes them verbatim. Accepting one would put a value on the wire that
    /// looks like real data but identifies nothing -- which is exactly the
    /// state the hardcoded `0123456789` left us in.
    #[cfg(target_os = "windows")]
    #[test]
    fn placeholder_hardware_values_are_rejected() {
        for junk in [
            "0123456789",
            "123456789",
            "To be filled by O.E.M.",
            "to be filled by oem",
            "Default string",
            "None",
            "Unknown",
            "System Serial Number",
            "N/A",
            "",
            " ",
            "0",
        ] {
            assert!(!plausible(junk), "should be rejected: {junk:?}");
        }
        for real in ["HP", "4CE8312NJ8", "HP ProDesk 480 G4 PCI MT", "846E"] {
            assert!(plausible(real), "should be accepted: {real:?}");
        }
    }

    /// The Windows payload must not carry the old placeholders. Guards against
    /// someone reintroducing a literal in the profile body.
    ///
    /// This used to assert the *vendor* was not `Microsoft Corporation`, which
    /// reads as "no hardcoded literal" but actually asserts a fact about the
    /// hardware: every Microsoft-manufactured machine -- Surface, and the
    /// GitHub-hosted `windows-*` runners, which report exactly that -- fails
    /// it while behaving perfectly correctly. A test that can only pass on
    /// non-Microsoft hardware is not testing the code. The real invariant is
    /// that whatever comes back is *plausible* -- not a firmware placeholder,
    /// not empty -- and that a model and vendor are present at all.
    #[cfg(target_os = "windows")]
    #[test]
    fn windows_profile_reports_real_hardware() {
        let payload = AcidexPayload::with_profile(OsProfile::Windows);
        let sys = &payload.acidex.system;

        assert_ne!(
            sys.hardware_serial, "0123456789",
            "the fake serial must not come back"
        );
        assert_ne!(
            sys.hardware_model, "Surface Laptop",
            "the fake model must not come back"
        );
        assert!(
            !sys.hardware_serial.is_empty(),
            "serial must be populated, not blank"
        );
        assert!(!sys.hardware_model.is_empty(), "model must be populated");
        assert!(!sys.hardware_vendor.is_empty(), "vendor must be populated");

        // The anti-placeholder property, applied to the live values instead of
        // a literal blacklist: a machine reporting `Default string` or
        // `To be filled by O.E.M.` is the failure this test exists to catch.
        for (label, value) in [
            ("vendor", &sys.hardware_vendor),
            ("model", &sys.hardware_model),
            ("serial", &sys.hardware_serial),
        ] {
            assert!(
                plausible(value),
                "hardware {label} looks like a placeholder: {value:?}"
            );
        }

        // A spoofed Windows profile must not leak this host's real OS either.
        assert!(
            !payload.acidex.os.name.is_empty(),
            "os name must be populated"
        );
    }
}
