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
    #[cfg(target_os = "macos")]
    {
        if let Some(h) = command_output("scutil", &["--get", "ComputerName"]) {
            return h;
        }
        if let Some(h) = command_output("hostname", &[]) {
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
fn detect_windows_hardware() -> (String, String, String) {
    use std::os::windows::process::CommandExt;
    // CREATE_NO_WINDOW: the service runs in session 0, and a stray console
    // window would flash in the interactive session.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut vendor = String::new();
    let mut model = String::new();
    let mut serial = String::new();

    // 1. WMI. One query, three fields, so they cannot disagree with each other.
    // The PowerShell prints one value per line, in a fixed order, using a
    // sentinel for an empty value so line positions stay meaningful.
    let ps = "$ErrorActionPreference='SilentlyContinue'; \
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
        "aarch64"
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

fn detect_macos_version() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Some(v) = command_output("sw_vers", &["-productVersion"]) {
            return v;
        }
    }
    "14.0".to_string()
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
                let (hardware_vendor, hardware_model, hardware_serial) =
                    detect_windows_hardware();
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
                            name: "Windows 11 Pro".to_string(),
                            version: "10.0.22631".to_string(),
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
                let global_udid = udid.replace('-', "").to_uppercase();
                // Diagnostic overrides used to match the tenant's OS allow-list
                // without a browser round-trip; unset in normal operation.
                let arch = std::env::var("ZTA_OS_ARCH")
                    .unwrap_or_else(|_| detect_macos_arch().to_string());
                let os_name =
                    std::env::var("ZTA_OS_NAME").unwrap_or_else(|_| "macOS".to_string());
                let os_version = std::env::var("ZTA_OS_VERSION")
                    .unwrap_or_else(|_| detect_macos_version());
                let os_platform =
                    std::env::var("ZTA_OS_PLATFORM").unwrap_or_else(|_| "mac".to_string());
                let client_platform = std::env::var("ZTA_CLIENT_PLATFORM")
                    .unwrap_or_else(|_| format!("mac-{arch}"));
                Self {
                    status: OriginStatus {
                        origin_type_name: "ztna_client".to_string(),
                    },
                    acidex: AcidexDetail {
                        client: ClientDetail {
                            name: "Zero Trust Access".to_string(),
                            version: "5.1.17.5300".to_string(),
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
        assert_eq!(payload.acidex.os.name, "Windows 11 Pro");
        assert_eq!(payload.acidex.os.arch, "x86_64");
        assert!(!payload.acidex.system.udid.is_empty());
    }

    #[test]
    fn test_macos_profile_payload() {
        let payload = AcidexPayload::with_profile(OsProfile::MacOS);
        assert_eq!(payload.acidex.client.platform, format!("mac-{}", detect_macos_arch()));
        assert_eq!(payload.acidex.os.name, "macOS");
        assert_eq!(payload.acidex.os.platform, "mac");
        assert_eq!(payload.acidex.os.arch, detect_macos_arch());
        assert_eq!(payload.acidex.system.hardware_vendor, "Apple Inc.");
        assert!(!payload.acidex.system.udid.is_empty());
        assert_eq!(
            payload.acidex.client.global_udid,
            payload.acidex.system.udid.replace('-', "").to_uppercase()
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
    #[cfg(target_os = "windows")]
    #[test]
    fn windows_profile_reports_real_hardware() {
        let payload = AcidexPayload::with_profile(OsProfile::Windows);
        assert_ne!(
            payload.acidex.system.hardware_serial, "0123456789",
            "the fake serial must not come back"
        );
        assert_ne!(
            payload.acidex.system.hardware_model, "Surface Laptop",
            "the fake model must not come back"
        );
        assert_ne!(payload.acidex.system.hardware_vendor, "Microsoft Corporation");
        assert!(!payload.acidex.system.hardware_serial.is_empty());
        assert!(!payload.acidex.system.hardware_model.is_empty());
        assert!(!payload.acidex.system.hardware_vendor.is_empty());
    }
}

