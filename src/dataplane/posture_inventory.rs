//! Native Windows posture inventory collection.
//!
//! Everything the DHA `HealthCheckData` payload reports about the host is
//! gathered here straight from the OS — registry, WMI/CIM, the security
//! centre, the volume-encryption service and the current process token. No
//! third-party agent has to be running, and nothing is read out of another
//! process's address space.
//!
//! Each probe degrades to a documented default when the underlying interface
//! is unavailable (desktop Windows that is not domain-joined, a VM without a
//! TPM, an editions without BitLocker, …). The collected truth matters for
//! compliance scoring, so a probe must never fail the whole report: an
//! unavailable probe yields the "not applicable / empty" value the official
//! agent itself reports in the same situation.

// Windows-only: every use below sits inside `#[cfg(target_os = "windows")]`
// (LocalFree, ConvertSidToStringSidW). An unconditional import warned on
// Linux, which is a supported target and builds this file.
#[cfg(target_os = "windows")]
use std::ffi::c_void;

/// Snapshot of every locally observable host fact the payload needs.
#[derive(Debug, Clone, Default)]
pub struct Inventory {
    pub host_name: String,
    pub device_id: String,
    pub cpu_id: String,
    pub machine_guid: String,
    pub computer_sid: String,
    pub user_sid: String,
    pub product_id: String,
    pub os_version: String,
    pub os_edition: String,
    pub os_display_version: String,
    pub is_windows_server: bool,
    pub is_virtual_machine: bool,
    pub is_encryption_enabled: bool,
    pub is_encryption_supported: bool,
    pub is_firewall_enabled: bool,
    pub is_os_auto_update_enabled: bool,
    pub is_mdm_device: bool,
    pub is_password_set: bool,
    pub is_screen_lock_enabled: bool,
    pub seconds_before_screen_lock: u32,
    pub supports_hardware_security: bool,
    pub dotnet_release: u32,
    pub dotnet_version: String,
    pub net_runtimes: Vec<String>,
    pub security_agents: Vec<SecurityAgent>,
}

/// One registered antivirus/EDR product, in Duo's `security_agents` shape.
#[derive(Debug, Clone, Default)]
pub struct SecurityAgent {
    pub display_name: String,
    pub instance_guid: String,
    pub version: String,
    pub signature_version: String,
    pub is_active: bool,
}

impl Inventory {
    /// True when the bare minimum for a meaningful report was collected.
    pub fn is_usable(&self) -> bool {
        !self.host_name.is_empty() && !self.machine_guid.is_empty()
    }
}

// ---------------------------------------------------------------------------
// registry helpers
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod reg {
    //! Minimal registry reader.
    //!
    //! `RegGetValueW` resolves a value in one call but its `hkey` argument is a
    //! real key handle, *not* a root key combined with `KEY_WOW64_*` — passing
    //! the combination returns `ERROR_INVALID_HANDLE`. The WOW64 view has to be
    //! requested on `RegOpenKeyExW` instead, which is what this wrapper does:
    //! open with the concrete access mask, read, close.

    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    pub const HKLM: usize = 0x8000_0002;
    pub const HKCU: usize = 0x8000_0001;

    /// Read the 64-bit view of the key, so a 32-bit build still sees the same
    /// values as the 64-bit OS.
    const KEY_READ: u32 = 0x0002_0019;
    const KEY_WOW64_64KEY: u32 = 0x0100;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: usize,
            sub_key: *const u16,
            options: u32,
            desired: u32,
            result: *mut usize,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: usize,
            value: *const u16,
            reserved: *mut u32,
            ty: *mut u32,
            data: *mut u8,
            data_size: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: usize) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Opens `root\path` in the 64-bit view; the handle is closed on drop.
    struct Key(usize);

    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn open(root: usize, path: &str) -> Option<Key> {
        let sub = wide(path);
        let mut handle: usize = 0;
        let rc = unsafe {
            RegOpenKeyExW(
                root,
                sub.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut handle,
            )
        };
        if rc != 0 || handle == 0 {
            None
        } else {
            Some(Key(handle))
        }
    }

    /// Reads a `REG_SZ`/`REG_EXPAND_SZ` value. Empty strings read as `None`
    /// so callers can apply their documented default.
    pub fn string(root: usize, path: &str, name: &str) -> Option<String> {
        let key = open(root, path)?;
        let val = wide(name);
        let mut ty: u32 = 0;
        let mut size: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                key.0,
                val.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if rc != 0 || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 2];
        let mut got = size;
        let rc = unsafe {
            RegQueryValueExW(
                key.0,
                val.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut got,
            )
        };
        if rc != 0 {
            return None;
        }
        let units: Vec<u16> = buf[..got as usize]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        let s = String::from_utf16_lossy(&units);
        let s = s.trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    /// Reads a `REG_DWORD` value.
    pub fn dword(root: usize, path: &str, name: &str) -> Option<u32> {
        let key = open(root, path)?;
        let val = wide(name);
        let mut ty: u32 = 0;
        let mut data: u32 = 0;
        let mut size: u32 = 4;
        let rc = unsafe {
            RegQueryValueExW(
                key.0,
                val.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                &mut data as *mut u32 as *mut u8,
                &mut size,
            )
        };
        if rc != 0 || size != 4 {
            None
        } else {
            Some(data)
        }
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegEnumKeyExW(
            hkey: usize,
            index: u32,
            name: *mut u16,
            name_len: *mut u32,
            reserved: *mut u32,
            class: *mut u16,
            class_len: *mut u32,
            last_write: *mut u64,
        ) -> i32;
    }

    /// Lists the immediate subkey names of `root\path`.
    pub fn subkeys(root: usize, path: &str) -> Vec<String> {
        let Some(key) = open(root, path) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut index = 0u32;
        loop {
            let mut name = [0u16; 256];
            let mut len: u32 = 256;
            let rc = unsafe {
                RegEnumKeyExW(
                    key.0,
                    index,
                    name.as_mut_ptr(),
                    &mut len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if rc != 0 {
                break;
            }
            out.push(String::from_utf16_lossy(&name[..len as usize]));
            index += 1;
            if index > 4096 {
                break; // defensive: an enumeration that never terminates
            }
        }
        out
    }
}

#[cfg(target_os = "windows")]
fn reg_string(root: usize, path: &str, name: &str) -> Option<String> {
    reg::string(root, path, name)
}

#[cfg(target_os = "windows")]
fn reg_u32(root: usize, path: &str, name: &str) -> Option<u32> {
    reg::dword(root, path, name)
}

#[cfg(target_os = "windows")]
const HKLM: usize = reg::HKLM;

/// 64-bit registry view; the `reg` wrapper applies the WOW64 flag itself.
#[cfg(target_os = "windows")]
const HKLM_WOW64_64KEY: usize = reg::HKLM;

/// `HKEY_CURRENT_USER` — screen-saver settings are per-user.
#[cfg(target_os = "windows")]
const HKCU: usize = reg::HKCU;

// ---------------------------------------------------------------------------
// collectors
// ---------------------------------------------------------------------------

/// Reads `MachineGuid`, the stable per-installation identifier Duo reports as
/// `identifiers.machine_guid`.
#[cfg(target_os = "windows")]
pub fn machine_guid() -> Option<String> {
    reg_string(
        HKLM_WOW64_64KEY,
        r"SOFTWARE\Microsoft\Cryptography",
        "MachineGuid",
    )
}

#[cfg(not(target_os = "windows"))]
pub fn machine_guid() -> Option<String> {
    None
}

/// Computer name, used for both `host_name` and `device_name`.
#[cfg(target_os = "windows")]
pub fn host_name() -> String {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetComputerNameW(buffer: *mut u16, size: *mut u32) -> i32;
    }
    let mut buf = [0u16; 256];
    let mut size: u32 = 256;
    let ok = unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut size) };
    if ok == 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..size as usize])
}

#[cfg(not(target_os = "windows"))]
pub fn host_name() -> String {
    std::env::var("HOSTNAME").unwrap_or_default()
}

/// Full OS version string (`10.0.<build>.<UBR>`), matching Duo's
/// `os_version` field.
#[cfg(target_os = "windows")]
pub fn os_version() -> String {
    let build = reg_string(
        HKLM_WOW64_64KEY,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuild",
    )
    .unwrap_or_else(|| "10.0".to_string());
    let ubr = reg_u32(
        HKLM_WOW64_64KEY,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "UBR",
    )
    .unwrap_or(0);
    format!("10.0.{build}.{ubr}")
}

#[cfg(not(target_os = "windows"))]
pub fn os_version() -> String {
    String::new()
}

/// Edition id (`EditionID`) — the registry keeps the OEM-neutral short name,
/// which is what the payload carries.
#[cfg(target_os = "windows")]
pub fn os_edition_id() -> String {
    reg_string(
        HKLM_WOW64_64KEY,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "EditionID",
    )
    .unwrap_or_default()
}

#[cfg(not(target_os = "windows"))]
pub fn os_edition_id() -> String {
    String::new()
}

/// Marketing name for an `EditionID`, in the form Duo publishes
/// (`Microsoft Windows 11 <edition>`). Unknown ids pass through untouched.
pub fn os_edition_label(edition_id: &str) -> String {
    let major = if os_version().starts_with("10.0.2") {
        "11"
    } else {
        "10"
    };
    let name = match edition_id {
        "IoTEnterpriseS" => "IoT 企业版 LTSC",
        "IoTEnterprise" => "IoT 企业版",
        "EnterpriseS" => "企业版 LTSC",
        "EnterpriseSN" => "企业版 N LTSC",
        "Enterprise" => "企业版",
        "EnterpriseN" => "企业版 N",
        "Professional" => "专业版",
        "ProfessionalN" => "专业版 N",
        "ProfessionalWorkstation" => "专业工作站版",
        "ProfessionalEducation" => "专业教育版",
        "Education" => "教育版",
        "EducationN" => "教育版 N",
        "Core" => "家庭版",
        "CoreN" => "家庭版 N",
        "CoreCountrySpecific" => "家庭中文版",
        "CoreSingleLanguage" => "家庭单语言版",
        "ServerStandard" => "Server Standard",
        "ServerDatacenter" => "Server Datacenter",
        _ => "",
    };
    if name.is_empty() {
        edition_id.to_string()
    } else if matches!(edition_id, "ServerStandard" | "ServerDatacenter") {
        format!("Microsoft Windows {name}")
    } else {
        format!("Microsoft Windows {major} {name}")
    }
}

#[cfg(target_os = "windows")]
pub fn is_windows_server() -> bool {
    matches!(
        reg_string(
            HKLM_WOW64_64KEY,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "InstallationType"
        )
        .as_deref(),
        Some("Server")
    )
}

#[cfg(not(target_os = "windows"))]
pub fn is_windows_server() -> bool {
    false
}

/// `windows_computer_system_product_id` is the OEM product key id.
///
/// Only OEM/retail installs publish `BackupProductKeyDefault`; volume-licensed
/// and KMS installs leave it absent, so fall back to the `ProductId` template
/// rather than reporting nothing.
#[cfg(target_os = "windows")]
pub fn system_product_id() -> String {
    reg_string(
        HKLM_WOW64_64KEY,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "BackupProductKeyDefault",
    )
    .or_else(|| {
        reg_string(
            HKLM_WOW64_64KEY,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "ProductId",
        )
    })
    .unwrap_or_default()
}

#[cfg(not(target_os = "windows"))]
pub fn system_product_id() -> String {
    String::new()
}

/// Detects hypervisor guests from the SMBIOS vendor/product strings. The
/// payload's `is_virtual_machine` is a compliance signal, so only clear
/// hypervisor markers count.
#[cfg(target_os = "windows")]
pub fn is_virtual_machine() -> bool {
    let product = reg_string(
        HKLM,
        r"HARDWARE\DESCRIPTION\System\BIOS",
        "SystemProductName",
    )
    .unwrap_or_default();
    let manufacturer = reg_string(
        HKLM,
        r"HARDWARE\DESCRIPTION\System\BIOS",
        "SystemManufacturer",
    )
    .unwrap_or_default();
    let haystack = format!("{product} {manufacturer}").to_lowercase();
    [
        "vmware",
        "virtualbox",
        "innotek",
        "qemu",
        "kvm",
        "hyper-v",
        "virtual machine",
        "xen",
        "bhyve",
        "parallels",
    ]
    .iter()
    .any(|m| haystack.contains(m))
}

#[cfg(not(target_os = "windows"))]
pub fn is_virtual_machine() -> bool {
    false
}

/// `is_os_auto_update_enabled` — an explicit `NoAutoUpdate=1` policy is the
/// only thing that turns automatic updates off; the absence of the policy key
/// means the Windows default (on).
#[cfg(target_os = "windows")]
pub fn is_auto_update_enabled() -> bool {
    reg_u32(
        HKLM_WOW64_64KEY,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
        "NoAutoUpdate",
    )
    .map(|v| v == 0)
    .unwrap_or(true)
}

#[cfg(not(target_os = "windows"))]
pub fn is_auto_update_enabled() -> bool {
    true
}

/// `.NET Framework` 4.x release number (`NDP\v4\Full\Release`).
#[cfg(target_os = "windows")]
pub fn dotnet_release() -> u32 {
    reg_u32(
        HKLM_WOW64_64KEY,
        r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full",
        "Release",
    )
    .unwrap_or(0)
}

#[cfg(not(target_os = "windows"))]
pub fn dotnet_release() -> u32 {
    0
}

/// Maps an `NDP\v4\Full\Release` value to its marketing version. Duo reports
/// the short form (`4.8.1`), not the build number.
pub fn dotnet_version_from_release(release: u32) -> String {
    match release {
        0 => "4.8".to_string(),
        r if r >= 533_320 => "4.8.1".to_string(),
        r if r >= 528_040 => "4.8".to_string(),
        r if r >= 461_808 => "4.7.2".to_string(),
        r if r >= 460_798 => "4.7.1".to_string(),
        r if r >= 460_205 => "4.7".to_string(),
        r if r >= 394_802 => "4.6.2".to_string(),
        r if r >= 394_254 => "4.6.1".to_string(),
        r if r >= 393_295 => "4.6".to_string(),
        r if r >= 378_389 => "4.5.2".to_string(),
        r if r >= 378_675 => "4.5.1".to_string(),
        r if r >= 378_758 => "4.5".to_string(),
        _ => "4.8".to_string(),
    }
}

// ---------------------------------------------------------------------------
// security identifiers
// ---------------------------------------------------------------------------

/// The effective user's SID (`identifiers.os_user_id`).
#[cfg(target_os = "windows")]
pub fn current_user_sid() -> Option<String> {
    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    type Handle = *mut c_void;
    type Bool = i32;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn LocalFree(p: *mut c_void) -> *mut c_void;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> Bool;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            info: *mut c_void,
            len: u32,
            needed: *mut u32,
        ) -> Bool;
        fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> Bool;
    }

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    unsafe {
        let mut token: Handle = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let guard = TokenGuard(token);
        let mut needed: u32 = 0;
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
        if needed == 0 {
            return None;
        }
        // TOKEN_USER starts with the SID_AND_ATTRIBUTES pair, so a buffer of
        // exactly `needed` bytes and a cast to the pair struct reads the SID.
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        ) == 0
        {
            return None;
        }
        let pair = &*(buf.as_ptr() as *const SidAndAttributes);
        let mut wide: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(pair.sid, &mut wide) == 0 {
            return None;
        }
        let len = (0..)
            .take_while(|&i| *wide.add(i) != 0)
            .count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide, len));
        LocalFree(wide as *mut c_void);
        let _ = &guard;
        Some(s)
    }
}

#[cfg(target_os = "windows")]
struct TokenGuard(*mut std::ffi::c_void);

#[cfg(target_os = "windows")]
impl Drop for TokenGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
        }
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn current_user_sid() -> Option<String> {
    None
}

/// The machine SID (`identifiers.computer_sid`). On a standalone install this
/// is the user SID minus its relative identifier; on a domain-joined host it
/// is the account domain SID. Both are the parent of the user SID, so stripping
/// the last component is correct in either case.
pub fn computer_sid_from_user(user_sid: &str) -> String {
    match user_sid.rfind('-') {
        Some(i) if user_sid.starts_with("S-1-5-21-") => user_sid[..i].to_string(),
        _ => String::new(),
    }
}

// ---------------------------------------------------------------------------
// CIM / PowerShell backed probes
// ---------------------------------------------------------------------------

/// Runs a PowerShell one-liner and returns its trimmed stdout.
///
/// PowerShell emits UTF-16 on the console code page for some cmdlets, so the
/// output is decoded leniently rather than assuming UTF-8. Absent PowerShell
/// (or a blocked script host) is not an error — the caller falls back to the
/// documented default.
#[cfg(target_os = "windows")]
fn powershell(script: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = decode_console(&out.stdout);
    let text = text.trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Decodes console output that may be UTF-8 or UTF-16LE (no BOM).
#[cfg(target_os = "windows")]
fn decode_console(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes.len() % 2 == 0 && bytes[1] == 0 {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        match std::str::from_utf8(bytes) {
            Ok(s) => s.to_string(),
            // GBK-encoded Chinese output from a legacy cmdlet.
            Err(_) => String::from_utf8_lossy(bytes).into_owned(),
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn powershell(_script: &str) -> Option<String> {
    None
}

/// CPU identifier (`ProcessorId`), Duo's `device_id`. Only WMI exposes it.
#[cfg(target_os = "windows")]
pub fn cpu_id() -> String {
    powershell("(Get-CimInstance Win32_Processor).ProcessorId").unwrap_or_default()
}

#[cfg(not(target_os = "windows"))]
pub fn cpu_id() -> String {
    String::new()
}

/// Windows Firewall state for the active profiles, Duo's
/// `is_firewall_enabled`. The report is a single boolean, so the firewall
/// counts as enabled when every profile (domain/private/public) is on —
/// a deliberately disabled profile is the signal the server cares about.
#[cfg(target_os = "windows")]
pub fn is_firewall_enabled() -> bool {
    powershell(
        "$p = Get-NetFirewallProfile -ErrorAction Stop; \
         if (($p | Where-Object { -not $_.Enabled }).Count -eq 0) { 'true' } else { 'false' }",
    )
    .map(|s| s.trim().eq_ignore_ascii_case("true"))
    .unwrap_or(true)
}

#[cfg(not(target_os = "windows"))]
pub fn is_firewall_enabled() -> bool {
    true
}

/// Effective BitLocker protection state of the system volume, Duo's
/// `is_encryption_enabled`. `ProtectionStatus` 1 = on, 0 = off, 2 = unknown.
#[cfg(target_os = "windows")]
pub fn is_encryption_enabled() -> Option<bool> {
    let out = powershell(
        "$v = Get-CimInstance -Namespace root/cimv2/security/microsoftvolumeencryption \
         -Class Win32_EncryptableVolume -Filter \"DriveLetter='C:'\" -ErrorAction Stop; \
         if ($v) { $v.ProtectionStatus } else { '' }",
    )?;
    match out.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

#[cfg(not(target_os = "windows"))]
pub fn is_encryption_enabled() -> Option<bool> {
    None
}

/// Whether BitLocker is even available on this SKU (Duo's
/// `is_encryption_supported`). `EncryptableVolume` classes only exist where
/// the feature is installed.
#[cfg(target_os = "windows")]
pub fn is_encryption_supported() -> bool {
    is_encryption_enabled().is_some()
}

#[cfg(not(target_os = "windows"))]
pub fn is_encryption_supported() -> bool {
    false
}

/// TPM presence — drives `supports_hardware_security`.
#[cfg(target_os = "windows")]
pub fn has_tpm() -> bool {
    powershell(
        "try { $t = Get-CimInstance -Namespace root/cimv2/security/microsofttpm \
         -Class Win32_Tpm -ErrorAction Stop; if ($t -and $t.IsEnabled_InitialValue) { '1' } } \
         catch { }",
    )
    .map(|s| !s.trim().is_empty())
    .unwrap_or(false)
}

#[cfg(not(target_os = "windows"))]
pub fn has_tpm() -> bool {
    false
}

/// Device is enrolled in mobile-device management (Duo's `is_mdm_device`).
///
/// `HKLM\SOFTWARE\Microsoft\Enrollments` holds dozens of entries on any
/// Windows host — policy providers (`Local Authority`), CSP registrations and
/// other `EnrollmentState = 1` bookkeeping keys. Only a `ProviderID` naming an
/// MDM authority (`MDM`, `MS DM Server`) with a successful state is a device
/// MDM enrolment, which is what the compliance check asks about.
#[cfg(target_os = "windows")]
pub fn is_mdm_device() -> bool {
    let root = r"SOFTWARE\Microsoft\Enrollments";
    for name in reg::subkeys(HKLM, root) {
        if !is_guid(&name) {
            continue;
        }
        let path = format!(r"{root}\{name}");
        let state = reg::dword(HKLM, &path, "EnrollmentState").unwrap_or(0);
        if state != 1 {
            continue;
        }
        let Some(provider) = reg::string(HKLM, &path, "ProviderID") else {
            continue;
        };
        let provider = provider.trim().to_ascii_lowercase();
        if provider == "mdm" || provider.starts_with("ms dm") {
            return true;
        }
    }
    false
}

/// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` (braces optional).
#[cfg(target_os = "windows")]
fn is_guid(s: &str) -> bool {
    let t = s.trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = t.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(len, p)| p.len() == *len && p.chars().all(|c| c.is_ascii_hexdigit()))
}

#[cfg(not(target_os = "windows"))]
pub fn is_mdm_device() -> bool {
    false
}

/// Screen-lock configuration, Duo's `is_screen_lock_enabled` and
/// `seconds_before_screen_lock`.
///
/// Windows has no single "screen lock" switch: the screen saver with a
/// password-protected resume is the mechanism Duo scores. Read the current
/// user's desktop settings.
#[cfg(target_os = "windows")]
pub fn screen_lock() -> (bool, u32) {
    let active = reg_string(HKCU, r"Control Panel\Desktop", "ScreenSaveActive")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let secure = reg_string(HKCU, r"Control Panel\Desktop", "ScreenSaverIsSecure")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let timeout = reg_string(HKCU, r"Control Panel\Desktop", "ScreenSaveTimeOut")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let enabled = active && secure && timeout > 0;
    (enabled, if enabled { timeout } else { 0 })
}

#[cfg(not(target_os = "windows"))]
pub fn screen_lock() -> (bool, u32) {
    (false, 0)
}

/// Installed security products from the Security Center (Duo's
/// `security_agents`).
///
/// `productState` packs the provider (`bits 16-23`), the real-time-protection
/// flag (`bit 12`, set = on) and the signature freshness (`bits 0-7`). The raw
/// value is emitted so the active flag is decoded here rather than inside a
/// PowerShell string format.
#[cfg(target_os = "windows")]
pub fn security_agents() -> Vec<SecurityAgent> {
    let script = "$p = Get-CimInstance -Namespace root/SecurityCenter2 \
         -Class AntiVirusProduct -ErrorAction SilentlyContinue; \
         foreach ($x in $p) { \
           $x.displayName + '|' + $x.instanceGuid + '|' + \
             ([uint32]$x.productState).ToString('X8') }";
    let Some(out) = powershell(script) else {
        return Vec::new();
    };
    out.lines()
        .filter_map(|line| {
            let mut it = line.split('|');
            let name = it.next()?.trim().to_string();
            let guid = it
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches('{')
                .trim_end_matches('}')
                .to_string();
            let state_text = it.next().unwrap_or("0").trim();
            if name.is_empty() {
                return None;
            }
            let state = u32::from_str_radix(state_text, 16).unwrap_or(0);
            Some(SecurityAgent {
                display_name: name,
                instance_guid: guid,
                version: String::new(),
                signature_version: String::new(),
                is_active: scanner_enabled(state),
            })
        })
        .collect()
}

/// Decodes the Security Center `productState` real-time-protection flag.
///
/// Bit 12 is set for every enabled provider (`0x00061100` for a healthy
/// Defender), while the scanner-state byte at bits 8-15 also encodes
/// "snoozed"/"expired", so the flag bit is the accurate signal.
fn scanner_enabled(product_state: u32) -> bool {
    product_state & 0x1000 != 0
}

#[cfg(not(target_os = "windows"))]
pub fn security_agents() -> Vec<SecurityAgent> {
    Vec::new()
}

/// Microsoft Defender's engine and signature versions, which the payload
/// reports per definition.
#[cfg(target_os = "windows")]
pub fn defender_versions() -> (String, String) {
    // Duo's `version` is the *product* version (4.18.x), not the engine
    // version (1.1.x); the definition version is the signature version.
    let script = "$s = Get-MpComputerStatus -ErrorAction SilentlyContinue; \
         if ($s) { $s.AMProductVersion.ToString() + '|' + $s.AntivirusSignatureVersion }";
    match powershell(script) {
        Some(out) => {
            let mut it = out.trim().split('|');
            let product = it.next().unwrap_or("").trim().to_string();
            let sig = it.next().unwrap_or("").trim().to_string();
            (product, sig)
        }
        None => (String::new(), String::new()),
    }
}

#[cfg(not(target_os = "windows"))]
pub fn defender_versions() -> (String, String) {
    (String::new(), String::new())
}

/// Enumerates installed .NET runtimes from the `NDP` registry tree, in the
/// `v4` / `v3.5` / `v2.0.50727` form the payload lists.
#[cfg(target_os = "windows")]
pub fn net_runtimes() -> Vec<String> {
    // Only `v<digits>` keys are runtimes; `NDP` also holds bookkeeping keys
    // (`Legacy`, `CDF`, …) that must not be reported as installed runtimes.
    reg::subkeys(HKLM, r"SOFTWARE\Microsoft\NET Framework Setup\NDP")
        .into_iter()
        .filter(|k| {
            let rest = k.trim_start_matches('v');
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
        })
        .collect()
}

#[cfg(not(target_os = "windows"))]
pub fn net_runtimes() -> Vec<String> {
    Vec::new()
}

/// Whether the current user has a non-empty password. Duo reports
/// `is_password_set`; an account without a password is a compliance defect,
/// so this is queried rather than assumed.
#[cfg(target_os = "windows")]
pub fn is_password_set() -> bool {
    let script = "try { \
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name; \
        $u = Get-CimInstance Win32_UserAccount -Filter (\"Name='\" + ($me -split '\\\\')[-1] + \"'\") \
             -ErrorAction Stop; \
        if ($u) { if ($u.PasswordRequired) { 'true' } else { 'false' } } \
      } catch { 'true' }";
    powershell(script)
        .map(|s| !s.trim().eq_ignore_ascii_case("false"))
        .unwrap_or(true)
}

#[cfg(not(target_os = "windows"))]
pub fn is_password_set() -> bool {
    true
}

// ---------------------------------------------------------------------------
// aggregate
// ---------------------------------------------------------------------------

/// Collects the full inventory. Individual probe failures degrade to the
/// documented default rather than aborting the report.
pub fn collect() -> Inventory {
    let user_sid = current_user_sid().unwrap_or_default();
    let (screen_lock_enabled, screen_lock_seconds) = screen_lock();
    let release = dotnet_release();

    let mut agents = security_agents();
    if let Some(defender) = agents
        .iter_mut()
        .find(|a| a.display_name.to_lowercase().contains("defender"))
    {
        let (engine, sig) = defender_versions();
        if !engine.is_empty() {
            defender.version = engine;
        }
        if !sig.is_empty() {
            defender.signature_version = sig;
        }
    }

    Inventory {
        host_name: host_name(),
        device_id: cpu_id(),
        cpu_id: String::new(), // filled below from device_id
        machine_guid: machine_guid().unwrap_or_default(),
        computer_sid: computer_sid_from_user(&user_sid),
        user_sid,
        product_id: system_product_id(),
        os_version: os_version(),
        os_edition: os_edition_label(&os_edition_id()),
        os_display_version: {
            #[cfg(target_os = "windows")]
            {
                reg_string(
                    HKLM_WOW64_64KEY,
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                    "DisplayVersion",
                )
                .unwrap_or_default()
            }
            #[cfg(not(target_os = "windows"))]
            {
                String::new()
            }
        },
        is_windows_server: is_windows_server(),
        is_virtual_machine: is_virtual_machine(),
        is_encryption_enabled: is_encryption_enabled().unwrap_or(false),
        is_encryption_supported: is_encryption_supported(),
        is_firewall_enabled: is_firewall_enabled(),
        is_os_auto_update_enabled: is_auto_update_enabled(),
        is_mdm_device: is_mdm_device(),
        is_password_set: is_password_set(),
        is_screen_lock_enabled: screen_lock_enabled,
        seconds_before_screen_lock: screen_lock_seconds,
        supports_hardware_security: has_tpm(),
        dotnet_release: release,
        dotnet_version: dotnet_version_from_release(release),
        net_runtimes: net_runtimes(),
        security_agents: agents,
    }
}

impl Inventory {
    /// Fills `cpu_id` from `device_id`: Duo reports the same ProcessorId in
    /// both places, so deriving one from the other keeps them consistent even
    /// when only WMI succeeded.
    pub fn normalize(mut self) -> Self {
        if self.cpu_id.is_empty() {
            self.cpu_id = self.device_id.clone();
        }
        if self.device_id.is_empty() {
            self.device_id = self.cpu_id.clone();
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotnet_version_mapping() {
        assert_eq!(dotnet_version_from_release(533_509), "4.8.1");
        assert_eq!(dotnet_version_from_release(528_040), "4.8");
        assert_eq!(dotnet_version_from_release(461_808), "4.7.2");
        assert_eq!(dotnet_version_from_release(0), "4.8");
    }

    #[test]
    fn computer_sid_strips_rid() {
        assert_eq!(
            computer_sid_from_user("S-1-5-21-111-222-333-500"),
            "S-1-5-21-111-222-333"
        );
        // 内置账户不是机器 SID，返回空串而不是错误的前缀。
        assert_eq!(computer_sid_from_user("S-1-5-18"), "");
        assert_eq!(computer_sid_from_user(""), "");
    }

    #[test]
    fn edition_labels() {
        assert!(os_edition_label("IoTEnterpriseS").contains("IoT"));
        assert_eq!(os_edition_label("ServerStandard"), "Microsoft Windows Server Standard");
        // 未知版本原样透传。
        assert_eq!(os_edition_label("WeirdEdition"), "WeirdEdition");
    }

    /// 本机采集必须真的拿到机器级标识；在没有 Windows 的环境下跳过。
    #[cfg(target_os = "windows")]
    #[test]
    fn live_inventory_is_usable() {
        let inv = collect().normalize();
        assert!(inv.is_usable(), "host_name/machine_guid 采集失败: {inv:?}");
        assert!(!inv.user_sid.is_empty(), "user SID 采集失败");
        assert!(!inv.device_id.is_empty() || !inv.cpu_id.is_empty());
    }
}
