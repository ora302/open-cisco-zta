pub mod schema;

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
pub use schema::{EnrollmentState, ZtnaConfig, ZtnaConfigWrapper};

static CUSTOM_CONFIG_DIR: OnceLock<PathBuf> = OnceLock::new();

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn lookup_user_home_dir(username: &str) -> Option<PathBuf> {
    use std::ffi::{CStr, CString};

    let c_user = CString::new(username).ok()?;
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let mut buf = vec![0 as libc::c_char; 4096];

        let rc = libc::getpwnam_r(
            c_user.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        );
        if rc == 0 && !result.is_null() && !pwd.pw_dir.is_null() {
            let dir_str = CStr::from_ptr(pwd.pw_dir).to_str().ok()?;
            if !dir_str.is_empty() {
                return Some(PathBuf::from(dir_str));
            }
        }
    }
    None
}

/// Writes a file that carries a token, cookie or private key.
///
/// On Unix the parent directory is created 0700 and the file is replaced
/// atomically with mode 0600. `OpenOptions::mode` only applies to a newly
/// created file, so the mode is also set explicitly: an older 0644 file (or a
/// leftover temp file) must not survive the rewrite.
#[cfg(unix)]
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .with_context(|| format!("Failed to create config dir {:?}", parent))?;

    let tmp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state")
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("Failed to open {:?}", tmp))?;
    f.write_all(bytes)
        .with_context(|| format!("Failed to write {:?}", tmp))?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    drop(f);
    fs::rename(&tmp, path).with_context(|| format!("Failed to replace {:?}", path))?;
    Ok(())
}

/// Windows keeps the file private through `%APPDATA%` ACLs. `fs::rename`
/// cannot replace an existing file there, so write in place.
#[cfg(not(unix))]
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create config dir {:?}", parent))?;
    }
    fs::write(path, bytes).with_context(|| format!("Failed to write {:?}", path))?;
    Ok(())
}

pub struct ConfigManager {
    base_dir: PathBuf,
}

impl Default for ConfigManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigManager {
    pub fn default_dir() -> PathBuf {
        if let Some(custom) = CUSTOM_CONFIG_DIR.get() {
            custom.clone()
        } else if let Ok(custom) = std::env::var("ZTA_CONFIG_DIR") {
            PathBuf::from(custom)
        } else if let Ok(appdata) = std::env::var("APPDATA") {
            PathBuf::from(appdata).join("open-cisco-zta")
        } else if let Ok(userprofile) = std::env::var("USERPROFILE") {
            PathBuf::from(userprofile).join(".config").join("open-cisco-zta")
        } else if let Ok(sudo_user) = std::env::var("SUDO_USER") {
            if sudo_user != "root" {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                if let Some(home) = lookup_user_home_dir(&sudo_user) {
                    return home.join(".config").join("open-cisco-zta");
                }
                PathBuf::from(format!("/home/{sudo_user}/.config/open-cisco-zta"))
            } else {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
                PathBuf::from(home).join(".config").join("open-cisco-zta")
            }
        } else {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            PathBuf::from(home).join(".config").join("open-cisco-zta")
        }
    }

    pub fn new() -> Self {
        Self {
            base_dir: Self::default_dir(),
        }
    }

    pub fn with_dir<P: Into<PathBuf>>(dir: P) -> Self {
        let base_dir = dir.into();
        let _ = CUSTOM_CONFIG_DIR.set(base_dir.clone());
        Self { base_dir }
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn enrollment_path(&self) -> PathBuf {
        let primary = self.base_dir.join("enrollment.json");
        if primary.exists() {
            primary
        } else if let Some(official) = Self::find_official_enrollment_file() {
            official
        } else {
            primary
        }
    }

    pub fn ztna_config_path(&self) -> PathBuf {
        let primary = self.base_dir.join("ztna_config.json");
        if primary.exists() {
            primary
        } else if let Some(official) = Self::find_official_config_file() {
            official
        } else {
            primary
        }
    }

    pub fn cert_path(&self) -> PathBuf {
        self.base_dir.join("client_cert.pem")
    }

    pub fn key_path(&self) -> PathBuf {
        self.base_dir.join("client_key.pem")
    }

    fn find_official_enrollment_file() -> Option<PathBuf> {
        Self::find_newest_official(&["/opt/cisco/secureclient/zta/enrollments"], "enrollments")
    }

    fn find_official_config_file() -> Option<PathBuf> {
        Self::find_newest_official(
            &["/opt/cisco/secureclient/zta/enrollments/cached_configs"],
            "enrollments/cached_configs",
        )
    }

    /// Newest `*.json` in the official client's directory. `read_dir` order is
    /// arbitrary, so picking the first entry could load another tenant's
    /// enrollment when the machine has more than one.
    fn find_newest_official(unix_dirs: &[&str], windows_suffix: &str) -> Option<PathBuf> {
        let mut candidates: Vec<PathBuf> = unix_dirs.iter().map(PathBuf::from).collect();
        if let Ok(pd) = std::env::var("ProgramData") {
            candidates.push(
                PathBuf::from(pd)
                    .join("Cisco")
                    .join("Cisco Secure Client")
                    .join("ZTA")
                    .join(windows_suffix),
            );
        }
        candidates
            .into_iter()
            .find_map(|dir| crate::control::import_official::newest_json(&dir, None).ok())
    }

    pub fn load_enrollment(&self) -> Result<EnrollmentState> {
        let path = self.enrollment_path();
        let content = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read enrollment file at {:?}", path))?;
        let state: EnrollmentState = serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse enrollment json at {:?}", path))?;
        Ok(state)
    }

    pub fn load_ztna_config(&self) -> Result<ZtnaConfig> {
        let path = self.ztna_config_path();
        let content = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read ztna config at {:?}", path))?;
        let wrapper: ZtnaConfigWrapper = serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse ztna config json at {:?}", path))?;
        Ok(wrapper.ztna_config)
    }

    pub fn save_enrollment(&self, state: &EnrollmentState) -> Result<()> {
        let path = self.base_dir.join("enrollment.json");
        let content = serde_json::to_string_pretty(state)?;
        write_private(&path, content.as_bytes())
    }

    /// Mirrors the official agent's `UpdateEnrollmentAfterCertRenewal`:
    /// refreshes the certificate metadata the enrollment file carries so that
    /// `status` / `diag` / `renewal-status` describe the identity the data
    /// plane is actually using, not the one that was replaced.
    ///
    /// Only the certificate fields are touched; everything else is preserved.
    pub fn refresh_enrollment_cert_metadata(
        &self,
        device_id: Option<&str>,
        thumbprint: Option<&str>,
        not_after_rfc3339: Option<&str>,
        cert_alias: Option<&str>,
    ) -> Result<EnrollmentState> {
        let mut state = self.load_enrollment()?;
        if let Some(id) = device_id {
            state.ztna_device_id = id.to_string();
        }
        if let Some(expiry) = not_after_rfc3339 {
            state.certificate_expiration_time = Some(expiry.to_string());
            state.certificate_state = Some("valid".to_string());
        }
        if let Some(alias) = cert_alias {
            state.client_cert_alias = Some(alias.to_string());
        }
        // `cert_source` is already authoritative for the data plane; recording
        // the hash keeps the file self-describing for operators.
        if let Some(tp) = thumbprint {
            state.cert_thumbprint = Some(tp.to_string());
        }
        self.save_enrollment(&state)?;
        Ok(state)
    }

    pub fn save_ztna_config(&self, config: &ZtnaConfig) -> Result<()> {
        let path = self.base_dir.join("ztna_config.json");
        let wrapper = ZtnaConfigWrapper {
            ztna_config: config.clone(),
        };
        let content = serde_json::to_string_pretty(&wrapper)?;
        write_private(&path, content.as_bytes())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn write_private_is_owner_only_and_leaves_no_temp_file() {
        let dir = std::env::temp_dir().join(format!("ocz-wp-{}", uuid::Uuid::new_v4()));
        let path = dir.join("state.json");

        write_private(&path, b"one").expect("first write");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o077,
            0,
            "config dir must not be group/world accessible"
        );

        write_private(&path, b"two").expect("replacement write");
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        let entries = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(entries, 1, "temp file was left behind");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
