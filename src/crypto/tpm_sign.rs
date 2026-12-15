//! Pure-Rust TPM 2.0 ECDSA signing via the Windows TBS API.
//!
//! Replaces the `duosign.exe` helper with an in-process implementation that
//! reproduces, byte-for-byte, the TPM command chain Duo Desktop performs
//! through TSS.Net (verified against the production SSE posture endpoint):
//!
//! 1. `TPM2_CreatePrimary(RH_OWNER, empty auth)` — deterministically rebuilds
//!    Duo's storage primary from the owner seed (empty hierarchy auth; the
//!    decompiled TSS.Net `TbsDevice.GetTpmAuth()` always returns `new byte[0]`).
//!    Template: AES-128-CFB restricted-decrypt ECC P256, attrs
//!    `FixedTPM|FixedParent|SensitiveDataOrigin|UserWithAuth|Restricted|Decrypt`.
//! 2. `TPM2_Load(parent, privBlob, pubBlob)` — loads the device signing key
//!    described by the Duo key blobs in `C:\ProgramData\Duo\Keys`.
//! 3. `TPM2_Sign(key, SHA256(SHA256(payload)), NULL scheme, NULL ticket)`.
//! 4. DER-encode `(r, s)` (minimal encoding with ASN.1 sign padding).
//!
//! All authorization sessions are empty password sessions (`PW` handle, empty
//! auth), mirroring TSS.Net. The private key never leaves the TPM.

use anyhow::{bail, Context, Result};

// TPM constants (see TCG TPM2 spec Part 2/3 — wire codes cross-verified
// against a byte dump of TSS.Net talking to the real Windows TPM).
const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const CC_CREATE: u32 = 0x0000_0153;
const CC_LOAD: u32 = 0x0000_0157;
const CC_SIGN: u32 = 0x0000_015D;
const CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const RH_OWNER: u32 = 0x4000_0001;
const RH_NULL: u32 = 0x4000_0007;
const PW_SESSION_HANDLE: u32 = 0x4000_0009;
const ALG_SHA256: u16 = 0x000B;
const ALG_AES: u16 = 0x0006;
const ALG_CFB: u16 = 0x0043;
const ALG_NULL: u16 = 0x0010;
const ALG_ECDSA: u16 = 0x0018;
const ALG_ECC: u16 = 0x0023;
const CURVE_NIST_P256: u16 = 0x0003;
const ST_HASHCHECK: u16 = 0x8024;
// FixedTPM|FixedParent|SensitiveDataOrigin|UserWithAuth|Restricted|Decrypt
// (values per TSS.Net ObjectAttr — cross-verified against a real TPM dump)
const DUO_PRIMARY_ATTRS: u32 = 0x0003_0072;
// FixedTPM|FixedParent|SensitiveDataOrigin|UserWithAuth|Sign (no restricted).
const SIGN_KEY_ATTRS: u32 = 0x0004_0072;

/// Signs `data` with the TPM-resident key described by the Duo key blobs.
/// Returns the minimal DER-encoded ECDSA signature.
pub fn tpm_sign(priv_blob: &[u8], pub_blob: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    #[cfg(target_os = "windows")]
    {
        windows::sign(priv_blob, pub_blob, data)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (priv_blob, pub_blob, data);
        bail!("TPM signing is only implemented on Windows (TBS API)")
    }
}

/// Creates a TPM-resident ECDSA P-256 signing key under Duo's deterministic
/// storage primary and returns the pair in Duo's on-disk shape:
/// `(TPM2B_PRIVATE including its size prefix, TPMT_PUBLIC without it)`.
///
/// The 88-byte public area uses an `ECDSA/SHA-256` scheme, matching the Duo
/// computer-key files; the matching private area is 96 bytes. Devices that
/// never installed the official client can use this pair for DHA device
/// registration. Note that Cisco ACME still decides separately whether to
/// issue a client certificate for the device.
pub fn create_signing_key() -> Result<(Vec<u8>, Vec<u8>)> {
    #[cfg(target_os = "windows")]
    {
        windows::create_signing_key()
    }
    #[cfg(not(target_os = "windows"))]
    {
        bail!("TPM key creation is only implemented on Windows (TBS API)")
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::*;
    use std::ffi::c_void;

    // kernel32 import lib ships with the GNU toolchain; tbs.dll does not, so
    // its three functions are resolved at runtime via GetProcAddress.
    extern "system" {
        fn GetModuleHandleA(name: *const u8) -> isize;
        fn LoadLibraryA(name: *const u8) -> isize;
        fn GetProcAddress(module: isize, name: *const u8) -> *mut c_void;
    }

    type TbsiContextCreate = unsafe extern "system" fn(*const u32, *mut u32) -> u32;
    type TbsipSubmitCommand = unsafe extern "system" fn(
        context: u32,
        locality: u8,
        priority: u32,
        input: *const u8,
        input_len: u32,
        output: *mut u8,
        output_len: *mut u32,
    ) -> u32;
    type TbsiContextClose = unsafe extern "system" fn(context: u32) -> u32;

    fn resolve<T: Copy>(module: isize, name: &[u8]) -> Result<T> {
        unsafe {
            let p = GetProcAddress(module, name.as_ptr());
            if p.is_null() {
                bail!(
                    "tbs.dll!{} not found",
                    String::from_utf8_lossy(&name[..name.len() - 1])
                );
            }
            Ok(std::mem::transmute_copy(&p))
        }
    }

    struct Tbs {
        context: u32,
        submit: TbsipSubmitCommand,
        close: TbsiContextClose,
    }

    impl Tbs {
        /// Connects to the local TPM via tbs.dll (TBS_CONTEXT_PARAMS2,
        /// version 2, flags `TBS_INCLUDE_TPM20`).
        fn connect() -> Result<Self> {
            unsafe {
                let mut module = GetModuleHandleA(b"tbs.dll\0".as_ptr());
                if module == 0 {
                    module = LoadLibraryA(b"tbs.dll\0".as_ptr());
                }
                if module == 0 {
                    bail!("tbs.dll could not be loaded");
                }
                let create: TbsiContextCreate = resolve(module, b"Tbsi_Context_Create\0")?;
                let submit: TbsipSubmitCommand = resolve(module, b"Tbsip_Submit_Command\0")?;
                let close: TbsiContextClose = resolve(module, b"Tbsip_Context_Close\0")?;

                // TBS_CONTEXT_PARAMS2 { version = 2, flags = TBS_INCLUDE_TPM20 (0x4) }
                let params: [u32; 2] = [2, 0x4];
                let mut context: u32 = 0;
                let rc = create(params.as_ptr(), &mut context);
                if rc != 0 {
                    bail!("Tbsi_Context_Create failed: {rc:#010x}");
                }
                Ok(Self { context, submit, close })
            }
        }

        fn submit(&self, req: &[u8], out_cap: usize) -> Result<Vec<u8>> {
            let mut out = vec![0u8; out_cap];
            let mut out_len = out.len() as u32;
            unsafe {
                let rc = (self.submit)(
                    self.context,
                    0,   // locality: none
                    200, // TBS_COMMAND_PRIORITY_NORMAL+
                    req.as_ptr(),
                    req.len() as u32,
                    out.as_mut_ptr(),
                    &mut out_len,
                );
                if rc != 0 {
                    bail!("Tbsip_Submit_Command failed: {rc:#010x}");
                }
            }
            out.truncate(out_len as usize);
            if out.len() < 10 {
                bail!("TPM response too short ({} bytes)", out.len());
            }
            let rc = u32::from_be_bytes([out[6], out[7], out[8], out[9]]);
            if rc != 0 {
                bail!("TPM command rejected: rc={rc:#010x}");
            }
            Ok(out)
        }

        fn flush(&self, handle: u32) {
            let _ = self.submit(&command(CC_FLUSH_CONTEXT, &[handle], false, &[]), 4096);
        }
    }

    impl Drop for Tbs {
        fn drop(&mut self) {
            unsafe { (self.close)(self.context) };
        }
    }

    pub(super) fn sign(priv_blob: &[u8], pub_blob: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        if priv_blob.len() < 2 || pub_blob.len() < 88 {
            bail!("invalid Duo key blobs (priv {} B, pub {} B)", priv_blob.len(), pub_blob.len());
        }

        let tbs = Tbs::connect().context("failed to open TBS context")?;

        // 1. Rebuild Duo's storage primary from the owner seed (empty auth).
        let resp = tbs.submit(&create_primary_cmd(), 8192)?;
        let parent = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]);

        // 2. Load the device signing key (parent has empty auth; blobs are
        //    already in TPM2B wire form).
        let mut load = Vec::new();
        load.extend_from_slice(priv_blob); // TPM2B_PRIVATE as-is
        load.extend((pub_blob.len() as u16).to_be_bytes()); // TPM2B_PUBLIC wrapping TPMT_PUBLIC
        load.extend_from_slice(pub_blob);
        let resp = tbs.submit(&command(CC_LOAD, &[parent], true, &load), 8192)?;
        let key = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]);

        // 3. Sign SHA256(SHA256(payload)) — Duo's TpmHash.FromData + tpm.Hash
        //    semantics collapse to a double hash over the signed bytes.
        let digest = super::double_sha256(data);

        // Wire layout (from the TSS.Net dump): digest as 2B-size-prefixed
        // blob (no alg prefix), NULL sig scheme, NULL hashcheck ticket.
        let mut params = Vec::new();
        params.extend((digest.len() as u16).to_be_bytes());
        params.extend_from_slice(&digest);
        params.extend(ALG_NULL.to_be_bytes()); // sig scheme NULL
        params.extend(ST_HASHCHECK.to_be_bytes()); // NULL ticket tag
        params.extend(RH_NULL.to_be_bytes()); // NULL ticket hierarchy
        params.extend(0u16.to_be_bytes()); // NULL ticket digest (empty)
        let resp = tbs.submit(&command(CC_SIGN, &[key], true, &params), 8192)?;

        // 4. Parse TPMT_SIGNATURE from the response. Sign has no response
        // handles; a ST_SESSIONS response carries a paramSize u32 first.
        // Layout: scheme u16 + SignatureEcdsa { hashAlg u16, r 2B, s 2B }.
        let p = if u16::from_be_bytes([resp[0], resp[1]]) == ST_SESSIONS {
            &resp[14..]
        } else {
            &resp[10..]
        };
        let _scheme = u16::from_be_bytes([p[0], p[1]]);
        if _scheme != ALG_ECDSA {
            bail!("unexpected signature scheme {:#06x}", _scheme);
        }
        let _hash = u16::from_be_bytes([p[2], p[3]]);
        let rlen = u16::from_be_bytes([p[4], p[5]]) as usize;
        let r = &p[6..6 + rlen];
        let i = 6 + rlen;
        let slen = u16::from_be_bytes([p[i], p[i + 1]]) as usize;
        let s = &p[i + 2..i + 2 + slen];

        tbs.flush(key);
        tbs.flush(parent);

        Ok(der_ecdsa(r, s))
    }

    /// Builds a TPM2 command: header + handles [+ authorizationSize + PW
    /// sessions] + params. TSS.Net attaches one empty password session per
    /// authorization handle.
    fn command(cc: u32, handles: &[u32], with_session: bool, params: &[u8]) -> Vec<u8> {
        let tag = if with_session { ST_SESSIONS } else { ST_NO_SESSIONS };
        let sessions = if with_session {
            // PW session: handle + null nonce + attr CONTINUE + null hmac.
            let mut s = Vec::with_capacity(9);
            s.extend(PW_SESSION_HANDLE.to_be_bytes());
            s.extend(0u16.to_be_bytes()); // nonceSize = 0
            s.push(0x01); // attr: continueSession
            s.extend(0u16.to_be_bytes()); // hmacSize = 0
            s
        } else {
            Vec::new()
        };
        let total = 10 + handles.len() * 4
            + if with_session { 4 } else { 0 }
            + sessions.len()
            + params.len();
        let mut out = Vec::with_capacity(total);
        out.extend(tag.to_be_bytes());
        out.extend((total as u32).to_be_bytes());
        out.extend(cc.to_be_bytes());
        for h in handles {
            out.extend(h.to_be_bytes());
        }
        if with_session {
            out.extend((sessions.len() as u32).to_be_bytes());
            out.extend(sessions);
        }
        out.extend_from_slice(params);
        out
    }

    /// `TPM2_CreatePrimary(RH_OWNER)` with Duo's exact storage-primary template.
    /// Layout mirrors the byte dump of TSS.Net talking to the real TPM:
    /// sensitive is a size-prefixed TPM2B, TPMT_PUBLIC is type-first.
    pub(super) fn create_primary_cmd() -> Vec<u8> {
        // TPM2B_SENSITIVE_CREATE { outer size = 4, empty auth, empty data }
        let mut params = Vec::new();
        params.extend(4u16.to_be_bytes());
        params.extend(0u16.to_be_bytes()); // auth size 0
        params.extend(0u16.to_be_bytes()); // sensitive data size 0

        // TPMT_PUBLIC (type-first): type=ECC, nameAlg=SHA256, attrs,
        // empty authPolicy, TPMS_ECC_PARMS {sym=AES128-CFB, scheme=NULL,
        // curve=P256, kdf=NULL, unique={0,0}}
        let mut public = Vec::new();
        public.extend(ALG_ECC.to_be_bytes()); // type
        public.extend(ALG_SHA256.to_be_bytes()); // nameAlg
        public.extend(DUO_PRIMARY_ATTRS.to_be_bytes());
        public.extend(0u16.to_be_bytes()); // authPolicy size 0
        public.extend(ALG_AES.to_be_bytes());
        public.extend(128u16.to_be_bytes());
        public.extend(ALG_CFB.to_be_bytes());
        public.extend(ALG_NULL.to_be_bytes()); // signing scheme NULL
        public.extend(CURVE_NIST_P256.to_be_bytes());
        public.extend(ALG_NULL.to_be_bytes()); // kdf NULL
        public.extend(0u16.to_be_bytes()); // unique.x size 0
        public.extend(0u16.to_be_bytes()); // unique.y size 0
        params.extend((public.len() as u16).to_be_bytes());
        params.extend_from_slice(&public);

        // TPML_PCR_SELECTION: TSS.Net's wire form for an empty selection is
        // 6 zero bytes (count u32 + 2 pad) — replicated verbatim.
        params.extend([0u8; 6]);

        command(CC_CREATE_PRIMARY, &[RH_OWNER], true, &params)
    }

    /// `TPMT_PUBLIC` **content** for the SSE computer signing key — 24 bytes,
    /// **without** the 2-byte `TPM2B_PUBLIC` size prefix. Callers wrap it
    /// themselves (see `create_signing_key`), so this is not the 88-byte blob
    /// that ends up in Duo's `publickey-*` files. Empty `unique` is required
    /// because `SensitiveDataOrigin` lets the TPM generate it; once filled in
    /// by the TPM the public area is 88 bytes (the ECDSA scheme adds two bytes
    /// over a scheme-NULL key).
    pub(super) fn signing_template() -> Vec<u8> {
        let mut public = Vec::new();
        public.extend(ALG_ECC.to_be_bytes());
        public.extend(ALG_SHA256.to_be_bytes());
        public.extend(SIGN_KEY_ATTRS.to_be_bytes());
        public.extend(0u16.to_be_bytes()); // authPolicy size 0
        public.extend(ALG_NULL.to_be_bytes()); // symmetric NULL (signing key)
        public.extend(ALG_ECDSA.to_be_bytes()); // scheme ECDSA
        public.extend(ALG_SHA256.to_be_bytes()); // scheme hash
        public.extend(CURVE_NIST_P256.to_be_bytes());
        public.extend(ALG_NULL.to_be_bytes()); // kdf NULL
        public.extend(0u16.to_be_bytes()); // unique.x size 0
        public.extend(0u16.to_be_bytes()); // unique.y size 0
        public
    }

    pub(super) fn create_signing_key() -> Result<(Vec<u8>, Vec<u8>)> {
        let tbs = Tbs::connect().context("failed to open TBS context")?;

        let resp = tbs.submit(&create_primary_cmd(), 8192)?;
        let parent = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]);

        // TPM2B_SENSITIVE_CREATE: empty userAuth, empty data.
        let mut params = Vec::new();
        params.extend(4u16.to_be_bytes());
        params.extend(0u16.to_be_bytes());
        params.extend(0u16.to_be_bytes());
        let public = signing_template();
        params.extend((public.len() as u16).to_be_bytes());
        params.extend_from_slice(&public);
        params.extend(0u16.to_be_bytes()); // outsideInfo size 0
        params.extend([0u8; 4]); // TPML_PCR_SELECTION { count = 0 }

        let resp = tbs.submit(&command(CC_CREATE, &[parent], true, &params), 8192)?;
        tbs.flush(parent);

        // TPMS_CREATION_DATA follows outPublic; only the first two TPMS are used.
        let tag = u16::from_be_bytes([resp[0], resp[1]]);
        let p = if tag == ST_SESSIONS {
            &resp[14..]
        } else {
            &resp[10..]
        };
        let plen = u16::from_be_bytes([p[0], p[1]]) as usize;
        if p.len() < 2 + plen + 2 {
            bail!("TPM2_Create response truncated (outPrivate)");
        }
        let priv_blob = p[..2 + plen].to_vec();
        let q = &p[2 + plen..];
        let ulen = u16::from_be_bytes([q[0], q[1]]) as usize;
        if q.len() < 2 + ulen {
            bail!("TPM2_Create response truncated (outPublic)");
        }
        // Callers store TPM2B_PRIVATE as-is and TPMT_PUBLIC without its size
        // prefix, which is exactly how the Duo key files are shaped.
        let pub_blob = q[2..2 + ulen].to_vec();
        Ok((priv_blob, pub_blob))
    }

    /// Minimal ASN.1 DER `SEQUENCE(INTEGER r, INTEGER s)` (with sign padding).
    pub(super) fn der_ecdsa(r: &[u8], s: &[u8]) -> Vec<u8> {
        let r = der_integer(r);
        let s = der_integer(s);
        let mut inner = Vec::with_capacity(r.len() + s.len() + 4);
        inner.push(0x02);
        inner.push(r.len() as u8);
        inner.extend_from_slice(&r);
        inner.push(0x02);
        inner.push(s.len() as u8);
        inner.extend_from_slice(&s);
        let mut out = Vec::with_capacity(inner.len() + 2);
        out.push(0x30);
        out.push(inner.len() as u8);
        out.extend_from_slice(&inner);
        out
    }

    pub(super) fn der_integer(v: &[u8]) -> Vec<u8> {
        let mut i = 0;
        while i < v.len() - 1 && v[i] == 0 {
            i += 1;
        }
        let mut out = v[i..].to_vec();
        if !out.is_empty() && out[0] & 0x80 != 0 {
            out.insert(0, 0x00);
        }
        out
    }
}

#[allow(dead_code)]
fn double_sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let h1 = Sha256::digest(data);
    Sha256::digest(h1).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Signs a real payload with the device's real Duo key blobs.
    ///
    /// `#[ignore]`d because it needs this machine's TPM and the key files
    /// under `C:\ProgramData\Duo\Keys` -- neither exists on a CI runner.
    /// Run it deliberately:
    ///
    /// ```text
    /// cargo test --lib the_real_duo_key_signs -- --ignored --nocapture
    /// ```
    ///
    /// This is the probe for "does posture signing still work", which is the
    /// only thing `duosign.exe` could still have been needed for. If this
    /// passes with every Duo service stopped, the subprocess fallback is dead
    /// weight.
    #[test]
    #[ignore = "needs this host's TPM and Duo key blobs"]
    fn the_real_duo_key_signs() {
        let dir = std::path::Path::new(r"C:\ProgramData\Duo\Keys");
        let device = "1000000028d817dd-8431660";
        let priv_blob =
            std::fs::read(dir.join(format!("privatekey-zo-{device}"))).expect("private key blob");
        let pub_blob =
            std::fs::read(dir.join(format!("publickey-zo-{device}"))).expect("public key blob");
        // Sizes are part of Duo's on-disk contract: 96-byte private area and
        // 88-byte public area. A mismatch here means the files are not what
        // the signer expects, so fail loudly rather than signing garbage.
        assert_eq!(priv_blob.len(), 96, "unexpected private blob size");
        assert_eq!(pub_blob.len(), 88, "unexpected public blob size");

        let payload = b"open-cisco-zta tpm_sign standalone probe";
        let der = tpm_sign(&priv_blob, &pub_blob, payload).expect("TPM signing must succeed");
        // A DER-encoded ECDSA P-256 signature is a SEQUENCE of two INTEGERs.
        assert_eq!(der[0], 0x30, "not a DER SEQUENCE: {:02x?}", &der[..4.min(der.len())]);
        assert!(
            (68..=72).contains(&der.len()),
            "unexpected DER length {}, sig={:02x?}",
            der.len(),
            der
        );

        // The same payload must produce a different signature each time: an
        // ECDSA nonce that repeats would leak the private key, so identical
        // output across two runs would be a real defect, not a stability win.
        let again = tpm_sign(&priv_blob, &pub_blob, payload).expect("second signing");
        assert_ne!(der, again, "ECDSA must not reuse its nonce");

        println!("signed {} bytes -> {} byte DER sig", payload.len(), der.len());
        println!("sig[:8] = {:02x?}", &der[..8]);
    }

    #[test]
    fn test_der_integer() {
        // 32-byte value with high bit set gets a 0x00 pad.
        let v = [0xffu8; 32];
        let out = crate::crypto::tpm_sign::windows::der_integer(&v);
        assert_eq!(out.len(), 33);
        assert_eq!(out[0], 0x00);
        // Leading zeros are stripped.
        let mut v2 = vec![0u8; 5];
        v2.extend_from_slice(&[0x01, 0x02, 0x03]);
        let out2 = crate::crypto::tpm_sign::windows::der_integer(&v2);
        assert_eq!(out2, vec![0x01, 0x02, 0x03]);
    }
    #[test]
    fn test_double_sha256() {
        // SHA256(SHA256(b"abc")) precomputed value.
        let expect = [
            0x4f, 0x8b, 0x42, 0xc2, 0x2d, 0xd3, 0x72, 0x9b, 0x51, 0x9b, 0xa6, 0xf6, 0x8d, 0x2d,
            0xa7, 0xcc, 0x5b, 0x2d, 0x60, 0x6d, 0x05, 0xda, 0xed, 0x5a, 0xd5, 0x12, 0x8c, 0xc0,
            0x3e, 0x6c, 0x63, 0x58,
        ];
        assert_eq!(double_sha256(b"abc"), expect);
    }

    #[test]
    fn test_create_primary_layout() {
        let cmd = crate::crypto::tpm_sign::windows::create_primary_cmd();
        assert_eq!(cmd[0..2], 0x8002u16.to_be_bytes());
        assert_eq!(u32::from_be_bytes([cmd[2], cmd[3], cmd[4], cmd[5]]) as usize, cmd.len());
        assert_eq!(&cmd[6..10], &0x0000_0131u32.to_be_bytes());
        assert_eq!(&cmd[10..14], &0x4000_0001u32.to_be_bytes());
        let auth = u32::from_be_bytes([cmd[14], cmd[15], cmd[16], cmd[17]]);
        assert_eq!(auth, 9); // one PW session
        // params start after auth area; sensitive outer size must be 4
        let params = &cmd[18 + 9..];
        assert_eq!(u16::from_be_bytes([params[0], params[1]]), 4);
        // public blob size 26 (TPMT_PUBLIC content)
        assert_eq!(u16::from_be_bytes([params[6], params[7]]), 26);
        // public starts with ECC type
        assert_eq!(&params[8..10], &0x0023u16.to_be_bytes());
    }

    #[test]
    fn test_signing_template_layout() {
        let t = crate::crypto::tpm_sign::windows::signing_template();
        // Returns the TPMT_PUBLIC *content* only: 24 bytes. The 88-byte size
        // Duo writes to `publickey-*` belongs to the full TPM2B_PUBLIC, whose
        // 2-byte length prefix is added by `create_signing_key()`.
        assert_eq!(t.len(), 24);
        assert_eq!(&t[0..2], &0x0023u16.to_be_bytes()); // ECC
        assert_eq!(&t[2..4], &0x000Bu16.to_be_bytes()); // SHA-256 nameAlg
        assert_eq!(
            u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
            0x0004_0072
        ); // sign attrs
        // scheme = ECDSA (0x0018) + hash SHA-256, not NULL.
        assert_eq!(&t[12..14], &0x0018u16.to_be_bytes());
        assert_eq!(&t[14..16], &0x000Bu16.to_be_bytes());
        assert_eq!(&t[16..18], &0x0003u16.to_be_bytes()); // P-256
    }
}
