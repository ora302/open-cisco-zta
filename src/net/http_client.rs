//! Shared HTTP client construction.
//!
//! Every `reqwest::Client` in this crate goes through [`build`] so that proxy
//! and extra-root handling live in one place instead of being re-derived at
//! seven call sites, where they had already drifted.

use anyhow::{Context, Result};
use std::path::Path;

/// Builds the HTTP client used for all Cisco endpoints.
///
/// Extra trust roots come from `ZTA_EXTRA_CA_BUNDLE` (a PEM file). reqwest is
/// compiled with rustls, which does *not* read the Windows certificate store or
/// OpenSSL's `SSL_CERT_FILE`, so a host behind a TLS-inspecting proxy fails with
/// `UnknownIssuer` and no way to fix it from outside the binary. This is a
/// deliberate operator escape hatch: point it at the proxy's root CA to make the
/// client usable on such a network, including for traffic capture.
///
/// The variable is additive — the built-in Mozilla roots stay trusted, so
/// setting it can only widen trust to a CA the operator explicitly named.
pub fn build(timeout: std::time::Duration) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().timeout(timeout);

    if let Ok(path) = std::env::var("ZTA_EXTRA_CA_BUNDLE") {
        let path = Path::new(&path);
        let pem = std::fs::read(path)
            .with_context(|| format!("ZTA_EXTRA_CA_BUNDLE: cannot read {}", path.display()))?;
        // A CA bundle may hold several certificates (a proxy's root plus an
        // intermediate); `from_pem_bundle` returns them all.
        let mut added = 0;
        for cert in reqwest::Certificate::from_pem_bundle(&pem).unwrap_or_default() {
            builder = builder.add_root_certificate(cert);
            added += 1;
        }
        if added == 0 {
            anyhow::bail!(
                "ZTA_EXTRA_CA_BUNDLE: {} contains no PEM certificate",
                path.display()
            );
        }
        tracing::info!("Loaded {} extra root certificate(s) from {}", added, path.display());
    }

    builder.build().context("failed to build HTTP client")
}
