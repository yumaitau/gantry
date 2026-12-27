//! The ciphers of every TLS connection, and verified TLS to servers that are not spoken to over HTTP.

use std::sync::Arc;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use tokio_rustls::rustls::crypto::{aws_lc_rs, CryptoProvider};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use gantry_services::net_guard::extra_authorities;

use crate::error::{CoreError, CoreResult};

/// What Gantry encrypts TLS connections with: only AES-GCM (ISM-1369). Whoever speaks TLS 1.3 has to know
/// it, and nearly everybody with TLS 1.2 does.
pub fn tls_crypto() -> CryptoProvider {
    let mut crypto = aws_lc_rs::default_provider();
    let is_aes = |name: Option<&str>| name.is_some_and(|name| name.contains("_GCM_"));
    crypto
        .cipher_suites
        .retain(|cipher| is_aes(cipher.suite().as_str()));
    crypto
}

/// Use [`tls_crypto`] wherever nothing else is asked for, as in connections over HTTPS. Call it before
/// anything else.
pub fn use_tls_crypto() {
    // It fails if something is in place already, which nothing puts there.
    let _ = tls_crypto().install_default();
}

/// A connector that accepts only certificates from the authorities in `ca_pem`. If there are none,
/// from those that everything else in Gantry trusts.
pub(crate) fn tls_connector(ca_pem: Option<&str>) -> CoreResult<TlsConnector> {
    let mut roots = RootCertStore::empty();
    match ca_pem.map(str::trim).filter(|pem| !pem.is_empty()) {
        Some(pem) => {
            for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                certificate
                    .map_err(|e| e.to_string())
                    .and_then(|c| roots.add(c).map_err(|e| e.to_string()))
                    .map_err(|e| {
                        CoreError::InvalidInput(format!("a CA certificate cannot be used: {e}"))
                    })?;
            }
            if roots.is_empty() {
                return Err(CoreError::InvalidInput(
                    "the CA certificates contain no certificate in PEM format".to_string(),
                ));
            }
        }
        None => {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let extra = CertificateDer::pem_slice_iter(extra_authorities().unwrap_or_default());
            roots.add_parsable_certificates(extra.flatten());
        }
    }
    let config = ClientConfig::builder_with_provider(Arc::new(tls_crypto()))
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::Internal(format!("TLS cannot be set up: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

#[cfg(test)]
mod tests {
    use tokio_rustls::rustls::version::{TLS12, TLS13};

    #[test]
    fn only_aes_gcm_is_used() {
        let ciphers = super::tls_crypto().cipher_suites;
        for version in [&TLS12, &TLS13] {
            assert!(ciphers.iter().any(|c| c.version() == version));
        }
        for cipher in ciphers {
            let name = format!("{:?}", cipher.suite());
            assert!(name.contains("_AES_") && name.contains("_GCM_"), "{name}");
        }
    }
}
