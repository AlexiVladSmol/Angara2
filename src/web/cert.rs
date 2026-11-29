//! Listener certificate checks against the configured bind address.
//!
//! rustls loads the certificate but does not verify that its own leaf matches
//! the configured address. The web service fails closed when the operator
//! certificate is expired, not yet valid, lacks the required SAN, or misses
//! `localhost` for a loopback bind.

use std::net::IpAddr;

use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Safe certificate validation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateError {
    /// The leaf certificate cannot be parsed.
    Parse,
    /// The certificate validity window is in the past.
    Expired,
    /// The certificate validity window has not started.
    NotYetValid,
    /// The leaf has no subjectAltName extension.
    MissingSan,
    /// No IP SAN matches the configured bind address.
    IpMismatch,
    /// A loopback bind requires a `localhost` DNS SAN.
    LocalhostMissing,
}

impl CertificateError {
    /// Safe journal message.
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Parse => "web certificate cannot be parsed",
            Self::Expired => "web certificate has expired",
            Self::NotYetValid => "web certificate is not yet valid",
            Self::MissingSan => "web certificate has no subjectAltName",
            Self::IpMismatch => "web certificate SAN does not match the bind address",
            Self::LocalhostMissing => "loopback web certificate must include DNS:localhost",
        }
    }
}

impl std::fmt::Display for CertificateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for CertificateError {}

/// Validates the leaf certificate for the configured address.
pub(crate) fn validate_bind(leaf_der: &[u8], bind: IpAddr) -> Result<(), CertificateError> {
    let (rest, certificate) =
        X509Certificate::from_der(leaf_der).map_err(|_| CertificateError::Parse)?;
    if !rest.is_empty() {
        return Err(CertificateError::Parse);
    }
    let now = x509_parser::time::ASN1Time::now().timestamp();
    let validity = &certificate.tbs_certificate.validity;
    if validity.not_before.timestamp() > now {
        return Err(CertificateError::NotYetValid);
    }
    if validity.not_after.timestamp() < now {
        return Err(CertificateError::Expired);
    }
    let san = certificate
        .subject_alternative_name()
        .map_err(|_| CertificateError::Parse)?
        .ok_or(CertificateError::MissingSan)?;
    let mut address_matches = false;
    let mut localhost = false;
    for name in &san.value.general_names {
        match name {
            GeneralName::IPAddress(bytes) => {
                if ip_from_san(bytes).is_some_and(|address| address == bind) {
                    address_matches = true;
                }
            }
            GeneralName::DNSName(name) if name.eq_ignore_ascii_case("localhost") => {
                localhost = true;
            }
            _ => {}
        }
    }
    if !address_matches {
        return Err(CertificateError::IpMismatch);
    }
    if bind.is_loopback() && !localhost {
        return Err(CertificateError::LocalhostMissing);
    }
    Ok(())
}

fn ip_from_san(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => {
            let octets: [u8; 4] = bytes.try_into().ok()?;
            Some(IpAddr::from(octets))
        }
        16 => {
            let octets: [u8; 16] = bytes.try_into().ok()?;
            Some(IpAddr::from(octets))
        }
        _ => None,
    }
}
