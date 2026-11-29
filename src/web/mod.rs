//! Local HTTPS web panel for M12.
//!
//! The web process is a separate local client of the M11 writer socket. It
//! never receives the proxy configuration or users file directly.

pub mod accounts;
pub mod cert;
pub mod config;
pub mod control;
pub mod hub;
pub mod server;
pub mod session;
pub mod upstream;

pub use accounts::{AccountEditor, AccountError, AccountSet, Role};
pub use config::{WebConfig, WebConfigError};
pub use server::{WebServer, WebServerError};

/// Whether the current process runs with effective UID 0.
pub fn is_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        crate::tls::effective_uid() == Some(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}
