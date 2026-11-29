//! Strict web-panel configuration.
//!
//! The file is root-controlled. It contains the bind address, TLS paths,
//! accounts path and bounded limits; it never contains passwords or PHC
//! strings.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Default web-panel configuration file.
pub const DEFAULT_CONFIG_FILE: &str = "/etc/angara-web/web.toml";
/// Default web accounts file.
pub const DEFAULT_ACCOUNTS_FILE: &str = "/etc/angara-web/accounts.toml";
/// Default public writer socket.
pub const DEFAULT_CONTROL_SOCKET: &str = "/run/angara/control.sock";
/// Root-owned directory shared with the `angara-web` service group.
pub const WEB_CONFIG_DIR: &str = "/etc/angara-web";
/// Proxy configuration directory that must stay inaccessible to the web UID.
pub const PROXY_CONFIG_DIR: &str = "/etc/angara";

/// Maximum web config size.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Safe web-config failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebConfigError {
    /// The file cannot be read.
    Read,
    /// The TOML or schema is invalid.
    Parse,
    /// A field is out of range or unsafe.
    InvalidField,
    /// TLS material is invalid.
    Tls,
}

impl WebConfigError {
    /// Safe message for CLI/journal.
    pub fn message(self) -> &'static str {
        match self {
            Self::Read => "cannot read web configuration",
            Self::Parse => "web configuration is invalid",
            Self::InvalidField => "web configuration has an invalid field",
            Self::Tls => "web TLS material is invalid",
        }
    }
}

impl std::fmt::Display for WebConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for WebConfigError {}

/// Validated web-panel configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// Schema version; only `1`.
    pub schema_version: u32,
    /// Bind and public authority.
    pub server: ServerConfig,
    /// TLS certificate and key.
    pub tls: TlsConfig,
    /// Accounts and password verification.
    #[serde(default)]
    pub auth: AuthConfig,
    /// Public writer socket.
    #[serde(default)]
    pub control: ControlConfig,
    /// Bounded resource limits.
    #[serde(default)]
    pub limits: LimitsConfig,
}

/// Server binding section.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Numeric IPv4/IPv6 address and port.
    pub bind: String,
}

/// TLS section.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM certificate chain path.
    pub cert_chain_file: PathBuf,
    /// PEM private-key path.
    pub private_key_file: PathBuf,
}

/// Web accounts section.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Separate web accounts file.
    pub accounts_file: PathBuf,
    /// Concurrent Argon2 checks; 1–2.
    pub max_verifying: usize,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            accounts_file: PathBuf::from(DEFAULT_ACCOUNTS_FILE),
            max_verifying: 1,
        }
    }
}

/// Writer socket section (defaults for production).
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ControlConfig {
    /// Public writer socket path.
    pub socket: PathBuf,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(DEFAULT_CONTROL_SOCKET),
        }
    }
}

/// Bounded HTTP/session/SSE limits.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    /// Concurrent accepted web TCP connections.
    pub max_connections: usize,
    /// Total live sessions.
    pub max_sessions: usize,
    /// Sessions per account.
    pub max_sessions_per_account: usize,
    /// Concurrent SSE streams.
    pub max_sse: usize,
    /// Per-session SSE queue.
    pub sse_queue: usize,
    /// Shared SSE ring; reserved for M12.3.
    pub sse_ring: usize,
    /// Request body bytes.
    pub max_body_bytes: usize,
    /// Request header bytes.
    pub max_header_bytes: usize,
    /// Request URL bytes.
    pub max_url_bytes: usize,
    /// Login failures per username+client per minute.
    pub login_failures_per_minute: u32,
    /// Login failures for the service per minute.
    pub login_failures_service_per_minute: u32,
    /// Header read timeout.
    pub header_timeout_ms: u64,
    /// Request handler timeout.
    pub request_timeout_ms: u64,
    /// Session idle timeout.
    pub session_idle_ms: u64,
    /// Session absolute timeout.
    pub session_absolute_ms: u64,
    /// SSE heartbeat interval.
    pub sse_heartbeat_ms: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: 128,
            max_sessions: 64,
            max_sessions_per_account: 8,
            max_sse: 64,
            sse_queue: 32,
            sse_ring: 512,
            max_body_bytes: 64 * 1024,
            max_header_bytes: 16 * 1024,
            max_url_bytes: 8 * 1024,
            login_failures_per_minute: 5,
            login_failures_service_per_minute: 20,
            header_timeout_ms: 5_000,
            request_timeout_ms: 10_000,
            session_idle_ms: 30 * 60 * 1000,
            session_absolute_ms: 8 * 60 * 60 * 1000,
            sse_heartbeat_ms: 15_000,
        }
    }
}

impl WebConfig {
    /// Loads and validates one web config.
    pub fn load(path: &Path) -> Result<Self, WebConfigError> {
        if in_proxy_config(path) {
            return Err(WebConfigError::InvalidField);
        }
        let metadata = std::fs::metadata(path).map_err(|_| WebConfigError::Read)?;
        if !metadata.is_file() || metadata.len() > MAX_CONFIG_BYTES {
            return Err(WebConfigError::Read);
        }
        let text = std::fs::read_to_string(path).map_err(|_| WebConfigError::Read)?;
        Self::parse(&text)
    }

    /// Parses and validates a web config (test seam).
    pub fn parse(text: &str) -> Result<Self, WebConfigError> {
        let config: Self = toml::from_str(text).map_err(|_| WebConfigError::Parse)?;
        config.validate()?;
        Ok(config)
    }

    /// Validates all fields and cross-field limits.
    pub fn validate(&self) -> Result<(), WebConfigError> {
        if self.schema_version != 1 {
            return Err(WebConfigError::InvalidField);
        }
        let address = self.bind_address()?;
        if address.ip().is_unspecified() {
            return Err(WebConfigError::InvalidField);
        }
        if address.port() < 1024 {
            return Err(WebConfigError::InvalidField);
        }
        if !self.tls.cert_chain_file.is_absolute()
            || !self.tls.private_key_file.is_absolute()
            || self.tls.cert_chain_file == self.tls.private_key_file
        {
            return Err(WebConfigError::InvalidField);
        }
        if in_proxy_config(&self.tls.cert_chain_file) || in_proxy_config(&self.tls.private_key_file)
        {
            return Err(WebConfigError::InvalidField);
        }
        if !self.auth.accounts_file.is_absolute() || in_proxy_config(&self.auth.accounts_file) {
            return Err(WebConfigError::InvalidField);
        }
        if !(1..=2).contains(&self.auth.max_verifying) {
            return Err(WebConfigError::InvalidField);
        }
        if !self.control.socket.is_absolute() {
            return Err(WebConfigError::InvalidField);
        }
        let limits = &self.limits;
        let valid = limits.max_connections != 0
            && limits.max_connections <= 1024
            && limits.max_sessions != 0
            && limits.max_sessions <= 1024
            && limits.max_sessions_per_account != 0
            && limits.max_sessions_per_account <= limits.max_sessions
            && limits.max_sse != 0
            && limits.max_sse <= 1024
            && limits.sse_queue != 0
            && limits.sse_queue <= 512
            && limits.sse_ring != 0
            && limits.sse_ring <= 512
            && limits.max_body_bytes != 0
            && limits.max_body_bytes <= 64 * 1024
            && (1024..=64 * 1024).contains(&limits.max_header_bytes)
            && limits.max_url_bytes != 0
            && limits.max_url_bytes <= 16 * 1024
            && limits.login_failures_per_minute != 0
            && limits.login_failures_per_minute <= 100
            && limits.login_failures_service_per_minute != 0
            && limits.login_failures_service_per_minute <= 1000
            && limits.header_timeout_ms != 0
            && limits.header_timeout_ms <= 60_000
            && limits.request_timeout_ms != 0
            && limits.request_timeout_ms <= 120_000
            && limits.session_idle_ms != 0
            && limits.session_idle_ms < limits.session_absolute_ms
            && limits.session_absolute_ms <= 24 * 60 * 60 * 1000
            && limits.sse_heartbeat_ms != 0
            && limits.sse_heartbeat_ms <= 60_000;
        if !valid {
            return Err(WebConfigError::InvalidField);
        }
        Ok(())
    }

    /// Parsed bind address.
    pub fn bind_address(&self) -> Result<SocketAddr, WebConfigError> {
        self.server
            .bind
            .parse()
            .map_err(|_| WebConfigError::InvalidField)
    }

    /// Whether the bind address is loopback.
    pub fn is_loopback(&self) -> bool {
        self.bind_address()
            .map(|address| address.ip().is_loopback())
            .unwrap_or(false)
    }

    /// Host authorities accepted by Host/Origin checks.
    pub fn hosts(&self) -> Vec<String> {
        let address = match self.bind_address() {
            Ok(address) => address,
            Err(_) => return Vec::new(),
        };
        let mut hosts = Vec::with_capacity(2);
        hosts.push(authority(&address));
        if address.ip().is_loopback() {
            hosts.push(format!("localhost:{}", address.port()));
        }
        hosts
    }

    /// Canonical HTTPS origins for POST checks.
    pub fn origins(&self) -> Vec<String> {
        self.hosts()
            .into_iter()
            .map(|host| format!("https://{host}"))
            .collect()
    }

    /// TLS material paths.
    pub fn tls_paths(&self) -> (&Path, &Path) {
        (&self.tls.cert_chain_file, &self.tls.private_key_file)
    }
}

fn in_proxy_config(path: &Path) -> bool {
    path.starts_with(PROXY_CONFIG_DIR)
}

fn authority(address: &SocketAddr) -> String {
    if address.is_ipv6() {
        format!("[{}]:{}", address.ip(), address.port())
    } else {
        format!("{}:{}", address.ip(), address.port())
    }
}
