//! M12 web-panel test support: private PKI, TLS clients, accounts and a fake
//! public writer.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::common::m03::{self, RawClient};
use crate::common::m06;
use angara::web::{AccountEditor, Role, WebConfig, WebServer};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

use crate::common::TempDir;

pub struct TestPki {
    pub ca: PathBuf,
    pub chain: PathBuf,
    pub key: PathBuf,
}

pub fn python() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

pub fn generate_pki(
    directory: &Path,
    ips: &[&str],
    dns: &[&str],
    expired: bool,
    not_yet_valid: bool,
) -> TestPki {
    let mut command = Command::new(python());
    command
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/m12_pki.py"
        ))
        .arg("--dir")
        .arg(directory);
    for ip in ips {
        command.arg("--ip").arg(ip);
    }
    for name in dns {
        command.arg("--dns").arg(name);
    }
    if expired {
        command.arg("--expired");
    }
    if not_yet_valid {
        command.arg("--not-yet-valid");
    }
    let output = command.output().expect("run M12 PKI fixture");
    assert!(
        output.status.success(),
        "M12 PKI fixture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    TestPki {
        ca: directory.join("ca.pem"),
        chain: directory.join("chain.pem"),
        key: directory.join("key.pem"),
    }
}

pub fn account_password() -> &'static str {
    "M12-synthetic-password"
}

pub fn create_accounts(path: &Path, accounts: &[(&str, &str, Role)]) {
    let mut editor = AccountEditor::open(path).expect("open web accounts");
    for (username, password, role) in accounts {
        let salt = angara::auth::generate_salt().expect("salt");
        let phc = angara::auth::hash_password(password, &salt).expect("hash");
        editor.add(username, *role, &phc).expect("add web account");
    }
}

pub fn config_text(
    bind: &str,
    pki: &TestPki,
    accounts: &Path,
    control: &Path,
    extra: &str,
) -> String {
    format!(
        r#"
schema_version = 1

[server]
bind = "{bind}"

[tls]
cert_chain_file = "{cert}"
private_key_file = "{key}"

[auth]
accounts_file = "{accounts}"
max_verifying = 1

[control]
socket = "{control}"
{extra}
"#,
        cert = pki.chain.display(),
        key = pki.key.display(),
        accounts = accounts.display(),
        control = control.display(),
    )
}

pub async fn start_web(text: &str) -> (WebServer, SocketAddr, WebConfig) {
    let config = WebConfig::parse(text).expect("parse web config");
    let server = WebServer::bind(config.clone())
        .await
        .expect("bind web server");
    let address = server.address();
    (server, address, config)
}

pub struct TestWriter {
    pub path: PathBuf,
    pub calls: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for TestWriter {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn start_writer(path: &Path, snapshot: Value, status: Value) -> TestWriter {
    let listener = UnixListener::bind(path).expect("bind fake writer");
    let calls = Arc::new(AtomicUsize::new(0));
    let task_calls = Arc::clone(&calls);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            task_calls.fetch_add(1, Ordering::SeqCst);
            let snapshot = snapshot.clone();
            let status = status.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    reader.read_line(&mut line),
                )
                .await
                .is_err()
                {
                    return;
                }
                let request: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                let id = request.get("id").and_then(Value::as_u64).unwrap_or(1);
                let result = match request.get("op").and_then(Value::as_str) {
                    Some("snapshot") => Some(snapshot),
                    Some("status") => Some(status),
                    _ => None,
                };
                let response = match result {
                    Some(result) => json!({
                        "v": 1,
                        "id": id,
                        "ok": true,
                        "result": result,
                        "event_cursor": 7,
                    }),
                    None => json!({
                        "v": 1,
                        "id": id,
                        "ok": false,
                        "error": {"code": "invalid_request", "message": "unsupported op"},
                        "event_cursor": 7,
                    }),
                };
                let mut stream = reader.into_inner();
                let bytes = serde_json::to_vec(&response).expect("encode fake response");
                let _ = stream.write_all(&bytes).await;
                let _ = stream.write_all(b"\n").await;
                // A real writer keeps the connection open for the next
                // request. The web client must not wait for EOF.
                let mut byte = [0_u8; 1];
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut byte))
                        .await;
            });
        }
    });
    TestWriter {
        path: path.to_path_buf(),
        calls,
        task,
    }
}

pub fn snapshot_fixture() -> Value {
    json!({
        "api_version": 1,
        "instance_id": "hidden-instance",
        "generation": 42,
        "config_version": "sha256:aaaa",
        "users_version": "sha256:bbbb",
        "config_path": "/etc/angara/angara.toml",
        "users_path": "/etc/angara/users.toml",
        "status": status_fixture(),
        "access": {
            "source_allow": ["10.0.0.0/8"],
            "rule_count": 2,
            "ip_rule_count": 1,
            "ip_default": "deny"
        },
        "routing": {
            "default_egress": "direct",
            "default_parent": "hidden-parent",
            "rule_count": 3
        },
        "counters": {"http_completed": 10},
        "user_count": 2,
        "block_count": 0,
        "connection_count": 1,
        "limits": {"max_line_bytes": 65536, "max_page": 100, "max_clients": 16,
                   "max_subscribers": 8, "event_ring": 512, "subscriber_queue": 64},
        "event_cursor": 7,
        "writable": true
    })
}

pub fn status_fixture() -> Value {
    json!({
        "lifecycle": "running",
        "generation": 42,
        "config_version": "sha256:aaaa",
        "users_version": "sha256:bbbb",
        "live_generations": 1,
        "uptime_ms": 1000,
        "worker_threads": 2,
        "listeners": [
            {"id": "proxy", "transport": "http", "bind": "127.0.0.1:3128", "auth": "basic"}
        ],
        "egress": [
            {"id": "direct", "mode": "system", "bind_ip": "192.0.2.10"}
        ],
        "max_client_connections": 16,
        "max_connections": 64,
        "client_active": 1,
        "outbound_active": 1,
        "tls_active": 0,
        "connect_active": 0,
        "auth_active": 0,
        "dns_active": 0,
        "pool_idle": 0,
        "pool_leased": 0,
        "reload_busy": false,
        "last_reload": null
    })
}

pub async fn tls_client(
    address: SocketAddr,
    ca: &Path,
) -> RawClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let config = m06::client_config(ca);
    m06::connect_tls(address, "localhost", config)
        .await
        .expect("TLS client")
}

pub fn request_bytes(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    if !body.is_empty() {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    let mut bytes = request.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

pub async fn get(
    client: &mut RawClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> m03::RawResponse {
    client
        .send(&request_bytes("GET", path, host, headers, b""))
        .await
        .expect("send GET");
    client.read_response().await.expect("read GET response")
}

pub async fn post(
    client: &mut RawClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> m03::RawResponse {
    client
        .send(&request_bytes("POST", path, host, headers, body))
        .await
        .expect("send POST");
    client.read_response().await.expect("read POST response")
}

pub fn header_cookie(response: &m03::RawResponse, name: &str) -> Option<String> {
    response.head.header_values("set-cookie").find_map(|value| {
        let mut parts = value.split(';');
        let first = parts.next()?;
        let (key, value) = first.split_once('=')?;
        (key == name).then(|| value.to_owned())
    })
}

pub fn hidden_csrf(body: &str) -> Option<String> {
    let marker = "name=\"csrf\" value=\"";
    let start = body.find(marker)? + marker.len();
    let rest = &body[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

pub fn form(fields: &[(&str, &str)]) -> Vec<u8> {
    fields
        .iter()
        .map(|(key, value)| format!("{}={}", encode(key), encode(value)))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

fn encode(value: &str) -> String {
    let mut output = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                output.push(byte as char)
            }
            b' ' => output.push('+'),
            other => output.push_str(&format!("%{other:02X}")),
        }
    }
    output
}

pub struct Login {
    pub session_cookie: String,
    pub session_set_cookie: String,
    pub csrf: String,
}

pub async fn login(
    client: &mut RawClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    host: &str,
    origin: &str,
    username: &str,
    password: &str,
) -> Login {
    let page = get(client, host, "/login", &[]).await;
    assert_eq!(page.head.status, 200);
    let csrf = hidden_csrf(&page.text()).expect("login csrf");
    let login_cookie = header_cookie(&page, "__Host-angara_login").expect("login cookie");
    let body = form(&[
        ("csrf", &csrf),
        ("username", username),
        ("password", password),
    ]);
    let cookie_header = format!("__Host-angara_login={login_cookie}");
    let response = post(
        client,
        host,
        "/login",
        &[
            ("Origin", origin),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Cookie", &cookie_header),
        ],
        &body,
    )
    .await;
    assert_eq!(response.head.status, 303, "login response");
    let session_set_cookie = response
        .head
        .header_values("set-cookie")
        .find(|value| value.starts_with("__Host-angara_session="))
        .expect("session Set-Cookie")
        .to_owned();
    let session_cookie = header_cookie(&response, "__Host-angara_session").expect("session cookie");
    let session = get(
        client,
        host,
        "/api/session",
        &[("Cookie", &format!("__Host-angara_session={session_cookie}"))],
    )
    .await;
    assert_eq!(session.head.status, 200);
    let session_csrf = serde_json::from_slice::<Value>(&session.body)
        .ok()
        .and_then(|value| value.get("csrf").and_then(Value::as_str).map(str::to_owned))
        .expect("session csrf");
    Login {
        session_cookie,
        session_set_cookie,
        csrf: session_csrf,
    }
}

pub async fn login_failure(
    client: &mut RawClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    host: &str,
    origin: &str,
    username: &str,
    password: &str,
) -> u16 {
    let page = get(client, host, "/login", &[]).await;
    let csrf = hidden_csrf(&page.text()).expect("login csrf");
    let login_cookie = header_cookie(&page, "__Host-angara_login").expect("login cookie");
    let body = form(&[
        ("csrf", &csrf),
        ("username", username),
        ("password", password),
    ]);
    let cookie_header = format!("__Host-angara_login={login_cookie}");
    post(
        client,
        host,
        "/login",
        &[
            ("Origin", origin),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Cookie", &cookie_header),
        ],
        &body,
    )
    .await
    .head
    .status
}

pub fn temp_pki(dir: &TempDir) -> TestPki {
    generate_pki(dir.path(), &["127.0.0.1"], &["localhost"], false, false)
}
