//! M12 web-panel test support: private PKI, TLS clients, accounts and a fake
//! public writer.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::common::m03::{self, RawClient};
use crate::common::m06;
use angara::web::{AccountEditor, Role, WebConfig, WebServer};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::broadcast;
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

#[derive(Clone, Copy, Debug, Default)]
pub enum WriteFault {
    #[default]
    None,
    Drop,
    Partial,
    Delay(std::time::Duration),
}

pub struct TestWriter {
    pub path: PathBuf,
    pub calls: Arc<AtomicUsize>,
    snapshot_calls: Arc<AtomicUsize>,
    subscriptions: Arc<AtomicUsize>,
    snapshot: Arc<std::sync::RwLock<Value>>,
    connections: Arc<std::sync::RwLock<Value>>,
    users: Arc<std::sync::RwLock<Value>>,
    blocks: Arc<std::sync::RwLock<Value>>,
    access: Arc<std::sync::RwLock<Value>>,
    config: Arc<std::sync::RwLock<Value>>,
    access_preview: Arc<std::sync::RwLock<Value>>,
    reload_result: Arc<std::sync::RwLock<Value>>,
    writes: Arc<Mutex<Vec<Value>>>,
    write_result: Arc<std::sync::RwLock<Value>>,
    write_error: Arc<std::sync::RwLock<Option<Value>>>,
    write_fault: Arc<std::sync::RwLock<WriteFault>>,
    events: broadcast::Sender<Value>,
    stop: broadcast::Sender<()>,
    task: JoinHandle<()>,
}

impl Drop for TestWriter {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        self.task.abort();
    }
}

pub async fn start_writer(path: &Path, snapshot: Value, status: Value) -> TestWriter {
    start_writer_with_connections(
        path,
        snapshot,
        status,
        json!({"connections": [], "offset": 0, "total": 0}),
    )
    .await
}

pub async fn start_writer_with_connections(
    path: &Path,
    snapshot: Value,
    status: Value,
    connections: Value,
) -> TestWriter {
    let listener = UnixListener::bind(path).expect("bind fake writer");
    let calls = Arc::new(AtomicUsize::new(0));
    let snapshot_calls = Arc::new(AtomicUsize::new(0));
    let subscriptions = Arc::new(AtomicUsize::new(0));
    let snapshot = Arc::new(std::sync::RwLock::new(snapshot));
    let connections = Arc::new(std::sync::RwLock::new(connections));
    let users = Arc::new(std::sync::RwLock::new(json!({
        "users": [],
        "offset": 0,
        "total": 0
    })));
    let blocks = Arc::new(std::sync::RwLock::new(json!({
        "blocks": [],
        "offset": 0,
        "total": 0
    })));
    let access = Arc::new(std::sync::RwLock::new(json!({
        "section": "summary",
        "source_allow": [],
        "rules": [],
        "ip_rules": [],
        "ip_default": "deny",
        "offset": 0,
        "total": 0
    })));
    let config = Arc::new(std::sync::RwLock::new(json!({
        "config_path": "/etc/angara/angara.toml",
        "users_path": "/etc/angara/users.toml",
        "active_config_version": "sha256:aaaa",
        "disk_config_version": "sha256:aaaa",
        "active_users_version": "sha256:bbbb",
        "disk_users_version": "sha256:bbbb",
        "generation": 42,
        "last_reload": null,
        "writable": true,
        "valid": true,
        "detail": null
    })));
    let access_preview = Arc::new(std::sync::RwLock::new(json!({
        "summary": "preview",
        "before": "before",
        "after": "after",
        "valid": true
    })));
    let reload_result = Arc::new(std::sync::RwLock::new(json!({"Valid": {"generation": 42}})));
    let writes = Arc::new(Mutex::new(Vec::new()));
    let write_result = Arc::new(std::sync::RwLock::new(json!({
        "state": "applied",
        "saved": true,
        "version": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "generation": 43,
        "applied": true
    })));
    let write_error = Arc::new(std::sync::RwLock::new(None));
    let write_fault = Arc::new(std::sync::RwLock::new(WriteFault::None));
    let (events, _) = broadcast::channel(512);
    let (stop, _) = broadcast::channel(8);
    let task_calls = Arc::clone(&calls);
    let task_snapshot_calls = Arc::clone(&snapshot_calls);
    let task_subscriptions = Arc::clone(&subscriptions);
    let task_snapshot = Arc::clone(&snapshot);
    let task_connections = Arc::clone(&connections);
    let task_users = Arc::clone(&users);
    let task_blocks = Arc::clone(&blocks);
    let task_access = Arc::clone(&access);
    let task_config = Arc::clone(&config);
    let task_access_preview = Arc::clone(&access_preview);
    let task_reload_result = Arc::clone(&reload_result);
    let task_writes = Arc::clone(&writes);
    let task_write_result = Arc::clone(&write_result);
    let task_write_error = Arc::clone(&write_error);
    let task_write_fault = Arc::clone(&write_fault);
    let task_events = events.clone();
    let task_stop = stop.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            task_calls.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(handle_connection(
                stream,
                status.clone(),
                Arc::clone(&task_snapshot),
                Arc::clone(&task_connections),
                Arc::clone(&task_users),
                Arc::clone(&task_blocks),
                Arc::clone(&task_access),
                Arc::clone(&task_config),
                Arc::clone(&task_access_preview),
                Arc::clone(&task_reload_result),
                Arc::clone(&task_writes),
                Arc::clone(&task_write_result),
                Arc::clone(&task_write_error),
                Arc::clone(&task_write_fault),
                Arc::clone(&task_snapshot_calls),
                Arc::clone(&task_subscriptions),
                task_events.clone(),
                task_stop.subscribe(),
            ));
        }
    });
    TestWriter {
        path: path.to_path_buf(),
        calls,
        snapshot_calls,
        subscriptions,
        snapshot,
        connections,
        users,
        blocks,
        access,
        config,
        access_preview,
        reload_result,
        writes,
        write_result,
        write_error,
        write_fault,
        events,
        stop,
        task,
    }
}

async fn apply_write_fault(
    reader: &mut BufReader<tokio::net::UnixStream>,
    fault: WriteFault,
) -> bool {
    match fault {
        WriteFault::None => false,
        WriteFault::Drop => true,
        WriteFault::Partial => {
            let _ = reader.get_mut().write_all(b"{\"v\":1,\"id\":1").await;
            true
        }
        WriteFault::Delay(delay) => {
            tokio::time::sleep(delay).await;
            true
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    stream: tokio::net::UnixStream,
    status: Value,
    snapshot: Arc<std::sync::RwLock<Value>>,
    connections: Arc<std::sync::RwLock<Value>>,
    users: Arc<std::sync::RwLock<Value>>,
    blocks: Arc<std::sync::RwLock<Value>>,
    access: Arc<std::sync::RwLock<Value>>,
    config: Arc<std::sync::RwLock<Value>>,
    access_preview: Arc<std::sync::RwLock<Value>>,
    reload_result: Arc<std::sync::RwLock<Value>>,
    writes: Arc<Mutex<Vec<Value>>>,
    write_result: Arc<std::sync::RwLock<Value>>,
    write_error: Arc<std::sync::RwLock<Option<Value>>>,
    write_fault: Arc<std::sync::RwLock<WriteFault>>,
    snapshot_calls: Arc<AtomicUsize>,
    subscriptions: Arc<AtomicUsize>,
    events: broadcast::Sender<Value>,
    mut stop: broadcast::Receiver<()>,
) {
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
    let op = request.get("op").and_then(Value::as_str).unwrap_or("");
    let snapshot_value = snapshot
        .read()
        .map(|value| value.clone())
        .unwrap_or(Value::Null);
    let cursor = snapshot_value
        .get("event_cursor")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if op == "subscribe" {
        subscriptions.fetch_add(1, Ordering::SeqCst);
        let response = json!({
            "v": 1,
            "id": id,
            "ok": true,
            "result": snapshot_value,
            "event_cursor": cursor,
        });
        if write_json(&mut reader, &response).await.is_err() {
            return;
        }
        let mut events = events.subscribe();
        loop {
            tokio::select! {
                _ = stop.recv() => return,
                message = events.recv() => match message {
                    Ok(envelope) => {
                        if write_json(&mut reader, &envelope).await.is_err() {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        }
    }
    if op == "access.preview" {
        let result = access_preview
            .read()
            .map(|value| value.clone())
            .unwrap_or(Value::Null);
        let response = json!({
            "v": 1,
            "id": id,
            "ok": true,
            "result": result,
            "event_cursor": cursor,
        });
        let _ = write_json(&mut reader, &response).await;
        return;
    }
    if op == "config.validate" {
        let fault = write_fault
            .read()
            .map(|value| *value)
            .unwrap_or(WriteFault::None);
        if apply_write_fault(&mut reader, fault).await {
            return;
        }
        let result = reload_result
            .read()
            .map(|value| value.clone())
            .unwrap_or(Value::Null);
        let response = json!({
            "v": 1,
            "id": id,
            "ok": true,
            "result": result,
            "event_cursor": cursor,
        });
        let _ = write_json(&mut reader, &response).await;
        return;
    }
    if matches!(
        op,
        "user.add"
            | "user.password"
            | "block.set"
            | "block.clear"
            | "access.apply"
            | "config.apply"
    ) {
        if let Ok(mut log) = writes.lock() {
            log.push(request.clone());
        }
        let fault = write_fault
            .read()
            .map(|value| *value)
            .unwrap_or(WriteFault::None);
        if apply_write_fault(&mut reader, fault).await {
            return;
        }
        if let Some(error) = write_error.read().ok().and_then(|error| error.clone()) {
            let response = json!({
                "v": 1,
                "id": id,
                "ok": false,
                "error": error,
                "event_cursor": cursor,
            });
            let _ = write_json(&mut reader, &response).await;
            return;
        }
        let result = write_result
            .read()
            .map(|value| value.clone())
            .unwrap_or(Value::Null);
        let response = json!({
            "v": 1,
            "id": id,
            "ok": true,
            "result": result,
            "event_cursor": cursor,
        });
        let _ = write_json(&mut reader, &response).await;
        return;
    }
    let result = match op {
        "snapshot" => {
            snapshot_calls.fetch_add(1, Ordering::SeqCst);
            Some(snapshot_value)
        }
        "status" => Some(status),
        "connections" => Some(paginate(
            connections
                .read()
                .map(|value| value.clone())
                .unwrap_or(Value::Null),
            "connections",
            &request,
        )),
        "users" => Some(paginate(
            users
                .read()
                .map(|value| value.clone())
                .unwrap_or(Value::Null),
            "users",
            &request,
        )),
        "blocks" => Some(paginate(
            blocks
                .read()
                .map(|value| value.clone())
                .unwrap_or(Value::Null),
            "blocks",
            &request,
        )),
        "access" => Some(
            access
                .read()
                .map(|value| value.clone())
                .unwrap_or(Value::Null),
        ),
        "config" => Some(
            config
                .read()
                .map(|value| value.clone())
                .unwrap_or(Value::Null),
        ),
        _ => None,
    };
    let response = match result {
        Some(result) => json!({
            "v": 1,
            "id": id,
            "ok": true,
            "result": result,
            "event_cursor": cursor,
        }),
        None => json!({
            "v": 1,
            "id": id,
            "ok": false,
            "error": {"code": "invalid_request", "message": "unsupported op"},
            "event_cursor": cursor,
        }),
    };
    let _ = write_json(&mut reader, &response).await;
}

fn paginate(base: Value, field: &str, request: &Value) -> Value {
    let offset = request.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let limit = request.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
    let query = request
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut page = base.clone();
    if let Some(rows) = base.get(field).and_then(Value::as_array) {
        let filtered: Vec<Value> = rows
            .iter()
            .filter(|row| {
                query.is_empty()
                    || row
                        .get("username")
                        .and_then(Value::as_str)
                        .is_some_and(|username| username.to_ascii_lowercase().contains(&query))
            })
            .cloned()
            .collect();
        page[field] = Value::Array(filtered.iter().skip(offset).take(limit).cloned().collect());
        page["offset"] = json!(offset);
        page["total"] = json!(filtered.len());
    }
    page
}

async fn write_json(
    reader: &mut BufReader<tokio::net::UnixStream>,
    value: &Value,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    let stream = reader.get_mut();
    stream.write_all(&bytes).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await
}

impl TestWriter {
    pub fn emit(&self, envelope: Value) {
        let _ = self.events.send(envelope);
    }

    pub fn emit_event(
        &self,
        cursor: u64,
        kind: &str,
        username: Option<&str>,
        detail: Option<&str>,
    ) {
        let mut event = json!({
            "cursor": cursor,
            "kind": kind,
            "at": "2026-11-29T10:00:00Z",
            "generation": 42,
        });
        if let Some(username) = username {
            event["username"] = Value::String(username.to_owned());
        }
        if let Some(detail) = detail {
            event["detail"] = Value::String(detail.to_owned());
        }
        self.emit(json!({"v": 1, "event": event}));
    }

    pub fn emit_resync(&self, cursor: u64) {
        self.emit(json!({"v": 1, "resync_cursor": cursor}));
    }

    pub fn set_snapshot(&self, value: Value) {
        if let Ok(mut snapshot) = self.snapshot.write() {
            *snapshot = value;
        }
    }

    pub fn set_connections(&self, value: Value) {
        if let Ok(mut connections) = self.connections.write() {
            *connections = value;
        }
    }

    pub fn set_users(&self, value: Value) {
        if let Ok(mut users) = self.users.write() {
            *users = value;
        }
    }

    pub fn set_blocks(&self, value: Value) {
        if let Ok(mut blocks) = self.blocks.write() {
            *blocks = value;
        }
    }

    pub fn set_access(&self, value: Value) {
        if let Ok(mut access) = self.access.write() {
            *access = value;
        }
    }

    pub fn set_access_preview(&self, value: Value) {
        if let Ok(mut preview) = self.access_preview.write() {
            *preview = value;
        }
    }

    pub fn set_config(&self, value: Value) {
        if let Ok(mut config) = self.config.write() {
            *config = value;
        }
    }

    pub fn set_reload_result(&self, value: Value) {
        if let Ok(mut result) = self.reload_result.write() {
            *result = value;
        }
    }

    pub fn set_write_result(&self, value: Value) {
        if let Ok(mut result) = self.write_result.write() {
            *result = value;
        }
    }

    pub fn set_write_error(&self, value: Option<Value>) {
        if let Ok(mut error) = self.write_error.write() {
            *error = value;
        }
    }

    pub fn set_write_fault(&self, fault: WriteFault) {
        if let Ok(mut value) = self.write_fault.write() {
            *value = fault;
        }
    }

    pub fn writes(&self) -> Vec<Value> {
        self.writes
            .lock()
            .map(|writes| writes.clone())
            .unwrap_or_default()
    }

    pub fn disconnect_subscriptions(&self) {
        let _ = self.stop.send(());
    }

    pub fn snapshot_calls(&self) -> usize {
        self.snapshot_calls.load(Ordering::SeqCst)
    }

    pub fn subscriptions(&self) -> usize {
        self.subscriptions.load(Ordering::SeqCst)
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

pub fn connections_fixture(total: usize) -> Value {
    let rows = (1..=total)
        .map(|id| {
            json!({
                "id": id,
                "listener": "proxy",
                "transport": "http",
                "state": "http",
                "duration_ms": 1000 + id,
                "requests": 1
            })
        })
        .collect::<Vec<_>>();
    json!({
        "connections": rows,
        "offset": 0,
        "total": total,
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

pub async fn tls_client_with_buffer(
    address: SocketAddr,
    ca: &Path,
    buffer: u32,
) -> RawClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let socket = tokio::net::TcpSocket::new_v4().expect("TCP socket");
    socket.set_recv_buffer_size(buffer).expect("receive buffer");
    let stream = socket.connect(address).await.expect("TCP connect");
    let connector = tokio_rustls::TlsConnector::from(m06::client_config(ca));
    let name = rustls::pki_types::ServerName::try_from("localhost")
        .expect("server name")
        .to_owned();
    let tls = connector
        .connect(name, stream)
        .await
        .expect("TLS handshake");
    RawClient::from_stream(tls)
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

pub async fn post_json(
    client: &mut RawClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    host: &str,
    origin: &str,
    session_cookie: &str,
    csrf: &str,
    path: &str,
    body: &Value,
) -> m03::RawResponse {
    let body = serde_json::to_vec(body).expect("JSON body");
    let cookie = format!("__Host-angara_session={session_cookie}");
    post(
        client,
        host,
        path,
        &[
            ("Origin", origin),
            ("Cookie", &cookie),
            ("Content-Type", "application/json"),
            ("X-CSRF-Token", csrf),
        ],
        &body,
    )
    .await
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
