//! Background Unix-socket client for the TUI.
//!
//! Requests run on a worker thread and the event subscription on its own
//! thread, so a slow writer never freezes terminal input. Both channels are
//! bounded.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::control::ReloadOutcome;
use crate::control_protocol::{
    API_VERSION, AccessChange, AccessPage, AccessPreview, ApiError, BlocksPage, ConfigState,
    ConnectionsPage, Event, EventEnvelope, EventsPage, Response, Snapshot, StatusSnapshot,
    UsersPage, WriteOutcome,
};

const COMMAND_QUEUE: usize = 8;
const UPDATE_QUEUE: usize = 64;
/// JSON structure, field names and integer bounds around a password request.
const PASSWORD_REQUEST_OVERHEAD: usize = 256;
/// Worst case for one escaped input byte: `\u00XX`.
const PASSWORD_ESCAPE_BYTES: usize = 6;

/// Borrowed request for the two operations that carry a password.
///
/// The password fields never enter `serde_json::Value`; `serde_json` writes
/// this structure directly into the caller's preallocated zeroizing buffer.
#[derive(serde::Serialize)]
struct PasswordRequest<'a> {
    v: u32,
    id: u64,
    op: &'a str,
    username: &'a str,
    password: &'a str,
    password_confirm: &'a str,
    operation_id: &'a str,
    expected_version: &'a str,
}

/// One operator command.
pub enum Command {
    RefreshAll {
        connections_offset: usize,
        users_offset: usize,
        blocks_offset: usize,
        access_section: String,
    },
    RefreshStatus,
    RefreshConnections {
        offset: usize,
    },
    RefreshUsers {
        query: String,
        offset: usize,
    },
    RefreshBlocks {
        query: String,
        offset: usize,
    },
    RefreshAccess {
        section: String,
    },
    RefreshConfig,
    RefreshEvents,
    UserAdd {
        username: String,
        password: Zeroizing<String>,
        password_confirm: Zeroizing<String>,
        operation_id: String,
        expected_version: String,
    },
    UserPassword {
        username: String,
        password: Zeroizing<String>,
        password_confirm: Zeroizing<String>,
        operation_id: String,
        expected_version: String,
    },
    BlockSet {
        username: String,
        permanent: bool,
        until: Option<String>,
        expected_version: String,
    },
    BlockClear {
        username: String,
        expected_version: String,
    },
    AccessPreview {
        change: AccessChange,
        expected_version: String,
    },
    AccessApply {
        change: AccessChange,
        expected_version: String,
    },
    ConfigValidate,
    ConfigApply {
        expected_version: String,
    },
}

/// One asynchronous update for the view model.
#[allow(clippy::large_enum_variant)]
pub enum Update {
    Connected,
    Disconnected(String),
    Snapshot(Snapshot),
    /// Snapshot returned by `RefreshAll`; applying it must not request
    /// another full refresh.
    RefreshSnapshot(Snapshot),
    Status(StatusSnapshot),
    Connections(ConnectionsPage),
    Users(UsersPage),
    Blocks(BlocksPage),
    Access(AccessPage),
    Config(ConfigState),
    Events(EventsPage),
    Event(Event),
    Resync,
    Write(WriteOutcome),
    Reload(ReloadOutcome),
    Preview(AccessPreview),
    Error(ApiError),
    /// Failure of a periodic or event-driven refresh.
    BackgroundError(ApiError),
}

/// Handle used by the terminal loop.
pub struct Client {
    commands: SyncSender<(Command, bool)>,
    updates: Receiver<Update>,
    stopped: Arc<AtomicBool>,
    in_flight: Arc<AtomicUsize>,
}

impl Client {
    /// Starts request and subscription workers.
    pub fn start(socket: PathBuf) -> Self {
        let (command_tx, command_rx) = sync_channel(COMMAND_QUEUE);
        let (update_tx, update_rx) = sync_channel(UPDATE_QUEUE);
        let stopped = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let request_socket = socket.clone();
        let request_updates = update_tx.clone();
        let request_stopped = Arc::clone(&stopped);
        let request_in_flight = Arc::clone(&in_flight);
        std::thread::Builder::new()
            .name("angara-tui-request".to_owned())
            .spawn(move || {
                request_loop(
                    request_socket,
                    command_rx,
                    request_updates,
                    request_stopped,
                    request_in_flight,
                )
            })
            .expect("request worker");
        let cursor = Arc::new(std::sync::Mutex::new(0_u64));
        let subscribe_updates = update_tx;
        let subscribe_stopped = Arc::clone(&stopped);
        std::thread::Builder::new()
            .name("angara-tui-events".to_owned())
            .spawn(move || {
                subscribe_loop(socket, cursor, subscribe_updates, subscribe_stopped);
            })
            .expect("subscription worker");
        Self {
            commands: command_tx,
            updates: update_rx,
            stopped,
            in_flight,
        }
    }

    /// Queues one command without blocking the terminal.
    pub fn send(&self, command: Command) {
        self.enqueue(command, false);
    }

    /// Queues a periodic or event-driven command. Its failure is reported in
    /// the status line but never written into an open foreground form.
    pub fn send_background(&self, command: Command) {
        self.enqueue(command, true);
    }

    fn enqueue(&self, command: Command, background: bool) {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        if self.commands.try_send((command, background)).is_err() {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Whether a queued or running request may still produce an update.
    pub fn is_busy(&self) -> bool {
        self.in_flight.load(Ordering::Acquire) != 0
    }

    /// Returns one pending update.
    pub fn try_update(&self) -> Option<Update> {
        self.updates.try_recv().ok()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
    }
}

fn request_loop(
    socket: PathBuf,
    commands: Receiver<(Command, bool)>,
    updates: SyncSender<Update>,
    stopped: Arc<AtomicBool>,
    in_flight: Arc<AtomicUsize>,
) {
    while let Ok((command, background)) = commands.recv() {
        if stopped.load(Ordering::Acquire) {
            return;
        }
        for update in execute(&socket, command) {
            let update = if background {
                match update {
                    Update::Error(error) => Update::BackgroundError(error),
                    other => other,
                }
            } else {
                update
            };
            if updates.send(update).is_err() {
                return;
            }
            if stopped.load(Ordering::Acquire) {
                return;
            }
        }
        in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

fn execute(socket: &std::path::Path, command: Command) -> Vec<Update> {
    match command {
        Command::RefreshAll { .. } => execute_refresh_all(socket, command),
        command => vec![execute_one(socket, command)],
    }
}

fn execute_refresh_all(socket: &std::path::Path, command: Command) -> Vec<Update> {
    let Command::RefreshAll {
        connections_offset,
        users_offset,
        blocks_offset,
        access_section,
    } = command
    else {
        unreachable!("execute_refresh_all requires RefreshAll");
    };
    let mut updates = Vec::with_capacity(7);
    for (op, args) in [
        ("snapshot", Map::new()),
        (
            "connections",
            json!({"limit": 100, "offset": connections_offset})
                .as_object()
                .cloned()
                .unwrap_or_default(),
        ),
        (
            "users",
            json!({"limit": 100, "offset": users_offset})
                .as_object()
                .cloned()
                .unwrap_or_default(),
        ),
        (
            "blocks",
            json!({"limit": 100, "offset": blocks_offset})
                .as_object()
                .cloned()
                .unwrap_or_default(),
        ),
        (
            "access",
            json!({"section": access_section, "limit": 100})
                .as_object()
                .cloned()
                .unwrap_or_default(),
        ),
        ("config", Map::new()),
        (
            "events",
            json!({"limit": 100})
                .as_object()
                .cloned()
                .unwrap_or_default(),
        ),
    ] {
        match request(socket, op, Value::Object(args), Duration::from_secs(6)) {
            Ok(value) => {
                let Some(update) = decode(op, value) else {
                    updates.push(protocol_error());
                    return updates;
                };
                updates.push(if let Update::Snapshot(snapshot) = update {
                    Update::RefreshSnapshot(snapshot)
                } else {
                    update
                });
            }
            Err(error) => {
                updates.push(Update::Error(error));
                return updates;
            }
        }
    }
    updates
}

fn execute_one(socket: &std::path::Path, command: Command) -> Update {
    match command {
        Command::RefreshAll { .. } => {
            unreachable!("RefreshAll is handled by execute")
        }
        Command::RefreshStatus => {
            match request(socket, "status", Value::Null, Duration::from_secs(6)) {
                Ok(value) => decode_value::<StatusSnapshot>(value)
                    .map(Update::Status)
                    .unwrap_or_else(protocol_error),
                Err(error) => Update::Error(error),
            }
        }
        Command::RefreshConnections { offset } => {
            match request(
                socket,
                "connections",
                json!({"limit": 100, "offset": offset}),
                Duration::from_secs(6),
            ) {
                Ok(value) => decode_value::<ConnectionsPage>(value)
                    .map(Update::Connections)
                    .unwrap_or_else(protocol_error),
                Err(error) => Update::Error(error),
            }
        }
        Command::RefreshUsers { query, offset } => match request(
            socket,
            "users",
            json!({"limit": 100, "query": query, "offset": offset}),
            Duration::from_secs(6),
        ) {
            Ok(value) => decode_value::<UsersPage>(value)
                .map(Update::Users)
                .unwrap_or_else(protocol_error),
            Err(error) => Update::Error(error),
        },
        Command::RefreshBlocks { query, offset } => match request(
            socket,
            "blocks",
            json!({"limit": 100, "query": query, "offset": offset}),
            Duration::from_secs(6),
        ) {
            Ok(value) => decode_value::<BlocksPage>(value)
                .map(Update::Blocks)
                .unwrap_or_else(protocol_error),
            Err(error) => Update::Error(error),
        },
        Command::RefreshAccess { section } => match request(
            socket,
            "access",
            json!({"section": section, "limit": 100}),
            Duration::from_secs(6),
        ) {
            Ok(value) => decode_value::<AccessPage>(value)
                .map(Update::Access)
                .unwrap_or_else(protocol_error),
            Err(error) => Update::Error(error),
        },
        Command::RefreshConfig => {
            match request(socket, "config", Value::Null, Duration::from_secs(6)) {
                Ok(value) => decode_value::<ConfigState>(value)
                    .map(Update::Config)
                    .unwrap_or_else(protocol_error),
                Err(error) => Update::Error(error),
            }
        }
        Command::RefreshEvents => match request(
            socket,
            "events",
            json!({"limit": 100}),
            Duration::from_secs(6),
        ) {
            Ok(value) => decode_value::<EventsPage>(value)
                .map(Update::Events)
                .unwrap_or_else(protocol_error),
            Err(error) => Update::Error(error),
        },
        Command::UserAdd {
            username,
            password,
            password_confirm,
            operation_id,
            expected_version,
        } => {
            let request = PasswordRequest {
                v: API_VERSION,
                id: next_request_id(),
                op: "user.add",
                username: &username,
                password: password.as_str(),
                password_confirm: password_confirm.as_str(),
                operation_id: &operation_id,
                expected_version: &expected_version,
            };
            password_write_request(socket, &request, Duration::from_secs(70))
        }
        Command::UserPassword {
            username,
            password,
            password_confirm,
            operation_id,
            expected_version,
        } => {
            let request = PasswordRequest {
                v: API_VERSION,
                id: next_request_id(),
                op: "user.password",
                username: &username,
                password: password.as_str(),
                password_confirm: password_confirm.as_str(),
                operation_id: &operation_id,
                expected_version: &expected_version,
            };
            password_write_request(socket, &request, Duration::from_secs(70))
        }
        Command::BlockSet {
            username,
            permanent,
            until,
            expected_version,
        } => {
            let mut args = json!({
                "username": username,
                "permanent": permanent,
                "expected_version": expected_version,
            });
            if let (Some(object), Some(until)) = (args.as_object_mut(), until) {
                object.insert("until".to_owned(), Value::String(until));
            }
            write_request(socket, "block.set", args, Duration::from_secs(20))
        }
        Command::BlockClear {
            username,
            expected_version,
        } => write_request(
            socket,
            "block.clear",
            json!({"username": username, "expected_version": expected_version}),
            Duration::from_secs(20),
        ),
        Command::AccessPreview {
            change,
            expected_version,
        } => match request(
            socket,
            "access.preview",
            json!({"change": change, "expected_version": expected_version}),
            Duration::from_secs(20),
        ) {
            Ok(value) => decode_value::<AccessPreview>(value)
                .map(Update::Preview)
                .unwrap_or_else(protocol_error),
            Err(error) => Update::Error(error),
        },
        Command::AccessApply {
            change,
            expected_version,
        } => write_request(
            socket,
            "access.apply",
            json!({"change": change, "expected_version": expected_version}),
            Duration::from_secs(70),
        ),
        Command::ConfigValidate => match request(
            socket,
            "config.validate",
            Value::Null,
            Duration::from_secs(20),
        ) {
            Ok(value) => decode_value::<ReloadOutcome>(value)
                .map(Update::Reload)
                .unwrap_or_else(protocol_error),
            Err(error) => Update::Error(error),
        },
        Command::ConfigApply { expected_version } => write_request(
            socket,
            "config.apply",
            json!({"expected_version": expected_version}),
            Duration::from_secs(70),
        ),
    }
}

fn write_request(socket: &std::path::Path, op: &str, args: Value, timeout: Duration) -> Update {
    write_response(request(socket, op, args, timeout))
}

fn password_write_request(
    socket: &std::path::Path,
    request: &PasswordRequest<'_>,
    timeout: Duration,
) -> Update {
    let result =
        password_request_line(request).and_then(|line| send_line(socket, line.as_slice(), timeout));
    write_response(result)
}

fn write_response(result: Result<Value, ApiError>) -> Update {
    match result {
        Ok(value) => decode_value::<WriteOutcome>(value)
            .map(Update::Write)
            .unwrap_or_else(protocol_error),
        Err(error) => Update::Error(error),
    }
}

fn decode(op: &str, value: Value) -> Option<Update> {
    Some(match op {
        "snapshot" => Update::Snapshot(decode_value(value)?),
        "status" => Update::Status(decode_value(value)?),
        "connections" => Update::Connections(decode_value(value)?),
        "users" => Update::Users(decode_value(value)?),
        "blocks" => Update::Blocks(decode_value(value)?),
        "access" => Update::Access(decode_value(value)?),
        "config" => Update::Config(decode_value(value)?),
        "events" => Update::Events(decode_value(value)?),
        _ => return None,
    })
}

fn decode_value<T: serde::de::DeserializeOwned>(value: Value) -> Option<T> {
    serde_json::from_value(value).ok()
}

fn protocol_error() -> Update {
    Update::Error(ApiError {
        code: crate::control_protocol::ErrorCode::Internal,
        message: "сервер вернул неожиданный ответ".to_owned(),
        fields: Vec::new(),
        current_version: None,
        current_generation: None,
        saved: None,
    })
}

fn next_request_id() -> u64 {
    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

fn request(
    socket: &std::path::Path,
    op: &str,
    args: Value,
    timeout: Duration,
) -> Result<Value, ApiError> {
    let id = next_request_id();
    let mut request = json!({"v": API_VERSION, "id": id, "op": op});
    if let (Some(object), Value::Object(args)) = (request.as_object_mut(), args) {
        for (key, value) in args {
            object.insert(key, value);
        }
    }
    let line = serde_json::to_string(&request).map_err(|_| unavailable())?;
    send_line(socket, line.as_bytes(), timeout)
}

fn send_line(socket: &std::path::Path, line: &[u8], timeout: Duration) -> Result<Value, ApiError> {
    let mut stream = UnixStream::connect(socket).map_err(|_| ApiError {
        code: crate::control_protocol::ErrorCode::Unavailable,
        message: "нет связи с angara control.sock".to_owned(),
        fields: Vec::new(),
        current_version: None,
        current_generation: None,
        saved: None,
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| unavailable())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|_| unavailable())?;
    stream
        .write_all(line)
        .and_then(|()| stream.write_all(b"\n"))
        .map_err(|_| unavailable())?;
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    reader.read_line(&mut response).map_err(|_| ApiError {
        code: crate::control_protocol::ErrorCode::Timeout,
        message: "истекло время ожидания ответа".to_owned(),
        fields: Vec::new(),
        current_version: None,
        current_generation: None,
        saved: None,
    })?;
    if response.len() > crate::control_protocol::MAX_LINE_BYTES {
        return Err(unavailable());
    }
    let response: Response = serde_json::from_str(&response).map_err(|_| unavailable())?;
    if response.ok {
        Ok(response.result.unwrap_or(Value::Null))
    } else {
        Err(response.error.unwrap_or_else(unavailable))
    }
}

fn password_request_capacity(request: &PasswordRequest<'_>) -> usize {
    PASSWORD_REQUEST_OVERHEAD
        + PASSWORD_ESCAPE_BYTES
            * (request.op.len()
                + request.username.len()
                + request.password.len()
                + request.password_confirm.len()
                + request.operation_id.len()
                + request.expected_version.len())
}

fn encode_password_request(
    buffer: &mut Zeroizing<Vec<u8>>,
    request: &PasswordRequest<'_>,
) -> Result<(), ApiError> {
    serde_json::to_writer(&mut **buffer, request).map_err(|_| unavailable())
}

fn password_request_line(request: &PasswordRequest<'_>) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    let capacity = password_request_capacity(request);
    let mut buffer = Zeroizing::new(Vec::with_capacity(capacity));
    encode_password_request(&mut buffer, request)?;
    Ok(buffer)
}

fn unavailable() -> ApiError {
    ApiError {
        code: crate::control_protocol::ErrorCode::Unavailable,
        message: "локальный API недоступен".to_owned(),
        fields: Vec::new(),
        current_version: None,
        current_generation: None,
        saved: None,
    }
}

fn subscribe_loop(
    socket: PathBuf,
    cursor: Arc<std::sync::Mutex<u64>>,
    updates: SyncSender<Update>,
    stopped: Arc<AtomicBool>,
) {
    while !stopped.load(Ordering::Acquire) {
        let Some(mut stream) = connect_with_retry(&socket, &stopped) else {
            return;
        };
        let start = cursor.lock().map(|value| *value).unwrap_or(0);
        let request = json!({
            "v": API_VERSION,
            "id": 1,
            "op": "subscribe",
            "cursor": start,
        });
        let line = match serde_json::to_string(&request) {
            Ok(line) => line,
            Err(_) => return,
        };
        if stream
            .write_all(line.as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .is_err()
        {
            let _ = updates.send(Update::Disconnected(
                "не удалось отправить подписку".to_owned(),
            ));
            continue;
        }
        let mut reader = BufReader::new(stream);
        let mut first = String::new();
        if reader.read_line(&mut first).is_err() {
            let _ = updates.send(Update::Disconnected("подписка закрыта сервером".to_owned()));
            continue;
        }
        let response: Response = match serde_json::from_str(&first) {
            Ok(response) => response,
            Err(_) => {
                let _ = updates.send(Update::Error(unavailable()));
                continue;
            }
        };
        if !response.ok {
            if let Some(error) = response.error {
                let _ = updates.send(Update::Error(error));
            }
            continue;
        }
        let Some(snapshot): Option<Snapshot> = response
            .result
            .and_then(|value| serde_json::from_value(value).ok())
        else {
            continue;
        };
        let snapshot_cursor = snapshot.event_cursor;
        if let Ok(mut current) = cursor.lock() {
            *current = snapshot_cursor;
        }
        let _ = updates.send(Update::Connected);
        let _ = updates.send(Update::Snapshot(snapshot));
        let mut last = snapshot_cursor;
        loop {
            if stopped.load(Ordering::Acquire) {
                return;
            }
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            }
            if line.len() > crate::control_protocol::MAX_LINE_BYTES {
                break;
            }
            let envelope: EventEnvelope = match serde_json::from_str(&line) {
                Ok(envelope) => envelope,
                Err(_) => break,
            };
            if let Some(event) = envelope.event {
                if event.cursor > last {
                    last = event.cursor;
                    if let Ok(mut current) = cursor.lock() {
                        *current = last;
                    }
                }
                let _ = updates.send(Update::Event(event));
            } else if let Some(resync_cursor) = envelope.resync_cursor {
                last = resync_cursor;
                if let Ok(mut current) = cursor.lock() {
                    *current = resync_cursor;
                }
                let _ = updates.send(Update::Resync);
            }
        }
        let _ = updates.send(Update::Disconnected(
            "подписка прервана, переподключаюсь".to_owned(),
        ));
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn connect_with_retry(socket: &std::path::Path, stopped: &AtomicBool) -> Option<UnixStream> {
    loop {
        if stopped.load(Ordering::Acquire) {
            return None;
        }
        match UnixStream::connect(socket) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                return Some(stream);
            }
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    fn test_socket_path() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        std::env::temp_dir().join(format!(
            "angara-tui-test-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ))
    }

    fn snapshot(cursor: u64) -> Snapshot {
        Snapshot {
            proxy: crate::control_protocol::ProxySnapshot {
                api_version: API_VERSION,
                instance_id: "test".to_owned(),
                generation: 2,
                config_version: "sha256:00".to_owned(),
                users_version: None,
                config_path: "/etc/angara/angara.toml".to_owned(),
                users_path: None,
                status: crate::control::StatusSnapshot {
                    lifecycle: crate::control::Lifecycle::Running,
                    generation: 2,
                    config_version: "sha256:00".to_owned(),
                    users_version: None,
                    live_generations: 1,
                    uptime_ms: 1,
                    worker_threads: 1,
                    listeners: Vec::new(),
                    egress: Vec::new(),
                    max_client_connections: 1,
                    max_connections: 1,
                    client_active: 0,
                    outbound_active: 0,
                    tls_active: 0,
                    connect_active: 0,
                    auth_active: 0,
                    dns_active: 0,
                    pool_idle: 0,
                    pool_leased: 0,
                    reload_busy: false,
                    last_reload: None,
                },
                access: crate::control::AccessSummary {
                    source_allow: Vec::new(),
                    rule_count: 0,
                    ip_rule_count: 0,
                    ip_default: "deny".to_owned(),
                },
                routing: crate::control_protocol::RoutingSummary {
                    default_egress: "system".to_owned(),
                    default_parent: None,
                    rule_count: 0,
                },
                counters: crate::control_protocol::CounterSummary::default(),
                user_count: 2,
                block_count: 0,
                connection_count: 0,
                limits: crate::control_protocol::ApiLimits::default(),
            },
            event_cursor: cursor,
            writable: true,
        }
    }

    fn result_for(op: &str) -> Value {
        match op {
            "snapshot" => serde_json::to_value(snapshot(7)).expect("snapshot"),
            "connections" => json!({"connections": [], "offset": 0, "total": 0}),
            "users" => json!({"users": [], "offset": 0, "total": 0}),
            "blocks" => json!({"blocks": [], "offset": 0, "total": 0}),
            "access" => json!({
                "section": "summary",
                "source_allow": [],
                "rules": [],
                "ip_rules": [],
                "ip_default": "deny",
                "offset": 0,
                "total": 0
            }),
            "config" => json!({
                "config_path": "/etc/angara/angara.toml",
                "users_path": null,
                "active_config_version": "sha256:00",
                "disk_config_version": "sha256:00",
                "active_users_version": null,
                "disk_users_version": null,
                "generation": 1,
                "last_reload": null,
                "writable": true,
                "valid": true
            }),
            "events" => json!({
                "events": [],
                "next_cursor": 0,
                "resync_required": false
            }),
            other => panic!("unexpected operation: {other}"),
        }
    }

    fn serve(listener: UnixListener, responses: usize) {
        for _ in 0..responses {
            let (mut stream, _) = listener.accept().expect("accept test request");
            let mut reader = BufReader::new(stream.try_clone().expect("clone test stream"));
            let mut line = String::new();
            reader.read_line(&mut line).expect("read test request");
            let request: Value = serde_json::from_str(&line).expect("parse test request");
            let op = request["op"].as_str().expect("request op");
            let response = json!({
                "v": API_VERSION,
                "id": request["id"].clone(),
                "ok": true,
                "result": result_for(op),
                "event_cursor": 7
            });
            stream
                .write_all(serde_json::to_string(&response).unwrap().as_bytes())
                .expect("write test response");
            stream.write_all(b"\n").expect("write test newline");
        }
    }

    #[test]
    fn queued_requests_count_as_busy_without_overcounting_a_full_queue() {
        use std::sync::mpsc::sync_channel;
        let (commands, _command_rx) = sync_channel(1);
        let (_update_tx, updates) = sync_channel(1);
        let client = Client {
            commands,
            updates,
            stopped: Arc::new(AtomicBool::new(false)),
            in_flight: Arc::new(AtomicUsize::new(0)),
        };
        client.send(Command::RefreshStatus);
        assert!(client.is_busy());
        client.send(Command::RefreshStatus);
        assert_eq!(client.in_flight.load(Ordering::Acquire), 1);
    }

    fn refresh_all() -> Command {
        Command::RefreshAll {
            connections_offset: 0,
            users_offset: 0,
            blocks_offset: 0,
            access_section: "summary".to_owned(),
        }
    }

    #[test]
    fn refresh_all_returns_every_response_and_uses_the_refresh_snapshot() {
        let path = test_socket_path();
        let listener = UnixListener::bind(&path).expect("bind test socket");
        let server = std::thread::spawn(move || serve(listener, 7));
        let updates = execute(&path, refresh_all());
        server.join().expect("test server");
        let _ = std::fs::remove_file(&path);

        // Stand-in for the snapshot after user.add: generation and user count
        // changed, and the overview model must see those values.
        assert_eq!(updates.len(), 7);
        assert!(matches!(updates[0], Update::RefreshSnapshot(_)));
        let Update::RefreshSnapshot(snapshot) = &updates[0] else {
            unreachable!("first update must be a refresh snapshot");
        };
        assert_eq!(snapshot.proxy.generation, 2);
        assert_eq!(snapshot.proxy.user_count, 2);
        let mut model = crate::tui::viewmodel::ViewModel::new();
        model.apply_refresh_snapshot(snapshot.clone());
        assert_eq!(
            model.status.as_ref().map(|status| status.generation),
            Some(2)
        );
        assert_eq!(
            model
                .snapshot
                .as_ref()
                .map(|snapshot| snapshot.proxy.user_count),
            Some(2)
        );
        assert!(matches!(updates[1], Update::Connections(_)));
        assert!(matches!(updates[2], Update::Users(_)));
        assert!(matches!(updates[3], Update::Blocks(_)));
        assert!(matches!(updates[4], Update::Access(_)));
        assert!(matches!(updates[5], Update::Config(_)));
        assert!(matches!(updates[6], Update::Events(_)));
        assert!(
            !updates
                .iter()
                .any(|update| matches!(update, Update::Snapshot(_)))
        );
    }

    #[test]
    fn refresh_snapshot_does_not_trigger_another_full_refresh() {
        assert!(crate::tui::update_requires_refresh_all(&Update::Snapshot(
            snapshot(1)
        )));
        assert!(!crate::tui::update_requires_refresh_all(
            &Update::RefreshSnapshot(snapshot(1))
        ));
    }

    #[test]
    fn refresh_all_keeps_partial_responses_before_an_error() {
        let path = test_socket_path();
        let listener = UnixListener::bind(&path).expect("bind test socket");
        let server = std::thread::spawn(move || serve(listener, 2));
        let updates = execute(&path, refresh_all());
        server.join().expect("test server");
        let _ = std::fs::remove_file(&path);

        assert_eq!(updates.len(), 3);
        assert!(matches!(updates[0], Update::RefreshSnapshot(_)));
        assert!(matches!(updates[1], Update::Connections(_)));
        assert!(matches!(updates[2], Update::Error(_)));
    }

    #[test]
    fn password_requests_are_serialized_without_value_or_reallocation() {
        let password = "p\"ass\\word\u{1}🎉";
        for op in ["user.add", "user.password"] {
            let request = PasswordRequest {
                v: API_VERSION,
                id: 7,
                op,
                username: "alice",
                password,
                password_confirm: password,
                operation_id: "operation-7",
                expected_version: "sha256:00",
            };
            let capacity = password_request_capacity(&request);
            let mut buffer = Zeroizing::new(Vec::with_capacity(capacity));
            let capacity_before = buffer.capacity();
            let pointer = buffer.as_ptr();
            encode_password_request(&mut buffer, &request).expect("encode password request");
            assert_eq!(
                buffer.capacity(),
                capacity_before,
                "password buffer reallocated for {op}"
            );
            assert_eq!(buffer.as_ptr(), pointer, "password buffer moved for {op}");
            let parsed: Value =
                serde_json::from_slice(buffer.as_slice()).expect("parse password request");
            let expected = json!({
                "v": API_VERSION,
                "id": 7,
                "op": op,
                "username": "alice",
                "password": password,
                "password_confirm": password,
                "operation_id": "operation-7",
                "expected_version": "sha256:00",
            });
            assert!(
                parsed == expected,
                "password request round-trip mismatch for {op}"
            );
        }
    }
}
