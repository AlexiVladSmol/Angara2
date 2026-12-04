//! M12.2 SSE lifecycle: one stream per session, revocation and heartbeat.

mod common;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use angara::web::Role;
use common::m03;
use common::m12;

use serde_json::Value;

fn host(address: SocketAddr) -> String {
    format!("127.0.0.1:{}", address.port())
}

fn origin(address: SocketAddr) -> String {
    format!("https://127.0.0.1:{}", address.port())
}

async fn setup(
    dir: &common::TempDir,
) -> (
    angara::web::WebServer,
    SocketAddr,
    m12::TestPki,
    m12::TestWriter,
) {
    setup_with(dir, "[limits]\nsse_heartbeat_ms = 50\n").await
}

async fn setup_with(
    dir: &common::TempDir,
    extra: &str,
) -> (
    angara::web::WebServer,
    SocketAddr,
    m12::TestPki,
    m12::TestWriter,
) {
    let pki = m12::temp_pki(dir);
    let accounts = dir.path().join("accounts.toml");
    m12::create_accounts(
        &accounts,
        &[
            ("operator", m12::account_password(), Role::Admin),
            ("observer", m12::account_password(), Role::Observer),
        ],
    );
    let writer = m12::start_writer(
        &dir.path().join("control.sock"),
        m12::snapshot_fixture(),
        m12::status_fixture(),
    )
    .await;
    let bind = format!("127.0.0.1:{}", m03::free_port());
    let text = m12::config_text(
        &bind,
        &pki,
        &accounts,
        &dir.path().join("control.sock"),
        extra,
    );
    let config = angara::web::WebConfig::parse(&text).expect("config");
    let server = angara::web::WebServer::bind(config)
        .await
        .expect("web server");
    let address = server.address();
    (server, address, pki, writer)
}

async fn wait_for_end(
    client: &mut common::m03::RawClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
) {
    for _ in 0..50 {
        let chunk = tokio::time::timeout(Duration::from_secs(2), client.read_chunked_chunk())
            .await
            .expect("SSE stream did not close");
        if matches!(chunk, Ok(None)) {
            return;
        }
    }
    panic!("SSE stream kept sending after revocation");
}

async fn wait_for_subscriptions(writer: &m12::TestWriter, expected: usize) {
    for _ in 0..100 {
        if writer.subscriptions() >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("writer did not receive an upstream subscription");
}

fn sse_data(text: &str) -> Value {
    let line = text
        .lines()
        .find(|line| line.starts_with("data: "))
        .expect("SSE data line");
    serde_json::from_str(line.trim_start_matches("data: ")).expect("SSE JSON")
}

async fn read_sse_until(
    client: &mut common::m03::RawClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    needle: &str,
) -> String {
    let mut collected = String::new();
    for _ in 0..50 {
        let chunk = tokio::time::timeout(Duration::from_secs(2), client.read_chunked_chunk())
            .await
            .expect("SSE chunk timeout")
            .expect("SSE chunk")
            .expect("SSE data");
        collected.push_str(&String::from_utf8_lossy(&chunk));
        if collected.contains(needle) {
            return collected;
        }
    }
    panic!("SSE data did not contain {needle:?}: {collected}");
}

async fn start_sse(
    address: SocketAddr,
    ca: &std::path::Path,
    host: &str,
    session: &str,
    last_event_id: Option<u64>,
) -> common::m03::RawClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let mut client = m12::tls_client(address, ca).await;
    let cookie = format!("__Host-angara_session={session}");
    let mut headers = vec![("Cookie", cookie.as_str())];
    let last = last_event_id.map(|value| value.to_string());
    if let Some(last) = last.as_deref() {
        headers.push(("Last-Event-ID", last));
    }
    let bytes = m12::request_bytes("GET", "/api/events", host, &headers, b"");
    client.send(&bytes).await.expect("send SSE");
    let head = client.read_head_response().await.expect("SSE head");
    assert_eq!(head.head.status, 200);
    client
}

async fn start_sse_buffered(
    address: SocketAddr,
    ca: &std::path::Path,
    host: &str,
    session: &str,
    buffer: u32,
) -> common::m03::RawClient<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let mut client = m12::tls_client_with_buffer(address, ca, buffer).await;
    let cookie = format!("__Host-angara_session={session}");
    let bytes = m12::request_bytes("GET", "/api/events", host, &[("Cookie", &cookie)], b"");
    client.send(&bytes).await.expect("send SSE");
    let head = client.read_head_response().await.expect("SSE head");
    assert_eq!(head.head.status, 200);
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_sse01_one_stream_per_session_and_logout_close() {
    let dir = common::TempDir::new("m12-sse-logout");
    let (server, address, pki, _writer) = setup(&dir).await;
    let host = host(address);
    let origin = origin(address);
    let mut client = m12::tls_client(address, &pki.ca).await;
    let login = m12::login(
        &mut client,
        &host,
        &origin,
        "operator",
        m12::account_password(),
    )
    .await;
    let session = format!("__Host-angara_session={}", login.session_cookie);

    let head = {
        let bytes = m12::request_bytes("GET", "/api/events", &host, &[("Cookie", &session)], b"");
        client.send(&bytes).await.expect("send SSE");
        client.read_head_response().await.expect("SSE head")
    };
    assert_eq!(head.head.status, 200);
    assert_eq!(head.head.header("content-type"), Some("text/event-stream"));
    let chunk = loop {
        let chunk = tokio::time::timeout(Duration::from_secs(2), client.read_chunked_chunk())
            .await
            .expect("SSE heartbeat")
            .expect("SSE chunk")
            .expect("SSE data");
        if String::from_utf8_lossy(&chunk).contains("keepalive") {
            break chunk;
        }
    };
    assert!(!chunk.is_empty());

    let mut second = m12::tls_client(address, &pki.ca).await;
    let conflict = m12::get(&mut second, &host, "/api/events", &[("Cookie", &session)]).await;
    assert_eq!(conflict.head.status, 429);

    let mut logout_client = m12::tls_client(address, &pki.ca).await;
    let logout = m12::post(
        &mut logout_client,
        &host,
        "/logout",
        &[
            ("Origin", &origin),
            ("Cookie", &session),
            ("X-CSRF-Token", &login.csrf),
        ],
        b"",
    )
    .await;
    assert_eq!(logout.head.status, 303);
    wait_for_end(&mut client).await;

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_sse03_events_fanout_cursor_roles_and_resync() {
    let dir = common::TempDir::new("m12-sse-events");
    let (server, address, pki, writer) = setup(&dir).await;
    wait_for_subscriptions(&writer, 1).await;
    assert_eq!(writer.subscriptions(), 1);
    let host = host(address);
    let origin = origin(address);

    let mut admin = m12::tls_client(address, &pki.ca).await;
    let admin_login = m12::login(
        &mut admin,
        &host,
        &origin,
        "operator",
        m12::account_password(),
    )
    .await;
    let mut admin_sse = start_sse(address, &pki.ca, &host, &admin_login.session_cookie, None).await;
    writer.emit_event(8, "users_saved", Some("alice"), Some("admin-detail"));
    let event = read_sse_until(&mut admin_sse, "\"cursor\":8").await;
    assert!(event.contains("event: event"));
    assert!(event.contains("users_saved"));
    assert!(event.contains("alice"));
    assert!(event.contains("admin-detail"));

    let mut observer = m12::tls_client(address, &pki.ca).await;
    let observer_login = m12::login(
        &mut observer,
        &host,
        &origin,
        "observer",
        m12::account_password(),
    )
    .await;
    let mut observer_sse = start_sse(
        address,
        &pki.ca,
        &host,
        &observer_login.session_cookie,
        None,
    )
    .await;
    writer.emit_event(9, "users_saved", Some("bob"), Some("hidden-detail"));
    let event = read_sse_until(&mut observer_sse, "\"cursor\":9").await;
    assert!(event.contains("users_saved"));
    assert!(!event.contains("bob"));
    assert!(!event.contains("hidden-detail"));
    let event_data = sse_data(&event);
    let keys: BTreeSet<&str> = event_data
        .as_object()
        .expect("observer event")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        ["cursor", "kind", "at", "generation"]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );

    // Catch-up uses the per-session Last-Event-ID cursor.
    writer.emit_event(10, "config_saved", None, None);
    let replay_login = m12::login(
        &mut admin,
        &host,
        &origin,
        "operator",
        m12::account_password(),
    )
    .await;
    let mut replay = start_sse(
        address,
        &pki.ca,
        &host,
        &replay_login.session_cookie,
        Some(8),
    )
    .await;
    let replay_data = read_sse_until(&mut replay, "\"cursor\":10").await;
    assert!(replay_data.contains("config_saved"));
    assert!(replay_data.contains("\"cursor\":9"));

    // A writer resync fetches exactly one shared snapshot for both sessions.
    let mut snapshot = m12::snapshot_fixture();
    snapshot["event_cursor"] = serde_json::json!(10);
    writer.set_snapshot(snapshot);
    let before = writer.snapshot_calls();
    writer.emit_resync(20);
    let admin_resync = read_sse_until(&mut admin_sse, "resync").await;
    let observer_resync = read_sse_until(&mut observer_sse, "resync").await;
    assert!(admin_resync.contains("cursor_too_old"));
    assert!(observer_resync.contains("cursor_too_old"));
    for _ in 0..100 {
        if writer.snapshot_calls() > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(writer.snapshot_calls() - before, 1);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_sse08_catch_up_overflow_resyncs() {
    let dir = common::TempDir::new("m12-sse-catch-up");
    let (server, address, pki, writer) =
        setup_with(&dir, "[limits]\nsse_heartbeat_ms = 1000\nsse_queue = 2\n").await;
    wait_for_subscriptions(&writer, 1).await;
    let host = host(address);
    let origin = origin(address);
    let mut client = m12::tls_client(address, &pki.ca).await;
    let login = m12::login(
        &mut client,
        &host,
        &origin,
        "operator",
        m12::account_password(),
    )
    .await;
    for cursor in 1..=6 {
        writer.emit_event(cursor, "config_applied", None, None);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // The ring has more events than the per-session queue; the stream must
    // start with a resync instead of closing after a few events.
    let mut sse = start_sse(address, &pki.ca, &host, &login.session_cookie, Some(0)).await;
    let data = read_sse_until(&mut sse, "queue_overflow").await;
    assert!(data.contains("event: resync"));
    assert!(data.contains("\"cursor\":6"));

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_sse04_writer_restart_marks_sessions_stale_and_reconnects() {
    let dir = common::TempDir::new("m12-sse-restart");
    let (server, address, pki, writer) = setup(&dir).await;
    wait_for_subscriptions(&writer, 1).await;
    let host = host(address);
    let origin = origin(address);
    let mut client = m12::tls_client(address, &pki.ca).await;
    let login = m12::login(
        &mut client,
        &host,
        &origin,
        "operator",
        m12::account_password(),
    )
    .await;
    let mut sse = start_sse(address, &pki.ca, &host, &login.session_cookie, None).await;

    let mut snapshot = m12::snapshot_fixture();
    snapshot["instance_id"] = serde_json::json!("new-instance");
    snapshot["event_cursor"] = serde_json::json!(1);
    writer.set_snapshot(snapshot);
    writer.disconnect_subscriptions();
    let resync = read_sse_until(&mut sse, "resync").await;
    assert!(resync.contains("writer_restarted") || resync.contains("cursor_too_old"));
    wait_for_subscriptions(&writer, 2).await;

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_sse06_reconnect_with_same_instance_resyncs_sessions() {
    let dir = common::TempDir::new("m12-sse-reconnect");
    let (server, address, pki, writer) = setup(&dir).await;
    wait_for_subscriptions(&writer, 1).await;
    let host = host(address);
    let origin = origin(address);
    let mut client = m12::tls_client(address, &pki.ca).await;
    let login = m12::login(
        &mut client,
        &host,
        &origin,
        "operator",
        m12::account_password(),
    )
    .await;
    let mut sse = start_sse(address, &pki.ca, &host, &login.session_cookie, None).await;

    let mut snapshot = m12::snapshot_fixture();
    snapshot["event_cursor"] = serde_json::json!(8);
    writer.set_snapshot(snapshot);
    writer.disconnect_subscriptions();
    let first = read_sse_until(&mut sse, "resync").await;
    assert!(first.contains("resync"));
    wait_for_subscriptions(&writer, 2).await;
    let second = read_sse_until(&mut sse, "resync").await;
    assert!(second.contains("resync"));

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_sse07_heartbeat_queue_closes_slow_session() {
    let dir = common::TempDir::new("m12-sse-heartbeat");
    let (server, address, pki, writer) =
        setup_with(&dir, "[limits]\nsse_heartbeat_ms = 1\nsse_queue = 1\n").await;
    wait_for_subscriptions(&writer, 1).await;
    let host = host(address);
    let origin = origin(address);
    let mut login_client = m12::tls_client(address, &pki.ca).await;
    let login = m12::login(
        &mut login_client,
        &host,
        &origin,
        "operator",
        m12::account_password(),
    )
    .await;
    let mut client = m12::tls_client_with_buffer(address, &pki.ca, 1024).await;
    let cookie = format!("__Host-angara_session={}", login.session_cookie);
    let request = m12::request_bytes("GET", "/api/events", &host, &[("Cookie", &cookie)], b"");
    client.send(&request).await.expect("send SSE");
    let head = client.read_head_response().await.expect("SSE head");
    assert_eq!(head.head.status, 200);
    tokio::time::sleep(Duration::from_millis(250)).await;

    let mut closed = false;
    for _ in 0..100 {
        match tokio::time::timeout(Duration::from_secs(2), client.read_chunked_chunk()).await {
            Ok(Ok(None)) | Ok(Err(_)) => {
                closed = true;
                break;
            }
            Ok(Ok(Some(_))) => continue,
            Err(_) => break,
        }
    }
    assert!(
        closed,
        "heartbeat-filled queue did not close the SSE stream"
    );

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_sse05_slow_session_is_closed() {
    let dir = common::TempDir::new("m12-sse-slow");
    let (server, address, pki, writer) =
        setup_with(&dir, "[limits]\nsse_heartbeat_ms = 50\nsse_queue = 1\n").await;
    wait_for_subscriptions(&writer, 1).await;
    let host = host(address);
    let origin = origin(address);
    let mut slow_client = m12::tls_client(address, &pki.ca).await;
    let slow_login = m12::login(
        &mut slow_client,
        &host,
        &origin,
        "operator",
        m12::account_password(),
    )
    .await;
    let slow = start_sse(address, &pki.ca, &host, &slow_login.session_cookie, None).await;

    // The slow client does not read. Its bounded queue must close the stream.
    for cursor in 100..180 {
        writer.emit_event(cursor, "config_applied", None, None);
    }
    let mut slow = slow;
    let mut closed = false;
    for _ in 0..100 {
        match tokio::time::timeout(Duration::from_secs(2), slow.read_chunked_chunk()).await {
            Ok(Ok(None)) | Ok(Err(_)) => {
                closed = true;
                break;
            }
            Ok(Ok(Some(_))) => continue,
            Err(_) => break,
        }
    }
    assert!(closed, "slow SSE session was not closed");

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_sse09_slow_session_does_not_stop_fast_session() {
    let dir = common::TempDir::new("m12-sse-slow-fast");
    let (server, address, pki, writer) =
        setup_with(&dir, "[limits]\nsse_heartbeat_ms = 60000\nsse_queue = 8\n").await;
    wait_for_subscriptions(&writer, 1).await;
    let host = host(address);
    let origin = origin(address);

    let mut slow_login_client = m12::tls_client(address, &pki.ca).await;
    let slow_login = m12::login(
        &mut slow_login_client,
        &host,
        &origin,
        "operator",
        m12::account_password(),
    )
    .await;
    let mut fast_login_client = m12::tls_client(address, &pki.ca).await;
    let fast_login = m12::login(
        &mut fast_login_client,
        &host,
        &origin,
        "observer",
        m12::account_password(),
    )
    .await;

    // Both sessions are open before the first event.  The admin session has a
    // tiny receive buffer and never reads; the observer session reads each
    // event and never sees the admin-only detail field.
    let mut slow =
        start_sse_buffered(address, &pki.ca, &host, &slow_login.session_cookie, 1024).await;
    let mut fast = start_sse(address, &pki.ca, &host, &fast_login.session_cookie, None).await;
    let detail = "x".repeat(32 * 1024);

    for cursor in 100..420 {
        writer.emit_event(cursor, "config_applied", None, Some(&detail));
        let event = read_sse_until(&mut fast, &format!("\"cursor\":{cursor}")).await;
        assert!(event.contains("config_applied"));
        assert!(!event.contains(&detail));
    }

    let mut slow_closed = false;
    for _ in 0..1000 {
        match tokio::time::timeout(Duration::from_millis(100), slow.read_chunked_chunk()).await {
            Ok(Ok(None)) | Ok(Err(_)) => {
                slow_closed = true;
                break;
            }
            Ok(Ok(Some(_))) => continue,
            Err(_) => continue,
        }
    }
    assert!(slow_closed, "slow SSE session was not closed");

    // The observer session stayed open and receives the next event without a
    // reconnect, after the slow admin stream was removed.
    writer.emit_event(420, "config_applied", None, None);
    let event = read_sse_until(&mut fast, "\"cursor\":420").await;
    assert!(event.contains("config_applied"));

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_sse02_account_reload_closes_open_stream() {
    let dir = common::TempDir::new("m12-sse-reload");
    let (server, address, pki, _writer) = setup(&dir).await;
    let host = host(address);
    let origin = origin(address);
    let mut client = m12::tls_client(address, &pki.ca).await;
    let login = m12::login(
        &mut client,
        &host,
        &origin,
        "operator",
        m12::account_password(),
    )
    .await;
    let session = format!("__Host-angara_session={}", login.session_cookie);

    let bytes = m12::request_bytes("GET", "/api/events", &host, &[("Cookie", &session)], b"");
    client.send(&bytes).await.expect("send SSE");
    let head = client.read_head_response().await.expect("SSE head");
    assert_eq!(head.head.status, 200);
    let chunk = tokio::time::timeout(Duration::from_secs(2), client.read_chunked_chunk())
        .await
        .expect("SSE heartbeat")
        .expect("SSE chunk")
        .expect("SSE data");
    assert!(!chunk.is_empty());

    let accounts = dir.path().join("accounts.toml");
    let salt = angara::auth::generate_salt().expect("salt");
    let hash = angara::auth::hash_password("new-password", &salt).expect("hash");
    let mut editor = angara::web::AccountEditor::open(&accounts).expect("editor");
    editor
        .set_password("operator", &hash)
        .expect("set password");
    server.reload_accounts_for_test().await;
    wait_for_end(&mut client).await;

    server.shutdown().await;
}
