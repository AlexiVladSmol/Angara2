//! M12.2 SSE lifecycle: one stream per session, revocation and heartbeat.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use angara::web::Role;
use common::m03;
use common::m12;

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
    let pki = m12::temp_pki(dir);
    let accounts = dir.path().join("accounts.toml");
    m12::create_accounts(
        &accounts,
        &[("operator", m12::account_password(), Role::Admin)],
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
        "[limits]\nsse_heartbeat_ms = 50\n",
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
    let chunk = tokio::time::timeout(Duration::from_secs(2), client.read_chunked_chunk())
        .await
        .expect("SSE heartbeat")
        .expect("SSE chunk")
        .expect("SSE data");
    assert!(String::from_utf8_lossy(&chunk).contains("keepalive"));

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
