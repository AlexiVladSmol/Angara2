//! M12.4 blocks page and block.set/block.clear contract.

mod common;

use std::net::SocketAddr;

use angara::control_write::{ControlWriter, WriterOptions};
use angara::web::Role;
use common::m03;
use common::m05;
use common::m11;
use common::m12;
use serde_json::json;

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
    let text = m12::config_text(&bind, &pki, &accounts, &dir.path().join("control.sock"), "");
    let config = angara::web::WebConfig::parse(&text).expect("config");
    let server = angara::web::WebServer::bind(config)
        .await
        .expect("web server");
    let address = server.address();
    (server, address, pki, writer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_blocks01_set_duration_permanent_and_clear() {
    let dir = common::TempDir::new("m12-blocks-write");
    let (server, address, pki, writer) = setup(&dir).await;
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
    let cookie = format!("__Host-angara_session={}", login.session_cookie);

    let duration = json!({
        "username": "alice",
        "expected_version": "sha256:bbbb",
        "permanent": false,
        "duration_seconds": 1800
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/blocks",
        &duration,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let writes = writer.writes();
    assert_eq!(writes[0]["op"], "block.set");
    assert_eq!(writes[0]["username"], "alice");
    assert_eq!(writes[0]["permanent"], false);
    let until = writes[0]["until"].as_str().expect("temporary until");
    assert!(until.ends_with('Z'), "until must be UTC: {until}");
    let parsed = chrono::DateTime::parse_from_rfc3339(until).expect("until RFC 3339");
    let remaining = parsed.with_timezone(&chrono::Utc) - chrono::Utc::now();
    assert!(
        remaining.num_seconds() > 1_700 && remaining.num_seconds() <= 1_800,
        "unexpected duration: {remaining:?}"
    );

    let permanent = json!({
        "username": "alice",
        "expected_version": "sha256:bbbb",
        "permanent": true
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/blocks",
        &permanent,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let writes = writer.writes();
    assert_eq!(writes[1]["permanent"], true);
    assert!(writes[1].get("until").is_none());

    let absolute = json!({
        "username": "bob",
        "expected_version": "sha256:bbbb",
        "permanent": false,
        "until": "2026-12-01T12:00:00+03:00"
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/blocks",
        &absolute,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let writes = writer.writes();
    assert_eq!(writes[2]["until"], "2026-12-01T12:00:00+03:00");

    let clear = json!({"expected_version": "sha256:bbbb"});
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/blocks/alice/clear",
        &clear,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let writes = writer.writes();
    assert_eq!(writes[3]["op"], "block.clear");
    assert_eq!(writes[3]["username"], "alice");

    let invalid = json!({
        "username": "alice",
        "expected_version": "sha256:bbbb",
        "permanent": false,
        "duration_seconds": 0
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/blocks",
        &invalid,
    )
    .await;
    assert_eq!(response.head.status, 400);

    let page = m12::get(&mut client, &host, "/blocks", &[("Cookie", &cookie)]).await;
    assert_eq!(page.head.status, 200);
    assert!(page.text().contains("data-kind=\"block\""));
    assert!(page.text().contains("datetime-local"));
    assert!(page.text().contains("Заблокировать"));

    server.shutdown().await;
}

async fn http_status(
    proxy: std::net::SocketAddr,
    origin: std::net::SocketAddr,
    user: &str,
    password: &str,
) -> u16 {
    let mut client = m03::RawClient::connect(proxy).await.expect("proxy client");
    client
        .send(&m05::get_request(origin, Some((user, password)), &[]))
        .await
        .expect("send request");
    client
        .read_response()
        .await
        .expect("proxy response")
        .head
        .status
}

async fn connect_status(proxy: std::net::SocketAddr, authority: &str, user: &str) -> u16 {
    let mut client = m03::RawClient::connect(proxy).await.expect("proxy client");
    let request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: {}\r\n\r\n",
        m05::authorization(user, "secret")
    );
    client.send(request.as_bytes()).await.expect("send CONNECT");
    client.read_head().await.expect("CONNECT response").status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_blocks03_real_proxy_http_and_connect_are_blocked_and_cleared() {
    let dir = common::TempDir::new("m12-blocks-real");
    let test_origin = m03::spawn_origin(|_, _| m03::response("200 OK", &[], b"ok"))
        .await
        .expect("origin");
    let config_path = m11::write_config(&dir);
    let config_text = std::fs::read_to_string(&config_path)
        .expect("config")
        .replace(
            "allowed_ports = [443]",
            &format!("allowed_ports = [{}]", test_origin.address.port()),
        );
    m05::write_secure(&config_path, &config_text);
    let _users_path = m11::write_users(&dir);
    let read_socket = dir.path().join("read.sock");
    let socket = dir.path().join("control.sock");
    let proxy = m11::start_proxy(&config_path, &read_socket).await;
    let mut options = WriterOptions::new(config_path);
    options.read_socket = read_socket;
    options.socket_path = socket.clone();
    options.admin_group = "definitely-missing-angara-admin".to_owned();
    options.test_allow_uid = Some(m11::effective_uid());
    let _writer = ControlWriter::start(options).await.expect("control writer");
    let proxy_address = proxy.addresses()[0].1;
    assert_eq!(
        http_status(proxy_address, test_origin.address, "alice", "secret").await,
        200
    );
    assert_eq!(
        connect_status(proxy_address, &test_origin.address.to_string(), "alice").await,
        200
    );

    let pki = m12::temp_pki(&dir);
    let accounts = dir.path().join("accounts.toml");
    m12::create_accounts(
        &accounts,
        &[("operator", m12::account_password(), Role::Admin)],
    );
    let bind = format!("127.0.0.1:{}", m03::free_port());
    let text = m12::config_text(&bind, &pki, &accounts, &socket, "");
    let config = angara::web::WebConfig::parse(&text).expect("config");
    let web = angara::web::WebServer::bind(config)
        .await
        .expect("web server");
    let address = web.address();
    let host = host(address);
    let origin_header = origin(address);
    let mut client = m12::tls_client(address, &pki.ca).await;
    let login = m12::login(
        &mut client,
        &host,
        &origin_header,
        "operator",
        m12::account_password(),
    )
    .await;

    let snapshot = m11::ok(&socket, "snapshot", json!({})).await;
    let version = snapshot["users_version"].as_str().unwrap().to_owned();
    let block = json!({
        "username": "alice",
        "expected_version": version,
        "permanent": true
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin_header,
        &login.session_cookie,
        &login.csrf,
        "/api/blocks",
        &block,
    )
    .await;
    assert_eq!(response.head.status, 200);
    assert_eq!(
        http_status(proxy_address, test_origin.address, "alice", "secret").await,
        407
    );
    assert_eq!(
        connect_status(proxy_address, &test_origin.address.to_string(), "alice").await,
        407
    );

    let snapshot = m11::ok(&socket, "snapshot", json!({})).await;
    let version = snapshot["users_version"].as_str().unwrap().to_owned();
    let clear = json!({"expected_version": version});
    let response = m12::post_json(
        &mut client,
        &host,
        &origin_header,
        &login.session_cookie,
        &login.csrf,
        "/api/blocks/alice/clear",
        &clear,
    )
    .await;
    assert_eq!(response.head.status, 200);
    assert_eq!(
        http_status(proxy_address, test_origin.address, "alice", "secret").await,
        200
    );
    assert_eq!(
        connect_status(proxy_address, &test_origin.address.to_string(), "alice").await,
        200
    );

    web.shutdown().await;
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_blocks02_observer_cannot_change_blocks() {
    let dir = common::TempDir::new("m12-blocks-role");
    let (server, address, pki, _writer) = setup(&dir).await;
    let host = host(address);
    let origin = origin(address);
    let mut observer = m12::tls_client(address, &pki.ca).await;
    let login = m12::login(
        &mut observer,
        &host,
        &origin,
        "observer",
        m12::account_password(),
    )
    .await;
    let body = json!({
        "username": "alice",
        "expected_version": "sha256:bbbb",
        "permanent": true
    });
    let response = m12::post_json(
        &mut observer,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/blocks",
        &body,
    )
    .await;
    assert_eq!(response.head.status, 403);
    let response = m12::post_json(
        &mut observer,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/blocks/alice/clear",
        &json!({"expected_version": "sha256:bbbb"}),
    )
    .await;
    assert_eq!(response.head.status, 403);

    server.shutdown().await;
}
