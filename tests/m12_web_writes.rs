//! M12.4 write outcomes: conflict, unknown result and operation_id reuse.

mod common;

use std::net::SocketAddr;

use angara::web::Role;
use common::m03;
use common::m12;
use serde_json::{Value, json};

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
    let text = m12::config_text(&bind, &pki, &accounts, &dir.path().join("control.sock"), "");
    let config = angara::web::WebConfig::parse(&text).expect("config");
    let server = angara::web::WebServer::bind(config)
        .await
        .expect("web server");
    let address = server.address();
    (server, address, pki, writer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_writes01_conflict_unknown_and_operation_id_reuse() {
    let dir = common::TempDir::new("m12-writes");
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
    let password = "Synthetic-Writes-Password-1";
    let operation_id = "web-0123456789abcdef0123456789abcdef";
    let body = json!({
        "username": "carol",
        "password": password,
        "password_confirm": password,
        "operation_id": operation_id,
        "expected_version": "sha256:bbbb"
    });

    writer.set_write_error(Some(json!({
        "code": "conflict",
        "message": "file changed since the form was opened",
        "fields": [],
        "current_version": "sha256:dddd",
        "current_generation": 43,
        "saved": false
    })));
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/users",
        &body,
    )
    .await;
    assert_eq!(response.head.status, 409);
    let conflict: Value = serde_json::from_slice(&response.body).expect("conflict JSON");
    assert_eq!(conflict["code"], "conflict");
    assert_eq!(conflict["current_version"], "sha256:dddd");
    assert!(!response.text().contains(password));
    assert_eq!(writer.writes().len(), 1);

    writer.set_write_error(None);
    writer.set_write_result(json!({
        "state": "unknown",
        "saved": true,
        "version": "sha256:eeee",
        "generation": 43,
        "applied": false
    }));
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/users",
        &body,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let unknown: Value = serde_json::from_slice(&response.body).expect("unknown JSON");
    assert_eq!(unknown["state"], "unknown");
    assert_eq!(writer.writes().len(), 2);
    assert!(!response.text().contains(password));

    writer.set_write_result(json!({
        "state": "applied",
        "saved": true,
        "version": "sha256:ffff",
        "generation": 43,
        "applied": true
    }));
    for _ in 0..2 {
        let response = m12::post_json(
            &mut client,
            &host,
            &origin,
            &login.session_cookie,
            &login.csrf,
            "/api/users",
            &body,
        )
        .await;
        assert_eq!(response.head.status, 200);
    }
    let writes = writer.writes();
    assert_eq!(writes.len(), 4);
    assert_eq!(writes[2]["operation_id"], operation_id);
    assert_eq!(writes[3]["operation_id"], operation_id);

    let invalid = json!({
        "username": "dave",
        "password": password,
        "password_confirm": password,
        "operation_id": "tui-not-web",
        "expected_version": "sha256:bbbb"
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/users",
        &invalid,
    )
    .await;
    assert_eq!(response.head.status, 400);
    assert_eq!(writer.writes().len(), 4);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_writes02_lost_reply_is_unknown_result() {
    let dir = common::TempDir::new("m12-writes-lost-reply");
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
    let password = "Synthetic-Lost-Reply-Password-1";
    let user_body = json!({
        "username": "carol",
        "password": password,
        "password_confirm": password,
        "operation_id": "web-0123456789abcdef0123456789abcdef",
        "expected_version": "sha256:bbbb"
    });

    for (label, fault) in [
        ("closed", m12::WriteFault::Drop),
        ("partial", m12::WriteFault::Partial),
    ] {
        writer.set_write_fault(fault);
        let before = writer.writes().len();
        let response = m12::post_json(
            &mut client,
            &host,
            &origin,
            &login.session_cookie,
            &login.csrf,
            "/api/users",
            &user_body,
        )
        .await;
        assert_eq!(response.head.status, 409, "{label}: user.add status");
        let value: Value = serde_json::from_slice(&response.body).expect("unknown JSON");
        assert_eq!(value["code"], "unknown_result", "{label}: user.add code");
        assert_eq!(writer.writes().len(), before + 1, "{label}: one write");
        assert!(
            !response.text().contains(password),
            "{label}: password leak"
        );
        writer.set_write_fault(m12::WriteFault::None);
    }

    // block.set has no operation_id; the same post-send rule applies.
    writer.set_write_fault(m12::WriteFault::Partial);
    let before = writer.writes().len();
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/blocks",
        &json!({
            "username": "alice",
            "permanent": true,
            "expected_version": "sha256:bbbb"
        }),
    )
    .await;
    assert_eq!(response.head.status, 409);
    let value: Value = serde_json::from_slice(&response.body).expect("unknown JSON");
    assert_eq!(value["code"], "unknown_result");
    assert_eq!(writer.writes().len(), before + 1);
    writer.set_write_fault(m12::WriteFault::None);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_writes03_config_validate_is_not_unknown_result() {
    let dir = common::TempDir::new("m12-writes-validate");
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

    writer.set_write_fault(m12::WriteFault::Drop);
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/config/validate",
        &json!({}),
    )
    .await;
    assert_eq!(response.head.status, 503);
    let value: Value = serde_json::from_slice(&response.body).expect("error JSON");
    assert_eq!(value["code"], "unavailable");
    writer.set_write_fault(m12::WriteFault::None);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_writes04_missing_writer_is_unavailable() {
    let dir = common::TempDir::new("m12-writes-missing-writer");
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
    let socket = writer.path.clone();
    drop(writer);
    let _ = std::fs::remove_file(socket);

    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/blocks",
        &json!({
            "username": "alice",
            "permanent": true,
            "expected_version": "sha256:bbbb"
        }),
    )
    .await;
    assert_eq!(response.head.status, 503);
    let value: Value = serde_json::from_slice(&response.body).expect("error JSON");
    assert_eq!(value["code"], "unavailable");

    server.shutdown().await;
}

#[test]
fn m12_web_writes05_ui_unknown_fallback_and_operation_id_rotation() {
    let js = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/web/static/app.js"
    ))
    .expect("read app.js");
    assert!(js.contains("unknownOutcome"));
    assert!(js.contains("(!data.state && !data.code)"));
    assert!(js.contains("input.addEventListener(\"input\""));
}
