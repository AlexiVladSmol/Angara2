//! M12.4 users page, admin role and user write operations.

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

fn asset_path(html: &str, prefix: &str) -> String {
    let start = html.find(prefix).expect("asset URL in HTML") + prefix.len();
    let rest = &html[start..];
    let end = rest.find('"').expect("asset URL end");
    prefix.to_owned() + &rest[..end]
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

fn users_fixture() -> Value {
    json!({
        "users": [
            {
                "username": "alice",
                "block": "permanent",
                "blocked_until": null,
                "remaining_seconds": null
            },
            {
                "username": "bob",
                "block": "temporary",
                "blocked_until": "2026-12-01T00:00:00Z",
                "remaining_seconds": 3600
            }
        ],
        "offset": 0,
        "total": 2
    })
}

fn blocks_fixture() -> Value {
    json!({
        "blocks": [
            {
                "username": "alice",
                "kind": "permanent",
                "blocked_until": null,
                "remaining_seconds": null
            },
            {
                "username": "bob",
                "kind": "temporary",
                "blocked_until": "2026-12-01T00:00:00Z",
                "remaining_seconds": 3600
            }
        ],
        "offset": 0,
        "total": 2
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_users01_pages_admin_roles_and_pages() {
    let dir = common::TempDir::new("m12-users-pages");
    let (server, address, pki, writer) = setup(&dir).await;
    writer.set_users(users_fixture());
    writer.set_blocks(blocks_fixture());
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
    let admin_cookie = admin_login.session_cookie.clone();

    let users = m12::get(
        &mut admin,
        &host,
        "/users",
        &[("Cookie", &format!("__Host-angara_session={admin_cookie}"))],
    )
    .await;
    assert_eq!(users.head.status, 200);
    assert!(users.text().contains("Пользователи"));
    assert!(users.text().contains("alice"));
    assert!(users.text().contains("data-api=\"/api/users\""));
    assert!(
        users
            .text()
            .contains("data-api=\"/api/users/{username}/password\"")
    );
    assert!(users.text().contains("name=\"operation_id\""));
    assert!(users.text().contains("name=\"expected_version\""));
    assert!(users.text().contains("/blocks?query=alice"));
    assert!(users.text().matches("method=\"post\"").count() >= 2);
    let users_html = users.text();
    let js_path = asset_path(&users_html, "/static/app.js?v=");
    let js = m12::get(
        &mut admin,
        &host,
        &js_path,
        &[("Cookie", &format!("__Host-angara_session={admin_cookie}"))],
    )
    .await;
    assert_eq!(js.head.status, 200, "page JS URL {js_path}");
    for path in ["/users?query=&limit=50", "/users?offset=50&limit=50&query="] {
        let response = m12::get(
            &mut admin,
            &host,
            path,
            &[("Cookie", &format!("__Host-angara_session={admin_cookie}"))],
        )
        .await;
        assert_eq!(response.head.status, 200, "users page {path}");
    }

    let page = m12::get(
        &mut admin,
        &host,
        "/api/users?query=ali&limit=100",
        &[("Cookie", &format!("__Host-angara_session={admin_cookie}"))],
    )
    .await;
    assert_eq!(page.head.status, 200);
    let page: Value = serde_json::from_slice(&page.body).expect("users JSON");
    assert_eq!(page["total"], 1);
    assert_eq!(page["users"][0]["username"], "alice");

    let blocks = m12::get(
        &mut admin,
        &host,
        "/blocks",
        &[("Cookie", &format!("__Host-angara_session={admin_cookie}"))],
    )
    .await;
    assert_eq!(blocks.head.status, 200);
    assert!(blocks.text().contains("Блокировки"));
    assert!(blocks.text().contains("data-kind=\"block\""));
    assert!(blocks.text().contains("/api/blocks/alice/clear"));
    for path in [
        "/blocks?query=&limit=50",
        "/blocks?offset=50&limit=50&query=",
    ] {
        let response = m12::get(
            &mut admin,
            &host,
            path,
            &[("Cookie", &format!("__Host-angara_session={admin_cookie}"))],
        )
        .await;
        assert_eq!(response.head.status, 200, "blocks page {path}");
    }

    let blocks_json = m12::get(
        &mut admin,
        &host,
        "/api/blocks",
        &[("Cookie", &format!("__Host-angara_session={admin_cookie}"))],
    )
    .await;
    assert_eq!(blocks_json.head.status, 200);
    let blocks_json: Value = serde_json::from_slice(&blocks_json.body).expect("blocks JSON");
    assert_eq!(blocks_json["total"], 2);

    let mut observer = m12::tls_client(address, &pki.ca).await;
    let observer_login = m12::login(
        &mut observer,
        &host,
        &origin,
        "observer",
        m12::account_password(),
    )
    .await;
    let observer_cookie = format!("__Host-angara_session={}", observer_login.session_cookie);
    for path in ["/users", "/blocks", "/api/users", "/api/blocks"] {
        let response = m12::get(&mut observer, &host, path, &[("Cookie", &observer_cookie)]).await;
        assert_eq!(response.head.status, 403, "observer path {path}");
    }

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_users02_add_password_and_operation_id() {
    let dir = common::TempDir::new("m12-users-write");
    let (server, address, pki, writer) = setup(&dir).await;
    writer.set_users(users_fixture());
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
    let operation_id = "web-0123456789abcdef0123456789abcdef";
    let password = "Synthetic-Users-Password-1";

    let body = json!({
        "username": "carol",
        "password": password,
        "password_confirm": password,
        "operation_id": operation_id,
        "expected_version": "sha256:bbbb"
    });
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
    assert!(!response.text().contains(password));
    let outcome: Value = serde_json::from_slice(&response.body).expect("add outcome");
    assert_eq!(outcome["state"], "applied");
    let writes = writer.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0]["op"], "user.add");
    assert_eq!(writes[0]["username"], "carol");
    assert_eq!(writes[0]["operation_id"], operation_id);
    assert_eq!(writes[0]["password"], password);

    let body = json!({
        "password": password,
        "password_confirm": password,
        "operation_id": operation_id,
        "expected_version": "sha256:bbbb"
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/users/alice/password",
        &body,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let writes = writer.writes();
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[1]["op"], "user.password");
    assert_eq!(writes[1]["username"], "alice");

    let mismatch = json!({
        "username": "dave",
        "password": password,
        "password_confirm": "different",
        "operation_id": "web-fedcba9876543210fedcba9876543210",
        "expected_version": "sha256:bbbb"
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/users",
        &mismatch,
    )
    .await;
    assert_eq!(response.head.status, 400);
    assert!(!response.text().contains(password));

    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        "wrong-csrf",
        "/api/users",
        &body,
    )
    .await;
    assert_eq!(response.head.status, 403);

    let mut observer = m12::tls_client(address, &pki.ca).await;
    let observer_login = m12::login(
        &mut observer,
        &host,
        &origin,
        "observer",
        m12::account_password(),
    )
    .await;
    let response = m12::post_json(
        &mut observer,
        &host,
        &origin,
        &observer_login.session_cookie,
        &observer_login.csrf,
        "/api/users",
        &body,
    )
    .await;
    assert_eq!(response.head.status, 403);

    server.shutdown().await;
}
