//! M12.3 read-only monitoring pages, connections and role projection.

mod common;

use std::net::SocketAddr;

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
    let pki = m12::temp_pki(dir);
    let accounts = dir.path().join("accounts.toml");
    m12::create_accounts(
        &accounts,
        &[
            ("operator", m12::account_password(), Role::Admin),
            ("observer", m12::account_password(), Role::Observer),
        ],
    );
    let writer = m12::start_writer_with_connections(
        &dir.path().join("control.sock"),
        m12::snapshot_fixture(),
        m12::status_fixture(),
        m12::connections_fixture(150),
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
async fn m12_web_monitor02_event_marks_snapshot_stale_and_refreshes_once() {
    let dir = common::TempDir::new("m12-monitor-refresh");
    let (server, address, pki, writer) = setup(&dir).await;
    for _ in 0..100 {
        if writer.subscriptions() >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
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
    let first = m12::get(&mut client, &host, "/api/snapshot", &[("Cookie", &cookie)]).await;
    assert_eq!(first.head.status, 200);
    let first: Value = serde_json::from_slice(&first.body).expect("snapshot JSON");
    assert_eq!(first["generation"], 42);

    let mut updated = m12::snapshot_fixture();
    updated["generation"] = serde_json::json!(43);
    updated["config_version"] = serde_json::json!("sha256:cccc");
    updated["event_cursor"] = serde_json::json!(8);
    writer.set_snapshot(updated);
    let before = writer.snapshot_calls();
    writer.emit_event(8, "config_applied", None, None);
    let mut refreshed = Value::Null;
    for _ in 0..100 {
        let response = m12::get(&mut client, &host, "/api/snapshot", &[("Cookie", &cookie)]).await;
        assert_eq!(response.head.status, 200);
        refreshed = serde_json::from_slice(&response.body).expect("snapshot JSON");
        if refreshed["generation"] == 43 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(refreshed["generation"], 43, "{refreshed}");
    assert_eq!(refreshed["config_version"], "sha256:cccc");
    assert_eq!(writer.snapshot_calls() - before, 1);

    writer.set_connections(m12::connections_fixture(3));
    let connections = m12::get(
        &mut client,
        &host,
        "/api/connections?limit=100",
        &[("Cookie", &cookie)],
    )
    .await;
    assert_eq!(connections.head.status, 200);
    let connections: Value = serde_json::from_slice(&connections.body).expect("connections JSON");
    assert_eq!(connections["total"], 3);

    // Concurrent snapshot readers share one refresh after an event.
    let mut updated = m12::snapshot_fixture();
    updated["generation"] = serde_json::json!(44);
    updated["event_cursor"] = serde_json::json!(9);
    writer.set_snapshot(updated);
    writer.emit_event(9, "users_saved", Some("alice"), None);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let before = writer.snapshot_calls();
    let mut c1 = m12::tls_client(address, &pki.ca).await;
    let mut c2 = m12::tls_client(address, &pki.ca).await;
    let mut c3 = m12::tls_client(address, &pki.ca).await;
    let mut c4 = m12::tls_client(address, &pki.ca).await;
    let headers = [("Cookie", cookie.as_str())];
    let (r1, r2, r3, r4) = tokio::join!(
        m12::get(&mut c1, &host, "/api/snapshot", &headers),
        m12::get(&mut c2, &host, "/api/snapshot", &headers),
        m12::get(&mut c3, &host, "/api/snapshot", &headers),
        m12::get(&mut c4, &host, "/api/snapshot", &headers),
    );
    for response in [r1, r2, r3, r4] {
        assert_eq!(response.head.status, 200);
    }
    assert_eq!(writer.snapshot_calls() - before, 1);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_monitor01_pages_roles_and_connections_pages() {
    let dir = common::TempDir::new("m12-monitor-pages");
    let (server, address, pki, _writer) = setup(&dir).await;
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
    let admin_cookie = format!("__Host-angara_session={}", admin_login.session_cookie);

    let overview = m12::get(&mut admin, &host, "/overview", &[("Cookie", &admin_cookie)]).await;
    assert_eq!(overview.head.status, 200);
    assert!(overview.text().contains("Поколение"));
    assert!(overview.text().contains("Счётчики"));
    assert!(overview.text().contains("data-screen=\"overview\""));
    assert!(overview.text().contains("/static/app.css?v="));
    assert!(overview.text().contains("/static/app.js?v="));

    let routes = m12::get(&mut admin, &host, "/routes", &[("Cookie", &admin_cookie)]).await;
    assert_eq!(routes.head.status, 200);
    assert!(routes.text().contains("127.0.0.1:3128"));
    assert!(routes.text().contains("192.0.2.10"));
    assert!(routes.text().contains("data-screen=\"routes\""));
    assert!(routes.text().contains("/static/app.js"));

    let page = m12::get(
        &mut admin,
        &host,
        "/api/connections?offset=100&limit=100",
        &[("Cookie", &admin_cookie)],
    )
    .await;
    assert_eq!(page.head.status, 200);
    let value: Value = serde_json::from_slice(&page.body).expect("connections JSON");
    assert_eq!(value["total"], 150);
    assert_eq!(value["offset"], 100);
    assert_eq!(value["connections"].as_array().map(Vec::len), Some(50));

    let invalid = m12::get(
        &mut admin,
        &host,
        "/api/connections?limit=101",
        &[("Cookie", &admin_cookie)],
    )
    .await;
    assert_eq!(invalid.head.status, 400);
    let removed_query = m12::get(
        &mut admin,
        &host,
        "/api/connections?query=x",
        &[("Cookie", &admin_cookie)],
    )
    .await;
    assert_eq!(removed_query.head.status, 400);
    let unknown = m12::get(
        &mut admin,
        &host,
        "/api/connections?unknown=1",
        &[("Cookie", &admin_cookie)],
    )
    .await;
    assert_eq!(unknown.head.status, 400);
    let invalid_cursor = m12::get(
        &mut admin,
        &host,
        "/api/events?cursor=not-a-number",
        &[("Cookie", &admin_cookie)],
    )
    .await;
    assert_eq!(invalid_cursor.head.status, 400);

    let connections = m12::get(
        &mut admin,
        &host,
        "/connections?offset=0&limit=100",
        &[("Cookie", &admin_cookie)],
    )
    .await;
    assert_eq!(connections.head.status, 200);
    assert!(connections.text().contains("Следующая страница"));
    assert!(connections.text().contains("<td>100</td>"));
    assert!(connections.text().contains("data-screen=\"connections\""));
    assert!(
        connections
            .text()
            .contains("id=\"connections-page\" data-offset=\"0\"")
    );
    assert!(connections.text().contains("data-connection-id=\"1\""));
    assert!(connections.text().contains("/static/app.js"));

    let events = m12::get(&mut admin, &host, "/events", &[("Cookie", &admin_cookie)]).await;
    assert_eq!(events.head.status, 200);
    assert!(events.text().contains("id=\"events\""));
    assert!(events.text().contains("/static/app.js"));

    let js = m12::get(&mut admin, &host, "/static/app.js", &[]).await;
    assert_eq!(js.head.status, 200);
    assert_eq!(
        js.head.header("content-type"),
        Some("text/javascript; charset=utf-8")
    );
    assert!(js.text().contains("EventSource"));
    assert!(js.text().contains("EventSource.CLOSED"));
    assert!(js.text().contains("__angaraFallback"));
    assert!(js.text().contains("__angaraPendingReload"));
    assert!(js.text().contains("__angaraPendingDraft"));
    assert!(js.text().contains("angara-connection-focus"));
    assert!(js.text().contains("selectionchange"));
    assert!(js.text().contains("connections-page"));
    assert!(js.text().contains("location.reload"));
    assert!(js.text().contains("angara-connection"));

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
    let observer_routes = m12::get(
        &mut observer,
        &host,
        "/routes",
        &[("Cookie", &observer_cookie)],
    )
    .await;
    assert_eq!(observer_routes.head.status, 200);
    assert!(!observer_routes.text().contains("127.0.0.1:3128"));
    assert!(!observer_routes.text().contains("192.0.2.10"));

    let observer_status = m12::get(
        &mut observer,
        &host,
        "/api/status",
        &[("Cookie", &observer_cookie)],
    )
    .await;
    assert_eq!(observer_status.head.status, 200);
    let observer_status: Value =
        serde_json::from_slice(&observer_status.body).expect("status JSON");
    assert!(observer_status["listeners"][0].get("bind").is_none());
    assert!(observer_status["egress"][0].get("bind_ip").is_none());

    server.shutdown().await;
}
