//! M12.5 config state, validate and apply.

mod common;

use std::net::SocketAddr;

use angara::control_write::{ControlWriter, WriterOptions};
use angara::web::Role;
use common::m03;
use common::m11;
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
async fn m12_web_config02_real_validate_and_apply() {
    let dir = common::TempDir::new("m12-config-real");
    let config_path = m11::write_config(&dir);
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

    let config = m11::ok(&socket, "config", json!({})).await;
    let version = config["disk_config_version"].as_str().unwrap().to_owned();
    let generation = config["generation"].as_u64().unwrap();
    let validate = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/config/validate",
        &json!({}),
    )
    .await;
    assert_eq!(validate.head.status, 200);
    let validate: Value = serde_json::from_slice(&validate.body).expect("validate JSON");
    assert!(validate.get("Valid").is_some(), "{validate}");

    let apply = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/config/apply",
        &json!({"expected_version": version, "expected_generation": generation}),
    )
    .await;
    assert_eq!(apply.head.status, 200);
    let apply: Value = serde_json::from_slice(&apply.body).expect("apply JSON");
    assert_eq!(apply["state"], "applied", "{apply}");
    assert_eq!(apply["applied"], true, "{apply}");

    web.shutdown().await;
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_config01_roles_projection_and_apply() {
    let dir = common::TempDir::new("m12-config");
    let (server, address, pki, writer) = setup(&dir).await;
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

    let page = m12::get(&mut admin, &host, "/config", &[("Cookie", &admin_cookie)]).await;
    assert_eq!(page.head.status, 200);
    assert!(page.text().contains("Активная версия"));
    assert!(page.text().contains("/etc/angara/angara.toml"));
    assert!(page.text().contains("data-config-action=\"validate\""));
    assert!(page.text().contains("/static/app.js"));

    let js = m12::get(&mut admin, &host, "/static/app.js", &[]).await;
    assert_eq!(js.head.status, 200);
    let js = js.text();
    assert!(js.contains("outcomeForWrite"));
    assert!(js.contains("__angaraHoldResult"));
    assert!(js.contains("Требуется перезапуск; активна прежняя политика"));

    let api = m12::get(
        &mut admin,
        &host,
        "/api/config",
        &[("Cookie", &admin_cookie)],
    )
    .await;
    assert_eq!(api.head.status, 200);
    let api: Value = serde_json::from_slice(&api.body).expect("config JSON");
    assert_eq!(api["config_path"], "/etc/angara/angara.toml");
    assert_eq!(api["generation"], 42);

    let validate = m12::post_json(
        &mut admin,
        &host,
        &origin,
        &admin_login.session_cookie,
        &admin_login.csrf,
        "/api/config/validate",
        &json!({}),
    )
    .await;
    assert_eq!(validate.head.status, 200);
    let validate: Value = serde_json::from_slice(&validate.body).expect("reload JSON");
    assert!(validate.get("Valid").is_some());

    let missing = m12::post_json(
        &mut admin,
        &host,
        &origin,
        &admin_login.session_cookie,
        &admin_login.csrf,
        "/api/config/apply",
        &json!({}),
    )
    .await;
    assert_eq!(missing.head.status, 400);

    let apply = m12::post_json(
        &mut admin,
        &host,
        &origin,
        &admin_login.session_cookie,
        &admin_login.csrf,
        "/api/config/apply",
        &json!({"expected_version": "sha256:aaaa", "expected_generation": 42}),
    )
    .await;
    assert_eq!(apply.head.status, 200);
    let writes = writer.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0]["op"], "config.apply");
    assert_eq!(writes[0]["expected_generation"], 42);

    writer.set_write_result(json!({
        "state": "restart_required",
        "saved": false,
        "generation": 42,
        "applied": false,
        "detail": "listener change requires restart"
    }));
    let missing = m12::post_json(
        &mut admin,
        &host,
        &origin,
        &admin_login.session_cookie,
        &admin_login.csrf,
        "/api/config/apply",
        &json!({}),
    )
    .await;
    assert_eq!(missing.head.status, 400);

    let apply = m12::post_json(
        &mut admin,
        &host,
        &origin,
        &admin_login.session_cookie,
        &admin_login.csrf,
        "/api/config/apply",
        &json!({"expected_version": "sha256:aaaa", "expected_generation": 42}),
    )
    .await;
    assert_eq!(apply.head.status, 200);
    let apply: Value = serde_json::from_slice(&apply.body).expect("apply JSON");
    assert_eq!(apply["state"], "restart_required");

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
    let observer_page = m12::get(
        &mut observer,
        &host,
        "/config",
        &[("Cookie", &observer_cookie)],
    )
    .await;
    assert_eq!(observer_page.head.status, 200);
    assert!(!observer_page.text().contains("/etc/angara/angara.toml"));
    let observer_api = m12::get(
        &mut observer,
        &host,
        "/api/config",
        &[("Cookie", &observer_cookie)],
    )
    .await;
    assert_eq!(observer_api.head.status, 200);
    let observer_api: Value = serde_json::from_slice(&observer_api.body).expect("config JSON");
    assert!(observer_api.get("config_path").is_none());
    assert!(observer_api.get("detail").is_none());
    assert!(observer_api.get("writable").is_none());

    let observer_validate = m12::post_json(
        &mut observer,
        &host,
        &origin,
        &observer_login.session_cookie,
        &observer_login.csrf,
        "/api/config/validate",
        &json!({}),
    )
    .await;
    assert_eq!(observer_validate.head.status, 403);

    server.shutdown().await;
}
