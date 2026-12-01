//! M12.5 ACL read, preview and apply operations.

mod common;

use std::net::SocketAddr;

use angara::control_write::{ControlWriter, WriterOptions};
use angara::web::Role;
use common::m03;
use common::m05;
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

fn access_fixture() -> Value {
    json!({
        "section": "summary",
        "source_allow": ["127.0.0.0/8", "10.0.0.0/8"],
        "rules": [
            {"id": "allow-loopback", "action": "allow", "sources": ["127.0.0.0/8"]},
            {"id": "deny-post", "action": "deny", "methods": ["POST"]}
        ],
        "ip_rules": [
            {"id": "lan", "action": "allow", "networks": ["10.0.0.0/8"], "allow_special": true}
        ],
        "ip_default": "deny",
        "offset": 0,
        "total": 2
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_access01_pages_sections_and_roles() {
    let dir = common::TempDir::new("m12-access-pages");
    let (server, address, pki, writer) = setup(&dir).await;
    writer.set_access(access_fixture());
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
    let cookie = format!("__Host-angara_session={}", admin_login.session_cookie);

    for (section, marker) in [
        ("summary", "Сводка"),
        ("source", "127.0.0.0/8"),
        ("rules", "allow-loopback"),
        ("ip_rules", "10.0.0.0/8"),
    ] {
        let response = m12::get(
            &mut admin,
            &host,
            &format!("/access?section={section}"),
            &[("Cookie", &cookie)],
        )
        .await;
        assert_eq!(response.head.status, 200, "section {section}");
        assert!(response.text().contains(marker), "section {section}");
        if section == "summary" {
            assert!(response.text().contains("<dt>Rules</dt><dd>2</dd>"));
            assert!(response.text().contains("<dt>IP rules</dt><dd>1</dd>"));
        }
        if section != "summary" {
            assert!(
                response.text().contains("data-access-form"),
                "section {section} has no form"
            );
        }
    }

    writer.set_config(json!({
        "active_config_version": "sha256:aaaa",
        "disk_config_version": "sha256:bbbb",
        "generation": 42
    }));
    let warning = m12::get(
        &mut admin,
        &host,
        "/access?section=summary",
        &[("Cookie", &cookie)],
    )
    .await;
    assert_eq!(warning.head.status, 200);
    assert!(
        warning
            .text()
            .contains("Таблица показывает активную политику")
    );

    let js = m12::get(&mut admin, &host, "/static/app.js", &[]).await;
    assert_eq!(js.head.status, 200);
    let js = js.text();
    assert!(js.contains("outcomeForWrite"));
    assert!(js.contains("Результат неизвестен"));
    assert!(js.contains("__angaraHoldResult"));
    assert!(js.contains("pendingAccess = null"));
    assert!(js.contains("accessApply.hidden = true"));

    let api = m12::get(
        &mut admin,
        &host,
        "/api/access?section=rules&limit=100",
        &[("Cookie", &cookie)],
    )
    .await;
    assert_eq!(api.head.status, 200);
    let api: Value = serde_json::from_slice(&api.body).expect("access JSON");
    assert_eq!(api["total"], 2);
    assert_eq!(api["rules"][0]["id"], "allow-loopback");

    let invalid = m12::get(
        &mut admin,
        &host,
        "/api/access?section=unknown",
        &[("Cookie", &cookie)],
    )
    .await;
    assert_eq!(invalid.head.status, 400);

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
    for path in ["/access", "/api/access"] {
        let response = m12::get(&mut observer, &host, path, &[("Cookie", &observer_cookie)]).await;
        assert_eq!(response.head.status, 403, "observer {path}");
    }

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
async fn m12_web_access03_real_acl_apply_changes_http_and_connect_first_match() {
    let dir = common::TempDir::new("m12-access-real");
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

    let config = m11::ok(&socket, "config", json!({})).await;
    let version = config["disk_config_version"].as_str().unwrap().to_owned();
    let preview_body = json!({
        "change": {
            "kind": "rule_create",
            "index": 0,
            "rule": {"id": "deny-all", "action": "deny"}
        },
        "expected_version": version
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin_header,
        &login.session_cookie,
        &login.csrf,
        "/api/access/preview",
        &preview_body,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let preview: Value = serde_json::from_slice(&response.body).expect("preview JSON");
    assert!(
        preview["neighbor_after"]
            .as_str()
            .is_some_and(|value| value.contains("allow")),
        "real writer preview has no ordered neighbor: {preview}"
    );
    let deny = json!({
        "change": {
            "kind": "rule_create",
            "index": 0,
            "rule": {"id": "deny-all", "action": "deny"}
        },
        "expected_version": version
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin_header,
        &login.session_cookie,
        &login.csrf,
        "/api/access/apply",
        &deny,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let outcome: Value = serde_json::from_slice(&response.body).expect("apply outcome");
    assert_eq!(outcome["state"], "applied");
    assert_eq!(
        http_status(proxy_address, test_origin.address, "alice", "secret").await,
        403
    );
    assert_eq!(
        connect_status(proxy_address, &test_origin.address.to_string(), "alice").await,
        403
    );

    let config = m11::ok(&socket, "config", json!({})).await;
    let version = config["disk_config_version"].as_str().unwrap().to_owned();
    let move_down = json!({
        "change": {"kind": "rule_move", "from": 0, "to": 1},
        "expected_version": version
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin_header,
        &login.session_cookie,
        &login.csrf,
        "/api/access/apply",
        &move_down,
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

    let config = m11::ok(&socket, "config", json!({})).await;
    let version = config["disk_config_version"].as_str().unwrap().to_owned();
    let move_up = json!({
        "change": {"kind": "rule_move", "from": 1, "to": 0},
        "expected_version": version
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin_header,
        &login.session_cookie,
        &login.csrf,
        "/api/access/apply",
        &move_up,
    )
    .await;
    assert_eq!(response.head.status, 200);
    assert_eq!(
        http_status(proxy_address, test_origin.address, "alice", "secret").await,
        403
    );
    assert_eq!(
        connect_status(proxy_address, &test_origin.address.to_string(), "alice").await,
        403
    );

    let config = m11::ok(&socket, "config", json!({})).await;
    let version = config["disk_config_version"].as_str().unwrap().to_owned();
    let allow = json!({
        "change": {"kind": "rule_delete", "index": 0},
        "expected_version": version
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin_header,
        &login.session_cookie,
        &login.csrf,
        "/api/access/apply",
        &allow,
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
async fn m12_web_access02_preview_apply_and_roles() {
    let dir = common::TempDir::new("m12-access-write");
    let (server, address, pki, writer) = setup(&dir).await;
    writer.set_access(access_fixture());
    writer.set_access_preview(json!({
        "summary": "move rule 1 to 0",
        "before": "rules[0]=allow-loopback",
        "after": "rules[0]=deny-post",
        "neighbor_before": "rules[1]=deny-post",
        "neighbor_after": "rules[1]=allow-loopback",
        "valid": true
    }));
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
    let change = json!({"kind": "rule_move", "from": 1, "to": 0});
    let preview_body = json!({"change": change, "expected_version": "sha256:aaaa"});
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/access/preview",
        &preview_body,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let preview: Value = serde_json::from_slice(&response.body).expect("preview JSON");
    assert_eq!(preview["after"], "rules[0]=deny-post");

    let apply_body = json!({
        "change": {"kind": "rule_move", "from": 1, "to": 0},
        "expected_version": "sha256:aaaa"
    });
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/access/apply",
        &apply_body,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let writes = writer.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0]["op"], "access.apply");
    assert_eq!(writes[0]["change"]["kind"], "rule_move");

    let missing = json!({"change": {"kind": "rule_move", "from": 1, "to": 0}});
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/access/apply",
        &missing,
    )
    .await;
    assert_eq!(response.head.status, 400);

    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        "wrong-csrf",
        "/api/access/apply",
        &apply_body,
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
        "/api/access/preview",
        &preview_body,
    )
    .await;
    assert_eq!(response.head.status, 403);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_access04_write_outcomes_are_distinct() {
    let dir = common::TempDir::new("m12-access-outcomes");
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
    let body = json!({
        "change": {"kind": "rule_delete", "index": 0},
        "expected_version": "sha256:aaaa"
    });

    writer.set_write_result(json!({
        "state": "unknown",
        "saved": true,
        "generation": 42,
        "applied": false,
        "detail": "answer lost after possible write"
    }));
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/access/apply",
        &body,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let value: Value = serde_json::from_slice(&response.body).expect("unknown outcome");
    assert_eq!(value["state"], "unknown");

    writer.set_write_result(json!({
        "state": "conflict",
        "saved": false,
        "generation": 42,
        "applied": false,
        "detail": "file changed"
    }));
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/access/apply",
        &body,
    )
    .await;
    assert_eq!(response.head.status, 409);
    let value: Value = serde_json::from_slice(&response.body).expect("conflict outcome");
    assert_eq!(value["state"], "conflict");

    writer.set_write_result(json!({
        "state": "restart_required",
        "saved": false,
        "generation": 42,
        "applied": false,
        "detail": "restart required"
    }));
    let response = m12::post_json(
        &mut client,
        &host,
        &origin,
        &login.session_cookie,
        &login.csrf,
        "/api/access/apply",
        &body,
    )
    .await;
    assert_eq!(response.head.status, 200);
    let value: Value = serde_json::from_slice(&response.body).expect("restart outcome");
    assert_eq!(value["state"], "restart_required");

    server.shutdown().await;
}
