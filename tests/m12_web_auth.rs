//! M12.2 web authentication, roles, sessions and TLS startup checks.

mod common;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use angara::web::{Role, WebConfig, WebServer, WebServerError};
use common::m03;
use common::m12;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn host(address: SocketAddr) -> String {
    format!("127.0.0.1:{}", address.port())
}

fn origin(address: SocketAddr) -> String {
    format!("https://127.0.0.1:{}", address.port())
}

async fn setup(
    dir: &common::TempDir,
    accounts: &[(&str, &str, Role)],
    extra: &str,
) -> (
    angara::web::WebServer,
    SocketAddr,
    m12::TestWriter,
    m12::TestPki,
) {
    let pki = m12::temp_pki(dir);
    let accounts_path = dir.path().join("accounts.toml");
    if !accounts.is_empty() {
        m12::create_accounts(&accounts_path, accounts);
    }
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
        &accounts_path,
        &dir.path().join("control.sock"),
        extra,
    );
    let (server, address, _) = m12::start_web(&text).await;
    (server, address, writer, pki)
}

fn cookie_header(name: &str, value: &str) -> String {
    format!("{name}={value}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_auth01_empty_store_and_proxy_user_are_rejected() {
    let dir = common::TempDir::new("m12-auth-empty");
    let (server, address, _writer, pki) = setup(&dir, &[], "").await;
    let host = host(address);
    let origin = origin(address);
    let mut client = m12::tls_client(address, &pki.ca).await;

    let page = m12::get(&mut client, &host, "/login", &[]).await;
    assert_eq!(page.head.status, 200);
    assert!(page.text().contains("Вход не настроен"));
    let cookie = m12::header_cookie(&page, "__Host-angara_login").expect("login cookie");
    let csrf = m12::hidden_csrf(&page.text()).expect("login csrf");
    let body = m12::form(&[
        ("csrf", &csrf),
        ("username", "proxy-user"),
        ("password", "whatever"),
    ]);
    let response = m12::post(
        &mut client,
        &host,
        "/login",
        &[
            ("Origin", &origin),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Cookie", &cookie_header("__Host-angara_login", &cookie)),
        ],
        &body,
    )
    .await;
    assert_eq!(response.head.status, 401);
    assert!(!response.text().contains("proxy-user"));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_auth02_login_roles_cookie_csrf_and_logout() {
    let dir = common::TempDir::new("m12-auth-login");
    let password = m12::account_password();
    let (server, address, _writer, pki) = setup(
        &dir,
        &[
            ("operator", password, Role::Admin),
            ("observer", password, Role::Observer),
        ],
        "",
    )
    .await;
    let host = host(address);
    let origin = origin(address);
    let mut client = m12::tls_client(address, &pki.ca).await;

    // Login CSRF without the cookie is rejected.
    let page = m12::get(&mut client, &host, "/login", &[]).await;
    let csrf = m12::hidden_csrf(&page.text()).expect("login csrf");
    let body = m12::form(&[
        ("csrf", &csrf),
        ("username", "operator"),
        ("password", password),
    ]);
    let response = m12::post(
        &mut client,
        &host,
        "/login",
        &[
            ("Origin", &origin),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        &body,
    )
    .await;
    assert_eq!(response.head.status, 403);

    let login = m12::login(&mut client, &host, &origin, "operator", password).await;
    assert!(!login.session_cookie.is_empty());
    assert!(!login.csrf.is_empty());
    let flags = &login.session_set_cookie;
    assert!(flags.starts_with("__Host-angara_session="));
    assert!(flags.contains("Secure"));
    assert!(flags.contains("HttpOnly"));
    assert!(flags.contains("SameSite=Strict"));
    assert!(flags.contains("Path=/"));
    assert!(!flags.contains("Domain="));

    let wrong = m12::login_failure(&mut client, &host, &origin, "operator", "wrong").await;
    assert_eq!(wrong, 401);
    let unknown = m12::login_failure(&mut client, &host, &origin, "proxy-user", password).await;
    assert_eq!(unknown, 401);
    assert_eq!(wrong, unknown);

    let session = cookie_header("__Host-angara_session", &login.session_cookie);
    let snapshot = m12::get(&mut client, &host, "/api/snapshot", &[("Cookie", &session)]).await;
    assert_eq!(snapshot.head.status, 200);
    let text = snapshot.text();
    assert!(text.contains("hidden-instance"));
    assert!(text.contains("hidden-parent"));

    let status = m12::get(&mut client, &host, "/api/status", &[("Cookie", &session)]).await;
    assert_eq!(status.head.status, 200);
    let status_value: Value = serde_json::from_slice(&status.body).expect("status JSON");
    assert_eq!(
        status_value.get("generation").and_then(Value::as_u64),
        Some(42)
    );

    // Observer projection removes hidden fields from JSON.
    let mut observer = m12::tls_client(address, &pki.ca).await;
    let observer_login = m12::login(&mut observer, &host, &origin, "observer", password).await;
    let observer_cookie = cookie_header("__Host-angara_session", &observer_login.session_cookie);
    let snapshot = m12::get(
        &mut observer,
        &host,
        "/api/snapshot",
        &[("Cookie", &observer_cookie)],
    )
    .await;
    assert_eq!(snapshot.head.status, 200);
    let value: Value = serde_json::from_slice(&snapshot.body).expect("snapshot JSON");
    assert!(value.get("instance_id").is_none());
    assert!(value.get("config_path").is_none());
    assert!(value.get("users_path").is_none());
    assert!(value.get("writable").is_none());
    let top_level: BTreeSet<&str> = value
        .as_object()
        .expect("snapshot object")
        .keys()
        .map(String::as_str)
        .collect();
    let expected: BTreeSet<&str> = [
        "api_version",
        "generation",
        "config_version",
        "users_version",
        "event_cursor",
        "status",
        "access",
        "routing",
        "counters",
        "user_count",
        "block_count",
        "connection_count",
        "limits",
    ]
    .into_iter()
    .collect();
    assert_eq!(top_level, expected);
    let status_keys: BTreeSet<&str> = value["status"]
        .as_object()
        .expect("status object")
        .keys()
        .map(String::as_str)
        .collect();
    let expected_status: BTreeSet<&str> = [
        "lifecycle",
        "generation",
        "config_version",
        "users_version",
        "live_generations",
        "uptime_ms",
        "worker_threads",
        "listeners",
        "egress",
        "max_client_connections",
        "max_connections",
        "client_active",
        "outbound_active",
        "tls_active",
        "connect_active",
        "auth_active",
        "dns_active",
        "pool_idle",
        "pool_leased",
        "reload_busy",
        "last_reload",
    ]
    .into_iter()
    .collect();
    assert_eq!(status_keys, expected_status);
    assert!(value["access"].get("source_allow").is_none());
    assert!(value["routing"].get("default_parent").is_none());
    let listener_keys: BTreeSet<&str> = value["status"]["listeners"][0]
        .as_object()
        .expect("listener object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        listener_keys,
        ["id", "transport"].into_iter().collect::<BTreeSet<_>>()
    );
    assert!(value["status"]["listeners"][0].get("bind").is_none());
    assert!(value["status"]["listeners"][0].get("auth").is_none());
    let egress_keys: BTreeSet<&str> = value["status"]["egress"][0]
        .as_object()
        .expect("egress object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        egress_keys,
        ["id", "mode"].into_iter().collect::<BTreeSet<_>>()
    );
    assert!(value["status"]["egress"][0].get("bind_ip").is_none());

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
    assert!(observer_status.get("listeners").is_some());
    assert!(observer_status["listeners"][0].get("bind").is_none());
    assert!(observer_status["egress"][0].get("bind_ip").is_none());

    let logout = m12::post(
        &mut client,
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
    let session_after = m12::get(&mut client, &host, "/api/session", &[("Cookie", &session)]).await;
    assert_eq!(session_after.head.status, 401);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_auth03_idle_timeout_and_account_reload_revoke() {
    let dir = common::TempDir::new("m12-auth-timeout");
    let password = m12::account_password();
    let (server, address, _writer, pki) = setup(
        &dir,
        &[("operator", password, Role::Admin)],
        "[limits]\nsession_idle_ms = 200\nsession_absolute_ms = 5000\n",
    )
    .await;
    let host = host(address);
    let origin = origin(address);
    let mut client = m12::tls_client(address, &pki.ca).await;
    let login = m12::login(&mut client, &host, &origin, "operator", password).await;
    let session = cookie_header("__Host-angara_session", &login.session_cookie);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let expired = m12::get(&mut client, &host, "/api/session", &[("Cookie", &session)]).await;
    assert_eq!(expired.head.status, 401);

    let login = m12::login(&mut client, &host, &origin, "operator", password).await;
    let session = cookie_header("__Host-angara_session", &login.session_cookie);
    let accounts_path = dir.path().join("accounts.toml");
    let salt = angara::auth::generate_salt().expect("salt");
    let hash = angara::auth::hash_password("replacement-password", &salt).expect("hash");
    let mut editor = angara::web::AccountEditor::open(&accounts_path).expect("editor");
    editor
        .set_password("operator", &hash)
        .expect("change password");
    server.reload_accounts_for_test().await;
    let revoked = m12::get(&mut client, &host, "/api/session", &[("Cookie", &session)]).await;
    assert_eq!(revoked.head.status, 401);

    let old = m12::login_failure(&mut client, &host, &origin, "operator", password).await;
    assert_eq!(old, 401);
    let login = m12::login(
        &mut client,
        &host,
        &origin,
        "operator",
        "replacement-password",
    )
    .await;
    assert!(!login.session_cookie.is_empty());
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_auth04_tls_san_expiry_and_plain_http() {
    let dir = common::TempDir::new("m12-auth-tls");
    let accounts_path = dir.path().join("accounts.toml");
    m12::create_accounts(
        &accounts_path,
        &[("operator", m12::account_password(), Role::Admin)],
    );
    let control = dir.path().join("control.sock");
    let bind = format!("127.0.0.1:{}", m03::free_port());

    // Missing TLS files fail closed before accepting connections.
    let missing = m12::TestPki {
        ca: dir.path().join("missing-ca.pem"),
        chain: dir.path().join("missing-chain.pem"),
        key: dir.path().join("missing-key.pem"),
    };
    let text = m12::config_text(&bind, &missing, &accounts_path, &control, "");
    let config = WebConfig::parse(&text).expect("config");
    let error = match WebServer::bind(config).await {
        Ok(server) => {
            server.shutdown().await;
            panic!("missing TLS files were accepted");
        }
        Err(error) => error,
    };
    assert!(matches!(error, WebServerError::Tls));

    // Missing localhost DNS SAN on a loopback bind fails closed.
    let no_localhost = m12::generate_pki(dir.path(), &["127.0.0.1"], &[], false, false);
    let text = m12::config_text(&bind, &no_localhost, &accounts_path, &control, "");
    let config = WebConfig::parse(&text).expect("config");
    let error = match WebServer::bind(config).await {
        Ok(server) => {
            server.shutdown().await;
            panic!("missing localhost SAN was accepted");
        }
        Err(error) => error,
    };
    assert!(matches!(error, WebServerError::Certificate(_)));

    // Wrong IP SAN.
    let wrong_ip = m12::generate_pki(dir.path(), &["127.0.0.2"], &["localhost"], false, false);
    let text = m12::config_text(&bind, &wrong_ip, &accounts_path, &control, "");
    let config = WebConfig::parse(&text).expect("config");
    let error = match WebServer::bind(config).await {
        Ok(server) => {
            server.shutdown().await;
            panic!("wrong IP SAN was accepted");
        }
        Err(error) => error,
    };
    assert!(matches!(error, WebServerError::Certificate(_)));

    // Expired certificate.
    let expired = m12::generate_pki(dir.path(), &["127.0.0.1"], &["localhost"], true, false);
    let text = m12::config_text(&bind, &expired, &accounts_path, &control, "");
    let config = WebConfig::parse(&text).expect("config");
    let error = match WebServer::bind(config).await {
        Ok(server) => {
            server.shutdown().await;
            panic!("expired certificate was accepted");
        }
        Err(error) => error,
    };
    assert!(matches!(error, WebServerError::Certificate(_)));

    // Correct certificate starts, plain HTTP does not speak HTTP on the port.
    let pki = m12::generate_pki(dir.path(), &["127.0.0.1"], &["localhost"], false, false);
    let text = m12::config_text(&bind, &pki, &accounts_path, &control, "");
    let _writer = m12::start_writer(&control, m12::snapshot_fixture(), m12::status_fixture()).await;
    let (server, address, _) = m12::start_web(&text).await;
    let mut plain = tokio::net::TcpStream::connect(address)
        .await
        .expect("plain TCP");
    plain
        .write_all(
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                address.port()
            )
            .as_bytes(),
        )
        .await
        .expect("plain write");
    let mut buffer = [0_u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(2), plain.read(&mut buffer))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    assert!(
        read == 0 || !buffer[..read].starts_with(b"HTTP/"),
        "plain HTTP received an HTTP response"
    );
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_auth06_login_rate_limit_and_session_limits() {
    let dir = common::TempDir::new("m12-auth-limits");
    let password = m12::account_password();
    let (server, address, _writer, pki) = setup(
        &dir,
        &[
            ("operator", password, Role::Admin),
            ("observer", password, Role::Observer),
            ("third", password, Role::Observer),
        ],
        "[limits]\nmax_sessions = 1\nmax_sessions_per_account = 1\nlogin_failures_per_minute = 2\nlogin_failures_service_per_minute = 100\n",
    )
    .await;
    let host = host(address);
    let origin = origin(address);
    let mut client = m12::tls_client(address, &pki.ca).await;

    assert_eq!(
        m12::login_failure(&mut client, &host, &origin, "operator", "wrong").await,
        401
    );
    assert_eq!(
        m12::login_failure(&mut client, &host, &origin, "operator", "wrong").await,
        401
    );
    let limited = m12::login_failure(&mut client, &host, &origin, "operator", "wrong").await;
    assert_eq!(limited, 429);

    // A different pair is still allowed.
    let mut observer = m12::tls_client(address, &pki.ca).await;
    let login = m12::login(&mut observer, &host, &origin, "observer", password).await;
    let observer_cookie = cookie_header("__Host-angara_session", &login.session_cookie);
    let first = m12::get(
        &mut observer,
        &host,
        "/api/session",
        &[("Cookie", &observer_cookie)],
    )
    .await;
    assert_eq!(first.head.status, 200);

    // The per-account cap evicts the oldest session of the same account.
    let login_two = m12::login(&mut observer, &host, &origin, "observer", password).await;
    let second_cookie = cookie_header("__Host-angara_session", &login_two.session_cookie);
    let evicted = m12::get(
        &mut observer,
        &host,
        "/api/session",
        &[("Cookie", &observer_cookie)],
    )
    .await;
    assert_eq!(evicted.head.status, 401);

    // Total cap: another account cannot create a second session.
    let mut admin = m12::tls_client(address, &pki.ca).await;
    let page = m12::get(&mut admin, &host, "/login", &[]).await;
    let csrf = m12::hidden_csrf(&page.text()).expect("csrf");
    let login_cookie = m12::header_cookie(&page, "__Host-angara_login").expect("cookie");
    let body = m12::form(&[
        ("csrf", &csrf),
        ("username", "third"),
        ("password", password),
    ]);
    let response = m12::post(
        &mut admin,
        &host,
        "/login",
        &[
            ("Origin", &origin),
            ("Content-Type", "application/x-www-form-urlencoded"),
            (
                "Cookie",
                &cookie_header("__Host-angara_login", &login_cookie),
            ),
        ],
        &body,
    )
    .await;
    assert_eq!(response.head.status, 503);
    let _ = second_cookie;

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_auth07_role_and_revoke_invalidate_sessions() {
    let dir = common::TempDir::new("m12-auth-revoke");
    let password = m12::account_password();
    let (server, address, _writer, pki) =
        setup(&dir, &[("operator", password, Role::Admin)], "").await;
    let host = host(address);
    let origin = origin(address);
    let mut client = m12::tls_client(address, &pki.ca).await;
    let login = m12::login(&mut client, &host, &origin, "operator", password).await;
    let session = cookie_header("__Host-angara_session", &login.session_cookie);

    let accounts = dir.path().join("accounts.toml");
    let mut editor = angara::web::AccountEditor::open(&accounts).expect("editor");
    editor
        .set_role("operator", Role::Observer)
        .expect("set role");
    server.reload_accounts_for_test().await;
    let revoked = m12::get(&mut client, &host, "/api/session", &[("Cookie", &session)]).await;
    assert_eq!(revoked.head.status, 401);
    let login = m12::login(&mut client, &host, &origin, "operator", password).await;
    let session = cookie_header("__Host-angara_session", &login.session_cookie);
    let session_json = m12::get(&mut client, &host, "/api/session", &[("Cookie", &session)]).await;
    assert_eq!(session_json.head.status, 200);
    assert!(session_json.text().contains("\"role\":\"observer\""));

    let mut editor = angara::web::AccountEditor::open(&accounts).expect("editor");
    editor.revoke("operator").expect("revoke");
    server.reload_accounts_for_test().await;
    let revoked = m12::get(&mut client, &host, "/api/session", &[("Cookie", &session)]).await;
    assert_eq!(revoked.head.status, 401);
    let login = m12::login_failure(&mut client, &host, &origin, "operator", password).await;
    assert_eq!(login, 401);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_auth05_config_rejects_wildcard_and_low_port() {
    let dir = common::TempDir::new("m12-auth-config");
    let pki = m12::temp_pki(&dir);
    let accounts = dir.path().join("accounts.toml");
    let control = dir.path().join("control.sock");
    for bind in [
        "0.0.0.0:7029",
        "[::]:7029",
        "127.0.0.1:80",
        "localhost:7029",
    ] {
        let text = m12::config_text(bind, &pki, &accounts, &control, "");
        assert!(WebConfig::parse(&text).is_err(), "bind {bind} was accepted");
    }
}
