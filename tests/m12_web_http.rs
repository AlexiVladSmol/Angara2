//! M12.2 HTTP policy: Host/Origin, methods, CSRF, headers and limits.

mod common;

use std::net::SocketAddr;

use angara::web::{Role, WebConfig};
use common::m03;
use common::m12;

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
        extra,
    );
    let config = WebConfig::parse(&text).expect("config");
    let server = angara::web::WebServer::bind(config)
        .await
        .expect("web server");
    let address = server.address();
    (server, address, pki, writer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_http01_host_origin_methods_and_query() {
    let dir = common::TempDir::new("m12-http-policy");
    let (server, address, pki, _writer) = setup(&dir, "").await;
    let port = address.port();
    let mut client = m12::tls_client(address, &pki.ca).await;

    let wrong_host = m12::get(&mut client, &format!("evil:{port}"), "/login", &[]).await;
    assert_eq!(wrong_host.head.status, 400);

    let localhost = m12::get(&mut client, &format!("localhost:{port}"), "/login", &[]).await;
    assert_eq!(localhost.head.status, 200);

    let no_origin = m12::post(
        &mut client,
        &host(address),
        "/login",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        b"csrf=x",
    )
    .await;
    assert_eq!(no_origin.head.status, 403);

    let wrong_origin = m12::post(
        &mut client,
        &host(address),
        "/login",
        &[
            ("Origin", "https://evil.example"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        b"csrf=x",
    )
    .await;
    assert_eq!(wrong_origin.head.status, 403);

    let null_origin = m12::post(
        &mut client,
        &host(address),
        "/login",
        &[
            ("Origin", "null"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        b"csrf=x",
    )
    .await;
    assert_eq!(null_origin.head.status, 403);

    let options = m12::get(&mut client, &host(address), "/login", &[]).await;
    assert_eq!(options.head.status, 200);
    let options_request = format!("OPTIONS /login HTTP/1.1\r\nHost: {}\r\n\r\n", host(address));
    let mut options_client = m12::tls_client(address, &pki.ca).await;
    options_client
        .send(options_request.as_bytes())
        .await
        .expect("send OPTIONS");
    let options = options_client.read_response().await.expect("OPTIONS");
    assert_eq!(options.head.status, 405);
    assert_eq!(options.head.header("allow"), Some("GET, POST"));

    let put_request = format!("PUT / HTTP/1.1\r\nHost: {}\r\n\r\n", host(address));
    let mut put_client = m12::tls_client(address, &pki.ca).await;
    put_client
        .send(put_request.as_bytes())
        .await
        .expect("send PUT");
    let put = put_client.read_response().await.expect("PUT");
    assert_eq!(put.head.status, 405);
    assert_eq!(put.head.header("allow"), Some("GET, POST"));

    let unknown = m12::get(&mut client, &host(address), "/missing", &[]).await;
    assert_eq!(unknown.head.status, 404);

    let query = m12::get(&mut client, &host(address), "/api/snapshot?unknown=1", &[]).await;
    assert_eq!(query.head.status, 400);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_web_http02_limits_and_security_headers() {
    let dir = common::TempDir::new("m12-http-limits");
    let (server, address, pki, _writer) = setup(
        &dir,
        "[limits]\nmax_url_bytes = 256\nmax_header_bytes = 1024\nmax_body_bytes = 1024\n",
    )
    .await;
    let mut client = m12::tls_client(address, &pki.ca).await;
    let host = host(address);
    let origin = origin(address);

    let long_path = format!("/{}", "a".repeat(400));
    let too_long = m12::get(&mut client, &host, &long_path, &[]).await;
    assert_eq!(too_long.head.status, 414);

    let big_header = "x".repeat(2048);
    let large = m12::get(&mut client, &host, "/login", &[("X-Fill", &big_header)]).await;
    assert_eq!(large.head.status, 431);

    let body = vec![b'a'; 2048];
    let large = m12::post(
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
    assert_eq!(large.head.status, 413);

    let page = m12::get(&mut client, &host, "/login", &[]).await;
    assert_eq!(page.head.status, 200);
    assert_eq!(page.head.header("cache-control"), Some("no-store"));
    assert_eq!(page.head.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(page.head.header("x-frame-options"), Some("DENY"));
    assert_eq!(page.head.header("referrer-policy"), Some("same-origin"));
    assert_eq!(
        page.head.header("content-security-policy"),
        Some(
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'"
        )
    );
    assert_eq!(page.head.header("access-control-allow-origin"), None);
    assert!(!page.text().contains("traceback"));

    let page_text = page.text();
    let css_path = asset_path(&page_text, "/static/app.css?v=");
    let css_from_page = m12::get(&mut client, &host, &css_path, &[]).await;
    assert_eq!(css_from_page.head.status, 200, "page CSS URL {css_path}");

    let css = m12::get(&mut client, &host, "/static/app.css", &[]).await;
    assert_eq!(css.head.status, 200);
    assert_eq!(
        css.head.header("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    assert_eq!(
        css.head.header("content-type"),
        Some("text/css; charset=utf-8")
    );

    let version = "0123456789abcdef";
    let css = m12::get(
        &mut client,
        &host,
        &format!("/static/app.css?v={version}"),
        &[],
    )
    .await;
    assert_eq!(css.head.status, 200);
    assert_eq!(
        css.head.header("content-type"),
        Some("text/css; charset=utf-8")
    );
    let js = m12::get(
        &mut client,
        &host,
        &format!("/static/app.js?v={version}"),
        &[],
    )
    .await;
    assert_eq!(js.head.status, 200);
    assert_eq!(
        js.head.header("content-type"),
        Some("text/javascript; charset=utf-8")
    );
    let unknown = m12::get(&mut client, &host, "/static/app.js?other=1", &[]).await;
    assert_eq!(unknown.head.status, 400);
    let empty = m12::get(&mut client, &host, "/static/app.css?v=", &[]).await;
    assert_eq!(empty.head.status, 400);

    server.shutdown().await;
}
