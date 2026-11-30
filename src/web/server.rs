//! HTTPS web-panel server, login/session routes and the bounded writer view.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, LOCATION,
    ORIGIN, RETRY_AFTER, SET_COOKIE,
};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use hyper_util::rt::TokioTimer;
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::sync::{RwLock, Semaphore, broadcast, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;
use tokio_rustls::TlsAcceptor;

use crate::auth;
use crate::control_protocol::{ApiError, ErrorCode};
use crate::tls::prepare_listener;
use crate::web::accounts::{AccountSet, Role};
use crate::web::cert::{self, CertificateError};
use crate::web::config::WebConfig;
use crate::web::control::ControlClient;
use crate::web::hub::{EventHub, HubMessage};
use crate::web::session::{LoginTokens, SessionError, SessionInfo, SessionStore};

const SESSION_COOKIE: &str = "__Host-angara_session";
const LOGIN_COOKIE: &str = "__Host-angara_login";
const LOGIN_MAX_AGE: u64 = 5 * 60;
const LOGIN_TTL: Duration = Duration::from_secs(5 * 60);
const LOGIN_TOKEN_LIMIT: usize = 1024;
const WEB_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'";
const LOGIN_HTML: &str = r#"<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Angara · вход</title><link rel="stylesheet" href="/static/app.css"></head>
<body><main class="login"><h1>Angara</h1><p>Локальная панель управления</p>
<form method="post" action="/login"><input type="hidden" name="csrf" value="{csrf}">
<label>Логин <input name="username" autocomplete="username" required></label>
<label>Пароль <input type="password" name="password" autocomplete="current-password" required></label>
<button type="submit">Войти</button></form>{notice}</main></body></html>"#;
const CSS: &str = r#"html,body{margin:0;background:#10151b;color:#e6edf3;font:16px system-ui,sans-serif}
body{max-width:70rem;margin:0 auto;padding:1rem}header{display:flex;gap:1rem;align-items:center;flex-wrap:wrap;border-bottom:1px solid #33404d;padding-bottom:.8rem}
header nav{display:flex;gap:.7rem}header .who{margin-left:auto}main{padding-top:1rem}
label{display:block;margin:.8rem 0}input{display:block;width:100%;padding:.6rem;margin-top:.3rem;box-sizing:border-box}
button{padding:.6rem 1rem;margin-top:.6rem}.login{max-width:42rem;margin:8vh auto;border:1px solid #33404d;border-radius:.6rem;padding:1.5rem}
a{color:#8cc8ff}.notice,.stale{color:#ffcc80}.ok{color:#8ee6a8}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem}th,td{text-align:left;border-bottom:1px solid #26313c;padding:.4rem;vertical-align:top}
dt{font-weight:600;margin-top:.4rem}dd{margin:0 0 .4rem 1rem}ol#events{padding-left:1.2rem}
tbody tr.selected{background:#26313c}
"#;
const APP_JS: &str = r#"(() => {
  const screen = document.body.dataset.screen || "";
  const freshness = document.getElementById("freshness");
  const showStale = (text) => {
    if (!freshness) return;
    freshness.textContent = text;
    freshness.hidden = false;
  };
  const reloadSoon = () => {
    window.clearTimeout(window.__angaraReload);
    window.__angaraReload = window.setTimeout(() => window.location.reload(), 300);
  };
  const startFallback = () => {
    showStale("Данные устарели: поток событий закрыт, включено периодическое обновление.");
    if (window.__angaraFallback) return;
    window.__angaraFallback = window.setInterval(() => {
      if (document.visibilityState === "visible") window.location.reload();
    }, 12000);
  };
  const watchStream = (source) => {
    const reconnecting = "Данные устарели: соединение с событиями восстанавливается.";
    source.addEventListener("error", () => {
      if (source.readyState === EventSource.CLOSED) startFallback();
      else showStale(reconnecting);
    });
    source.addEventListener("open", () => {
      if (freshness && freshness.textContent === reconnecting) freshness.hidden = true;
    });
  };

  const initialCursor = document.body.dataset.cursor || "";
  const streamPath = initialCursor
    ? "/api/events?cursor=" + encodeURIComponent(initialCursor)
    : "/api/events";
  const list = document.getElementById("events");
  if (screen === "events" && list) {
    const source = new EventSource(streamPath);
    watchStream(source);
    const add = (text) => {
      const item = document.createElement("li");
      item.textContent = text;
      list.prepend(item);
      while (list.children.length > 200) list.lastElementChild.remove();
    };
    source.addEventListener("event", (event) => {
      try {
        const data = JSON.parse(event.data);
        const parts = [String(data.cursor), data.kind, data.at, "поколение " + data.generation];
        if (data.username) parts.push("пользователь " + data.username);
        if (data.detail) parts.push(data.detail);
        add(parts.join(" · "));
        list.dataset.cursor = String(data.cursor);
      } catch (_) {}
    });
    source.addEventListener("resync", (event) => {
      try {
        const data = JSON.parse(event.data);
        showStale("Данные устарели: " + data.reason + ". Экран перечитывает снимок.");
      } catch (_) {
        showStale("Данные устарели: требуется сверка.");
      }
      reloadSoon();
    });
  } else if (screen) {
    // Monitoring pages refresh their server-rendered snapshot/pages after a
    // writer event. While waiting for the refreshed data, show the stale mark.
    const source = new EventSource(streamPath);
    watchStream(source);
    source.addEventListener("event", () => {
      showStale("Данные устарели: получено событие, экран обновляется.");
      reloadSoon();
    });
    source.addEventListener("resync", () => {
      showStale("Данные устарели: требуется сверка, экран обновляется.");
      reloadSoon();
    });
  }

  const page = document.getElementById("connections-page");
  const pageOffset = page ? Number(page.dataset.offset || "0") : 0;
  const table = document.getElementById("connections");
  if (page || table) {
    const rows = table
      ? Array.from(table.querySelectorAll("tbody tr[data-connection-id]"))
      : [];
    const stored = window.sessionStorage.getItem("angara-connection");
    let selection = null;
    if (stored) {
      try {
        selection = JSON.parse(stored);
      } catch (_) {
        selection = stored;
      }
    }
    if (typeof selection === "string") {
      selection = { id: selection, offset: pageOffset };
    }
    const selectedId = selection && selection.id;
    const selectedOffset = selection ? Number(selection.offset) : NaN;
    const select = (id) => {
      selection = { id, offset: pageOffset };
      window.sessionStorage.setItem("angara-connection", JSON.stringify(selection));
      rows.forEach((row) => row.classList.toggle("selected", row.dataset.connectionId === id));
    };
    rows.forEach((row) => {
      row.tabIndex = 0;
      row.addEventListener("click", () => select(row.dataset.connectionId));
      row.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") select(row.dataset.connectionId);
      });
      if (row.dataset.connectionId === selectedId && selectedOffset === pageOffset) {
        row.classList.add("selected");
      }
    });
    const note = document.getElementById("connection-state");
    if (
      selectedId &&
      selectedOffset === pageOffset &&
      !rows.some((row) => row.dataset.connectionId === selectedId) &&
      note
    ) {
      note.textContent = "Выбранное соединение завершилось.";
      note.hidden = false;
    }
    const focusId = window.sessionStorage.getItem("angara-connection-focus");
    if (focusId) {
      window.sessionStorage.removeItem("angara-connection-focus");
      const focusedRow = rows.find((row) => row.dataset.connectionId === focusId);
      if (focusedRow) focusedRow.focus();
    }
  }

  if (screen === "connections") {
    const hasSelection = () => {
      const selection = window.getSelection();
      return selection && !selection.isCollapsed;
    };
    const saveFocus = () => {
      const active = document.activeElement;
      if (active && active.dataset && active.dataset.connectionId) {
        window.sessionStorage.setItem("angara-connection-focus", active.dataset.connectionId);
      }
    };
    const reloadNow = () => {
      if (hasSelection()) {
        window.__angaraPendingReload = true;
        showStale("Данные устарели: обновление отложено, пока выделен текст.");
        return;
      }
      saveFocus();
      window.__angaraPendingReload = false;
      window.location.reload();
    };
    window.setInterval(() => {
      if (document.visibilityState === "visible") reloadNow();
    }, 5000);
    document.addEventListener("selectionchange", () => {
      if (window.__angaraPendingReload && !hasSelection()) reloadNow();
    });
  }
})();
"#;

/// Safe web server startup error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebServerError {
    /// Config could not be used.
    Config,
    /// TLS files are invalid.
    Tls,
    /// The listener certificate does not match the bind address.
    Certificate(CertificateError),
    /// Bind failed.
    Bind,
    /// Accounts could not be loaded.
    Accounts,
}

impl WebServerError {
    /// Safe message.
    pub fn message(self) -> &'static str {
        match self {
            Self::Config => "web configuration is invalid",
            Self::Tls => "web TLS material is invalid",
            Self::Certificate(error) => error.message(),
            Self::Bind => "cannot bind the web listener",
            Self::Accounts => "cannot load web accounts",
        }
    }
}

impl std::fmt::Display for WebServerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for WebServerError {}

/// Running web panel.
pub struct WebServer {
    address: SocketAddr,
    state: Arc<WebState>,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
    upstream: JoinHandle<()>,
}

impl WebServer {
    /// Binds TLS and starts the accept loop.
    pub async fn bind(config: WebConfig) -> Result<Self, WebServerError> {
        config.validate().map_err(|_| WebServerError::Config)?;
        let address = config.bind_address().map_err(|_| WebServerError::Config)?;
        let accounts = AccountSet::load(&config.auth.accounts_file).map_err(|error| {
            eprintln!("angara-web: cannot load accounts: {}", error.message());
            WebServerError::Accounts
        })?;
        let (cert_path, key_path) = config.tls_paths();
        let tls = prepare_listener(cert_path, key_path).map_err(|error| {
            eprintln!("angara-web: TLS preparation failed: {error}");
            WebServerError::Tls
        })?;
        cert::validate_bind(tls.leaf_certificate().as_ref(), address.ip()).map_err(|error| {
            eprintln!("angara-web: {error}");
            WebServerError::Certificate(error)
        })?;
        let acceptor = TlsAcceptor::from(tls.server_config());
        let listener = TcpListener::bind(address).await.map_err(|error| {
            eprintln!("angara-web: cannot bind {}: {}", address, error.kind());
            WebServerError::Bind
        })?;
        let local = listener.local_addr().map_err(|_| WebServerError::Bind)?;
        if !local.ip().is_loopback() {
            eprintln!(
                "angara-web: warning: non-loopback bind {}; firewall access is the administrator's responsibility",
                local
            );
        }
        let state = Arc::new(WebState::new(config, accounts));
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(accept_loop(
            listener,
            acceptor,
            Arc::clone(&state),
            shutdown_rx,
        ));
        let upstream = tokio::spawn(crate::web::upstream::run(Arc::clone(&state)));
        spawn_account_reload(Arc::clone(&state));
        Ok(Self {
            address: local,
            state,
            shutdown,
            task,
            upstream,
        })
    }

    /// Bound address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Reloads accounts without waiting for SIGHUP (tests).
    #[doc(hidden)]
    pub async fn reload_accounts_for_test(&self) {
        self.state.reload_accounts().await;
    }

    /// Stops accepting and aborts connection tasks owned by the server.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        self.upstream.abort();
        let _ = (&mut self.task).await;
        let _ = (&mut self.upstream).await;
    }
}

impl Drop for WebServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
        self.upstream.abort();
    }
}

pub(crate) struct WebState {
    config: WebConfig,
    accounts: RwLock<Option<AccountSet>>,
    sessions: SessionStore,
    login_tokens: LoginTokens,
    control: ControlClient,
    hub: Arc<EventHub>,
    snapshot_fetch: tokio::sync::Mutex<()>,
    verify_permits: Arc<Semaphore>,
    sse_permits: Arc<Semaphore>,
    limiter: Mutex<LoginLimiter>,
}

impl WebState {
    fn new(config: WebConfig, accounts: AccountSet) -> Self {
        let limits = &config.limits;
        let control = ControlClient::new(config.control.socket.clone(), 4);
        Self {
            sessions: SessionStore::new(
                limits.max_sessions,
                limits.max_sessions_per_account,
                Duration::from_millis(limits.session_idle_ms),
                Duration::from_millis(limits.session_absolute_ms),
            ),
            login_tokens: LoginTokens::new(LOGIN_TTL, LOGIN_TOKEN_LIMIT),
            hub: Arc::new(EventHub::new(limits.sse_ring)),
            snapshot_fetch: tokio::sync::Mutex::new(()),
            verify_permits: Arc::new(Semaphore::new(config.auth.max_verifying)),
            sse_permits: Arc::new(Semaphore::new(limits.max_sse)),
            limiter: Mutex::new(LoginLimiter::new(
                limits.login_failures_per_minute,
                limits.login_failures_service_per_minute,
            )),
            control,
            config,
            accounts: RwLock::new(Some(accounts)),
        }
    }

    pub(crate) fn hub(&self) -> &Arc<EventHub> {
        &self.hub
    }

    pub(crate) fn control(&self) -> &ControlClient {
        &self.control
    }

    pub(crate) async fn refresh_snapshot(&self) -> Result<Value, ApiError> {
        let _guard = self.snapshot_fetch.lock().await;
        if let Some((value, false)) = self.hub.snapshot() {
            return Ok(value);
        }
        let value = self.control.snapshot().await?;
        self.hub.install_snapshot(value.clone());
        Ok(value)
    }

    pub(crate) async fn snapshot_value(&self) -> Result<Value, ApiError> {
        if let Some((value, false)) = self.hub.snapshot() {
            return Ok(value);
        }
        match self.refresh_snapshot().await {
            Ok(value) => Ok(value),
            Err(error) => {
                if let Some((value, _)) = self.hub.snapshot() {
                    self.hub.mark_stale();
                    Ok(value)
                } else {
                    Err(error)
                }
            }
        }
    }

    async fn reload_accounts(&self) {
        match AccountSet::load(&self.config.auth.accounts_file) {
            Ok(accounts) => {
                let old = self.accounts.read().await.clone();
                let revoked = old
                    .as_ref()
                    .map(|old| accounts.requires_revoke(old))
                    .unwrap_or_default();
                for username in &revoked {
                    self.sessions.revoke_account(username);
                }
                *self.accounts.write().await = Some(accounts);
                if revoked.is_empty() {
                    eprintln!("angara-web: accounts reloaded");
                } else {
                    eprintln!(
                        "angara-web: accounts reloaded; sessions revoked for {} account(s)",
                        revoked.len()
                    );
                }
            }
            Err(error) => {
                *self.accounts.write().await = None;
                self.sessions.revoke_all();
                eprintln!(
                    "angara-web: accounts reload failed: {}; logins are closed",
                    error.message()
                );
            }
        }
    }

    async fn accounts(&self) -> Option<AccountSet> {
        self.accounts.read().await.clone()
    }

    async fn verify(
        &self,
        username: String,
        password: zeroize::Zeroizing<String>,
    ) -> Result<Option<Role>, VerifyOutcome> {
        let accounts = self.accounts().await.ok_or(VerifyOutcome::Unavailable)?;
        let Ok(permit) = Arc::clone(&self.verify_permits).try_acquire_owned() else {
            return Err(VerifyOutcome::Busy);
        };
        let result = tokio::task::spawn_blocking(move || {
            accounts.authenticate(&username, password.as_str())
        })
        .await
        .map_err(|_| VerifyOutcome::Unavailable)?;
        drop(permit);
        result.map_err(|_| VerifyOutcome::Unavailable)
    }

    fn login_allowed(&self, username: &str, client: IpAddr) -> bool {
        self.limiter
            .lock()
            .map(|mut limiter| limiter.allowed(username, client))
            .unwrap_or(false)
    }

    fn record_login_failure(&self, username: &str, client: IpAddr) {
        if let Ok(mut limiter) = self.limiter.lock() {
            limiter.record(username, client);
        }
    }

    fn clear_login_failures(&self, username: &str, client: IpAddr) {
        if let Ok(mut limiter) = self.limiter.lock() {
            limiter.clear(username, client);
        }
    }

    fn session_max_age(&self) -> u64 {
        (self.config.limits.session_absolute_ms / 1000).clamp(1, 24 * 60 * 60)
    }
}

enum VerifyOutcome {
    Busy,
    Unavailable,
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<WebState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(state.config.limits.max_connections));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let state = Arc::clone(&state);
                tasks.spawn(async move {
                    let _permit = permit;
                    let handshake_timeout =
                        Duration::from_millis(state.config.limits.header_timeout_ms);
                    let Ok(Ok(tls)) = tokio::time::timeout(
                        handshake_timeout,
                        acceptor.accept(stream),
                    ).await else {
                        return;
                    };
                    let peer_ip = peer.ip();
                    let service_state = Arc::clone(&state);
                    let mut builder = http1::Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .max_buf_size(state.config.limits.max_header_bytes.max(8192))
                        .header_read_timeout(handshake_timeout);
                    let _ = builder
                        .serve_connection(
                            TokioIo::new(tls),
                            service_fn(move |request| {
                                serve_request(
                                    request,
                                    Arc::clone(&service_state),
                                    peer_ip,
                                )
                            }),
                        )
                        .await;
                });
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn serve_request(
    request: Request<Incoming>,
    state: Arc<WebState>,
    peer: IpAddr,
) -> Result<Response<WebBody>, Infallible> {
    let timeout = Duration::from_millis(state.config.limits.request_timeout_ms);
    match tokio::time::timeout(timeout, handle_request(request, state, peer)).await {
        Ok(response) => Ok(response),
        Err(_) => Ok(plain_with_retry(
            StatusCode::SERVICE_UNAVAILABLE,
            "request timed out",
            5,
        )),
    }
}

async fn handle_request(
    request: Request<Incoming>,
    state: Arc<WebState>,
    peer: IpAddr,
) -> Response<WebBody> {
    if request.uri().to_string().len() > state.config.limits.max_url_bytes {
        return plain(StatusCode::URI_TOO_LONG, "request URI is too long");
    }
    if header_bytes(&request) > state.config.limits.max_header_bytes {
        return plain(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers are too large",
        );
    }
    if !host_allowed(&request, &state.config) {
        return plain(StatusCode::BAD_REQUEST, "invalid Host");
    }
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    if method != Method::GET && method != Method::POST {
        return method_not_allowed();
    }
    if method == Method::POST && !origin_allowed(&request, &state.config) {
        return plain(StatusCode::FORBIDDEN, "invalid Origin");
    }
    if !query_allowed(&request, &path) {
        return plain(StatusCode::BAD_REQUEST, "unsupported query parameters");
    }
    match (method, path.as_str()) {
        (Method::GET, "/login") => login_page(&state, &request, false).await,
        (Method::POST, "/login") => login(&state, request, peer).await,
        (Method::POST, "/logout") => logout(&state, request).await,
        (Method::GET, "/") => {
            if session(state.as_ref(), &request).is_some() {
                redirect("/overview")
            } else {
                redirect("/login")
            }
        }
        (Method::GET, "/overview") => overview(&state, request).await,
        (Method::GET, "/routes") => routes_page(&state, &request).await,
        (Method::GET, "/connections") => connections_page(&state, &request).await,
        (Method::GET, "/events") => events_page(&state, &request),
        (Method::GET, "/api/session") => session_json(&state, &request),
        (Method::GET, "/api/snapshot") => snapshot_json(&state, &request).await,
        (Method::GET, "/api/status") => status_json(&state, &request).await,
        (Method::GET, "/api/connections") => connections_json(&state, &request).await,
        (Method::GET, "/api/events") => events(Arc::clone(&state), &request),
        (Method::GET, "/static/app.css") => static_css(),
        (Method::GET, "/static/app.js") => static_js(),
        (Method::GET, "/favicon.ico") => empty(StatusCode::NO_CONTENT),
        (Method::GET | Method::POST, _) => plain(StatusCode::NOT_FOUND, "not found"),
        _ => method_not_allowed(),
    }
}

fn header_bytes(request: &Request<Incoming>) -> usize {
    request
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
        .sum()
}

fn host_allowed(request: &Request<Incoming>, config: &WebConfig) -> bool {
    let mut values = request.headers().get_all(HOST).iter();
    let Some(host) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(host) = host.to_str() else {
        return false;
    };
    config
        .hosts()
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(host))
}

fn origin_allowed(request: &Request<Incoming>, config: &WebConfig) -> bool {
    let mut values = request.headers().get_all(ORIGIN).iter();
    let Some(origin) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    config
        .origins()
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(origin))
}

fn query_allowed(request: &Request<Incoming>, path: &str) -> bool {
    let Some(query) = request.uri().query() else {
        return true;
    };
    if query.is_empty() {
        return true;
    }
    let allowed: &[&str] = match path {
        "/api/events" | "/events" => &["cursor"],
        "/api/connections" | "/connections" => &["offset", "limit"],
        _ => return false,
    };
    let mut seen = Vec::new();
    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        let key = parts.next().unwrap_or_default();
        let value = parts.next().unwrap_or_default();
        if !allowed.contains(&key) || seen.contains(&key) || value.is_empty() {
            return false;
        }
        match key {
            "cursor" | "offset" | "limit" if value.parse::<u64>().is_err() => return false,
            _ => {}
        }
        seen.push(key);
    }
    true
}

fn method_not_allowed() -> Response<WebBody> {
    let mut response = plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static("GET, POST"));
    response
}

fn session(state: &WebState, request: &Request<Incoming>) -> Option<(String, SessionInfo)> {
    let id = cookie_value(request.headers(), SESSION_COOKIE)?;
    let info = state.sessions.lookup(&id)?;
    Some((id, info))
}

fn session_json(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return plain(StatusCode::UNAUTHORIZED, "authentication required");
    };
    json_response(json!({
        "username": info.username,
        "role": info.role.as_str(),
        "csrf": info.csrf,
    }))
}

async fn snapshot_json(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return plain(StatusCode::UNAUTHORIZED, "authentication required");
    };
    match state.snapshot_value().await {
        Ok(value) => {
            let stale = state.hub().status().stale;
            let mut response = json_response(project_snapshot(value, info.role));
            if stale {
                response
                    .headers_mut()
                    .insert("x-angara-stale", HeaderValue::from_static("1"));
            }
            response
        }
        Err(error) => api_error_response(&error, info.role),
    }
}

async fn status_json(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return plain(StatusCode::UNAUTHORIZED, "authentication required");
    };
    match state.snapshot_value().await {
        Ok(snapshot) => {
            let status = snapshot.get("status").cloned().unwrap_or_else(|| json!({}));
            let stale = state.hub().status().stale;
            let mut response = json_response(project_status(status, info.role));
            if stale {
                response
                    .headers_mut()
                    .insert("x-angara-stale", HeaderValue::from_static("1"));
            }
            response
        }
        Err(error) => api_error_response(&error, info.role),
    }
}

fn page_query(request: &Request<Incoming>) -> Result<(usize, usize), ()> {
    let mut offset = 0_usize;
    let mut limit = 50_usize;
    if let Some(raw) = request.uri().query() {
        for pair in raw.split('&') {
            let mut parts = pair.splitn(2, '=');
            let key = parts.next().unwrap_or_default();
            let value = parts.next().unwrap_or_default();
            match key {
                "offset" => offset = value.parse().map_err(|_| ())?,
                "limit" => limit = value.parse().map_err(|_| ())?,
                _ => return Err(()),
            }
        }
    }
    if !(1..=100).contains(&limit) {
        return Err(());
    }
    Ok((offset, limit))
}

async fn connection_data(state: &WebState, offset: usize, limit: usize) -> Result<Value, ApiError> {
    state
        .control
        .request("connections", json!({"offset": offset, "limit": limit}))
        .await
}

async fn connections_json(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return plain(StatusCode::UNAUTHORIZED, "authentication required");
    };
    let (offset, limit) = match page_query(request) {
        Ok(query) => query,
        Err(()) => return plain(StatusCode::BAD_REQUEST, "invalid page query"),
    };
    match connection_data(state, offset, limit).await {
        Ok(value) => json_response(value),
        Err(error) => api_error_response(&error, info.role),
    }
}

async fn overview(state: &WebState, request: Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, &request) else {
        return redirect("/login");
    };
    let mut body = String::from("<h1>Обзор и ресурсы</h1>");
    match state.snapshot_value().await {
        Ok(snapshot) => {
            let hub = state.hub().status();
            let snapshot = project_snapshot(snapshot, info.role);
            let status = snapshot.get("status").unwrap_or(&Value::Null);
            let generation = snapshot
                .get("generation")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cursor = snapshot
                .get("event_cursor")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            body.push_str(&format!(
                "<p class=\"state {}\">{}</p>",
                if hub.stale { "stale" } else { "ok" },
                if hub.stale {
                    "Данные устарели: ожидается снимок writer-а."
                } else {
                    "Данные свежие."
                }
            ));
            body.push_str(&format!(
                "<dl><dt>Поколение</dt><dd>{generation}</dd>\
                 <dt>Событие</dt><dd>{cursor}</dd>\
                 <dt>Writer</dt><dd>{}</dd>",
                if hub.connected {
                    "подключён"
                } else {
                    "недоступен"
                }
            ));
            if let Some(instance) = snapshot.get("instance_id").and_then(Value::as_str) {
                body.push_str(&format!(
                    "<dt>Instance</dt><dd>{}</dd>",
                    escape_html(instance)
                ));
            }
            if let Some(error) = hub.last_error {
                body.push_str(&format!("<dt>Ошибка</dt><dd>{}</dd>", escape_html(error)));
            }
            if let Some(age) = hub.last_event_age_ms {
                body.push_str(&format!("<dt>Последнее событие</dt><dd>{age} ms</dd>"));
            }
            body.push_str("</dl>");
            body.push_str("<h2>Счётчики</h2>");
            body.push_str(&render_value_table(
                snapshot.get("counters").unwrap_or(&Value::Null),
            ));
            body.push_str("<h2>Лимиты</h2>");
            body.push_str(&render_value_table(
                snapshot.get("limits").unwrap_or(&Value::Null),
            ));
            body.push_str("<h2>Ресурсы</h2>");
            body.push_str(&render_value_table(status));
        }
        Err(error) => {
            body.push_str(&format!(
                "<p class=\"state stale\">Writer недоступен: {}</p>",
                escape_html(error.message.as_str())
            ));
        }
    }
    html_response(
        StatusCode::OK,
        page_shell("Обзор", &info, &body, "overview", state.hub().latest()),
    )
}

async fn routes_page(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return redirect("/login");
    };
    let mut body = String::from("<h1>Входы и маршруты</h1>");
    match state.snapshot_value().await {
        Ok(snapshot) => {
            let snapshot = project_snapshot(snapshot, info.role);
            let status = snapshot.get("status").unwrap_or(&Value::Null);
            body.push_str("<h2>Входы</h2>");
            if let Some(listeners) = status.get("listeners").and_then(Value::as_array) {
                body.push_str("<table><thead><tr><th>ID</th><th>Транспорт</th><th>Bind</th></tr></thead><tbody>");
                for listener in listeners {
                    body.push_str("<tr><td>");
                    body.push_str(&escape_html(
                        listener.get("id").and_then(Value::as_str).unwrap_or(""),
                    ));
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(
                        listener
                            .get("transport")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    ));
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(
                        listener.get("bind").and_then(Value::as_str).unwrap_or("—"),
                    ));
                    body.push_str("</td></tr>");
                }
                body.push_str("</tbody></table>");
            } else {
                body.push_str("<p>Нет данных о входах.</p>");
            }
            body.push_str("<h2>Egress</h2>");
            if let Some(egress) = status.get("egress").and_then(Value::as_array) {
                body.push_str("<table><thead><tr><th>ID</th><th>Режим</th><th>Bind IP</th></tr></thead><tbody>");
                for entry in egress {
                    body.push_str("<tr><td>");
                    body.push_str(&escape_html(
                        entry.get("id").and_then(Value::as_str).unwrap_or(""),
                    ));
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(
                        entry.get("mode").and_then(Value::as_str).unwrap_or(""),
                    ));
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(
                        entry.get("bind_ip").and_then(Value::as_str).unwrap_or("—"),
                    ));
                    body.push_str("</td></tr>");
                }
                body.push_str("</tbody></table>");
            } else {
                body.push_str("<p>Нет данных об egress.</p>");
            }
            body.push_str("<h2>Маршрутизация</h2>");
            body.push_str(&render_value_table(
                snapshot.get("routing").unwrap_or(&Value::Null),
            ));
        }
        Err(error) => {
            body.push_str(&format!(
                "<p class=\"state stale\">Writer недоступен: {}</p>",
                escape_html(error.message.as_str())
            ));
        }
    }
    html_response(
        StatusCode::OK,
        page_shell(
            "Входы и маршруты",
            &info,
            &body,
            "routes",
            state.hub().latest(),
        ),
    )
}

async fn connections_page(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return redirect("/login");
    };
    let (offset, limit) = match page_query(request) {
        Ok(query) => query,
        Err(()) => return plain(StatusCode::BAD_REQUEST, "invalid page query"),
    };
    let mut body = format!(
        "<h1>Соединения</h1><p id=\"connections-page\" data-offset=\"{offset}\" hidden></p><p id=\"connection-state\" class=\"stale\" hidden></p>"
    );
    match connection_data(state, offset, limit).await {
        Ok(value) => {
            let total = value.get("total").and_then(Value::as_u64).unwrap_or(0);
            let rows = value
                .get("connections")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            body.push_str(&format!(
                "<p>Показано {offset}–{} из {total}. Закрытие соединения в API v1 отсутствует.</p>",
                offset.saturating_add(rows.len())
            ));
            if rows.is_empty() {
                body.push_str("<p>Нет активных соединений.</p>");
            } else {
                body.push_str("<table id=\"connections\"><thead><tr><th>ID</th><th>Вход</th><th>Транспорт</th><th>Состояние</th><th>Длительность</th><th>Запросы</th></tr></thead><tbody>");
                for row in rows {
                    let id = value_text(row.get("id").unwrap_or(&Value::Null));
                    body.push_str(&format!("<tr data-connection-id=\"{}\">", escape_html(&id)));
                    for field in [
                        "id",
                        "listener",
                        "transport",
                        "state",
                        "duration_ms",
                        "requests",
                    ] {
                        body.push_str("<td>");
                        body.push_str(&escape_html(&value_text(
                            row.get(field).unwrap_or(&Value::Null),
                        )));
                        body.push_str("</td>");
                    }
                    body.push_str("</tr>");
                }
                body.push_str("</tbody></table>");
                let next = offset.saturating_add(limit);
                if next < total as usize {
                    body.push_str(&format!(
                        "<p><a href=\"/connections?offset={next}&limit={limit}\">Следующая страница</a></p>"
                    ));
                }
            }
        }
        Err(error) => {
            body.push_str(&format!(
                "<p class=\"state stale\">Writer недоступен: {}</p>",
                escape_html(error.message.as_str())
            ));
        }
    }
    html_response(
        StatusCode::OK,
        page_shell(
            "Соединения",
            &info,
            &body,
            "connections",
            state.hub().latest(),
        ),
    )
}

fn events_page(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return redirect("/login");
    };
    let cursor = sse_cursor(request).unwrap_or_else(|| {
        state
            .hub()
            .replay_cursor(state.config.limits.sse_queue.saturating_sub(1))
    });
    let body = format!(
        "<h1>События</h1><p>Лента ограничена; при разрыве или устаревшем курсоре панель запросит снимок.</p>\
         <ol id=\"events\" data-cursor=\"{cursor}\"></ol>"
    );
    html_response(
        StatusCode::OK,
        page_shell("События", &info, &body, "events", cursor),
    )
}

async fn login_page(
    state: &WebState,
    request: &Request<Incoming>,
    unavailable: bool,
) -> Response<WebBody> {
    if session(state, request).is_some() {
        return redirect("/overview");
    }
    let notice = if unavailable {
        Some("Вход временно недоступен.".to_owned())
    } else {
        match state.accounts().await {
            None => Some("Вход временно недоступен.".to_owned()),
            Some(accounts) if accounts.is_empty() => {
                Some("Вход не настроен: создайте web-учётку локальной командой.".to_owned())
            }
            Some(_) => None,
        }
    };
    let Ok(token) = state.login_tokens.issue() else {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "login is temporarily unavailable",
        );
    };
    let html = LOGIN_HTML.replace("{csrf}", &escape_html(&token)).replace(
        "{notice}",
        &notice
            .map(|notice| format!("<p class=\"notice\">{}</p>", escape_html(&notice)))
            .unwrap_or_default(),
    );
    let mut response = html_response(StatusCode::OK, html);
    set_cookie(&mut response, LOGIN_COOKIE, &token, LOGIN_MAX_AGE);
    response
}

async fn login(state: &WebState, request: Request<Incoming>, peer: IpAddr) -> Response<WebBody> {
    let is_form = form_content_type(&request);
    let login_cookie = cookie_value(request.headers(), LOGIN_COOKIE);
    let body = match read_body(request, state.config.limits.max_body_bytes).await {
        Ok(body) => body,
        Err(BodyError::TooLarge) => {
            return plain(StatusCode::PAYLOAD_TOO_LARGE, "request body is too large");
        }
        Err(BodyError::Invalid) => return plain(StatusCode::BAD_REQUEST, "invalid request"),
    };
    if !is_form {
        return plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, "expected a form body");
    }
    let form = parse_form(&body);
    let csrf = form.get("csrf").cloned().unwrap_or_default();
    let cookie_matches = login_cookie
        .as_deref()
        .is_some_and(|cookie| tokens_equal(cookie, &csrf));
    if !cookie_matches || !state.login_tokens.consume(&csrf) {
        return plain(StatusCode::FORBIDDEN, "invalid login CSRF token");
    }
    let username = form.get("username").cloned().unwrap_or_default();
    let password = zeroize::Zeroizing::new(form.get("password").cloned().unwrap_or_default());
    let password_valid = auth::prepare_password(password.as_str()).is_ok();
    let check_password = if password_valid {
        password
    } else {
        zeroize::Zeroizing::new("invalid-password".to_owned())
    };
    let limiter_key = limiter_key(&username);
    if !state.login_allowed(&limiter_key, peer) {
        return plain_with_retry(StatusCode::TOO_MANY_REQUESTS, "too many login attempts", 60);
    }
    let role = match state.verify(username.clone(), check_password).await {
        Ok(Some(role)) if password_valid => role,
        Ok(Some(_)) | Ok(None) => {
            state.record_login_failure(&limiter_key, peer);
            return plain(StatusCode::UNAUTHORIZED, "invalid credentials");
        }
        Err(VerifyOutcome::Busy) => {
            return plain_with_retry(
                StatusCode::TOO_MANY_REQUESTS,
                "login temporarily unavailable",
                1,
            );
        }
        Err(VerifyOutcome::Unavailable) => {
            return plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "login temporarily unavailable",
            );
        }
    };
    state.clear_login_failures(&limiter_key, peer);
    let token = match state.sessions.create(&username, role) {
        Ok(token) => token,
        Err(SessionError::Busy) => {
            return plain(StatusCode::SERVICE_UNAVAILABLE, "session limit reached");
        }
        Err(_) => return plain(StatusCode::INTERNAL_SERVER_ERROR, "cannot create session"),
    };
    eprintln!(
        "angara-web: class=login result=ok user={} role={}",
        safe_log_value(&username),
        role.as_str()
    );
    let mut response = redirect("/overview");
    set_cookie(
        &mut response,
        SESSION_COOKIE,
        &token.session_id,
        state.session_max_age(),
    );
    set_cookie(&mut response, LOGIN_COOKIE, "", 0);
    response
}

async fn logout(state: &WebState, request: Request<Incoming>) -> Response<WebBody> {
    let Some((id, info)) = session(state, &request) else {
        return plain(StatusCode::UNAUTHORIZED, "authentication required");
    };
    let header_token = request
        .headers()
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let is_form = form_content_type(&request);
    let body = match read_body(request, state.config.limits.max_body_bytes).await {
        Ok(body) => body,
        Err(BodyError::TooLarge) => {
            return plain(StatusCode::PAYLOAD_TOO_LARGE, "request body is too large");
        }
        Err(BodyError::Invalid) => return plain(StatusCode::BAD_REQUEST, "invalid request"),
    };
    if !body.is_empty() && !is_form {
        return plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, "expected a form body");
    }
    let form = if body.is_empty() {
        HashMap::new()
    } else {
        parse_form(&body)
    };
    let token = header_token
        .as_deref()
        .or_else(|| form.get("csrf").map(String::as_str))
        .unwrap_or_default();
    if !tokens_equal(token, &info.csrf) {
        return plain(StatusCode::FORBIDDEN, "invalid CSRF token");
    }
    state.sessions.revoke(&id);
    eprintln!(
        "angara-web: class=logout result=ok user={}",
        safe_log_value(&info.username)
    );
    let mut response = redirect("/login");
    set_cookie(&mut response, SESSION_COOKIE, "", 0);
    response
}

fn events(state: Arc<WebState>, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((id, info)) = session(state.as_ref(), request) else {
        return plain(StatusCode::UNAUTHORIZED, "authentication required");
    };
    let cursor = match requested_cursor(request) {
        Ok(Some(cursor)) => cursor,
        Ok(None) => state
            .hub()
            .replay_cursor(state.config.limits.sse_queue.saturating_sub(1)),
        Err(()) => return plain(StatusCode::BAD_REQUEST, "invalid event cursor"),
    };
    let Ok(permit) = Arc::clone(&state.sse_permits).try_acquire_owned() else {
        return plain_with_retry(StatusCode::TOO_MANY_REQUESTS, "SSE limit reached", 5);
    };
    if !state.sessions.begin_sse(&id) {
        return plain_with_retry(StatusCode::TOO_MANY_REQUESTS, "SSE already open", 5);
    }
    let mut receiver = state.hub().subscribe();
    let mut last = cursor;
    let (mut catch_up, mut resync_reason) = match state.hub().events_since(cursor) {
        Ok(events) => (events, None),
        Err(latest) => {
            last = latest;
            (Vec::new(), Some("cursor_too_old"))
        }
    };
    // The queue also carries the retry frame. If the catch-up cannot fit,
    // resync immediately instead of closing the stream after a few events.
    if catch_up.len() >= state.config.limits.sse_queue {
        last = catch_up
            .last()
            .map(|event| event.cursor)
            .unwrap_or_else(|| state.hub().latest());
        catch_up.clear();
        resync_reason = Some("queue_overflow");
    }
    let (sender, response_receiver) = mpsc::channel(state.config.limits.sse_queue);
    let body = SseBody {
        receiver: response_receiver,
        state: Arc::clone(&state),
        session_id: id.clone(),
    };
    let heartbeat = state.config.limits.sse_heartbeat_ms;
    let task_state = Arc::clone(&state);
    let role = info.role;
    tokio::spawn(async move {
        let _permit = permit;
        if sender
            .try_send(Bytes::from_static(b"retry: 3000\n\n"))
            .is_err()
        {
            return;
        }
        if let Some(reason) = resync_reason {
            let _ = sender.try_send(Bytes::from(sse_resync(last, reason)));
        }
        for event in catch_up {
            last = event.cursor;
            let data = sse_event(event, role);
            if sender.try_send(Bytes::from(data)).is_err() {
                return;
            }
        }
        let mut heartbeat = tokio::time::interval(Duration::from_millis(heartbeat));
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        // Skip Tokio's immediate first tick so a queued retry/catch-up frame
        // has a chance to be consumed before a keepalive is enqueued.
        heartbeat.reset();
        let mut validity = tokio::time::interval(Duration::from_secs(1));
        validity.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = heartbeat.tick() => {
                    if sender
                        .try_send(Bytes::from_static(b": keepalive\n\n"))
                        .is_err()
                    {
                        break;
                    }
                }
                _ = validity.tick() => {
                    if !task_state.sessions.is_valid(&id) {
                        break;
                    }
                }
                message = receiver.recv() => match message {
                    Ok(HubMessage::Event(event)) => {
                        if event.cursor <= last {
                            continue;
                        }
                        last = event.cursor;
                        let data = sse_event(event, role);
                        if sender.try_send(Bytes::from(data)).is_err() {
                            break;
                        }
                    }
                    Ok(HubMessage::Resync { cursor, reason }) => {
                        last = cursor;
                        if sender
                            .try_send(Bytes::from(sse_resync(cursor, reason)))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = sender
                            .try_send(Bytes::from(sse_resync(last, "queue_overflow")));
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                },
            }
        }
    });
    let mut response = Response::new(body.boxed());
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    apply_security_headers(headers);
    response
}

fn requested_cursor(request: &Request<Incoming>) -> Result<Option<u64>, ()> {
    if let Some(value) = request.headers().get("last-event-id") {
        let value = value.to_str().map_err(|_| ())?;
        return value.parse::<u64>().map(Some).map_err(|_| ());
    }
    if let Some(query) = request.uri().query() {
        for pair in query.split('&') {
            let mut parts = pair.splitn(2, '=');
            if parts.next() == Some("cursor") {
                return parts
                    .next()
                    .unwrap_or_default()
                    .parse::<u64>()
                    .map(Some)
                    .map_err(|_| ());
            }
        }
    }
    Ok(None)
}

fn sse_cursor(request: &Request<Incoming>) -> Option<u64> {
    requested_cursor(request).ok().flatten()
}

fn sse_event(event: crate::control_protocol::Event, role: Role) -> String {
    let value = event_value(event, role);
    format!(
        "id: {}\nevent: event\ndata: {}\n\n",
        value.get("cursor").and_then(Value::as_u64).unwrap_or(0),
        serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_owned())
    )
}

fn sse_resync(cursor: u64, reason: &'static str) -> String {
    format!(
        "event: resync\ndata: {}\n\n",
        serde_json::to_string(&json!({"reason": reason, "cursor": cursor}))
            .unwrap_or_else(|_| "{}".to_owned())
    )
}

fn event_value(event: crate::control_protocol::Event, role: Role) -> Value {
    let raw = serde_json::to_value(event).unwrap_or(Value::Null);
    if role == Role::Admin {
        return raw;
    }
    allow_fields(&raw, &["cursor", "kind", "at", "generation"])
}

fn static_css() -> Response<WebBody> {
    let mut response = Response::new(full_body(Bytes::from_static(CSS.as_bytes())));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    response
}

fn static_js() -> Response<WebBody> {
    let mut response = Response::new(full_body(Bytes::from_static(APP_JS.as_bytes())));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    response
}

fn page_shell(title: &str, info: &SessionInfo, body: &str, screen: &str, cursor: u64) -> String {
    format!(
        r#"<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Angara · {title}</title><link rel="stylesheet" href="/static/app.css"></head>
<body data-screen="{screen}" data-cursor="{cursor}"><header><strong>Angara</strong><nav><a href="/overview">Обзор</a><a href="/routes">Входы</a><a href="/connections">Соединения</a><a href="/events">События</a></nav>
<span class="who">{} · {}</span><form method="post" action="/logout"><input type="hidden" name="csrf" value="{}"><button type="submit">Выйти</button></form></header>
<main><p id="freshness" class="stale" hidden></p>{}</main><script src="/static/app.js" defer></script></body></html>"#,
        escape_html(&info.username),
        info.role.as_str(),
        escape_html(&info.csrf),
        body,
        cursor = cursor,
    )
}

fn render_value_table(value: &Value) -> String {
    let Some(object) = value.as_object() else {
        return "<p>Нет данных.</p>".to_owned();
    };
    let mut table = String::from("<table><tbody>");
    for (key, value) in object {
        table.push_str("<tr><th>");
        table.push_str(&escape_html(key));
        table.push_str("</th><td>");
        table.push_str(&escape_html(&value_text(value)));
        table.push_str("</td></tr>");
    }
    table.push_str("</tbody></table>");
    table
}

fn value_text(value: &Value) -> String {
    match value {
        Value::Null => "—".to_owned(),
        Value::String(text) => text.clone(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::Array(values) => values.iter().map(value_text).collect::<Vec<_>>().join(", "),
        Value::Object(_) => serde_json::to_string(value).unwrap_or_else(|_| "—".to_owned()),
    }
}

fn html_response(status: StatusCode, html: String) -> Response<WebBody> {
    let mut response = Response::new(full_body(Bytes::from(html)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    apply_security_headers(response.headers_mut());
    response
}

fn plain(status: StatusCode, text: &str) -> Response<WebBody> {
    let mut response = Response::new(full_body(Bytes::from(text.to_owned())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    apply_security_headers(response.headers_mut());
    response
}

fn plain_with_retry(status: StatusCode, text: &str, seconds: u64) -> Response<WebBody> {
    let mut response = plain(status, text);
    if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
        response.headers_mut().insert(RETRY_AFTER, value);
    }
    response
}

fn json_response(value: Value) -> Response<WebBody> {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    let mut response = Response::new(full_body(Bytes::from(body)));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    apply_security_headers(response.headers_mut());
    response
}

fn api_error_response(error: &ApiError, role: Role) -> Response<WebBody> {
    let status = match error.code {
        ErrorCode::Busy => StatusCode::TOO_MANY_REQUESTS,
        ErrorCode::Timeout => StatusCode::GATEWAY_TIMEOUT,
        ErrorCode::Unauthorized | ErrorCode::Unavailable | ErrorCode::ShuttingDown => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        ErrorCode::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ErrorCode::InvalidRequest | ErrorCode::UnsupportedVersion | ErrorCode::Internal => {
            StatusCode::BAD_GATEWAY
        }
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::Conflict
        | ErrorCode::InvalidCandidate
        | ErrorCode::RestartRequired
        | ErrorCode::UnknownResult
        | ErrorCode::ResyncRequired => StatusCode::CONFLICT,
    };
    let mut value = serde_json::to_value(error).unwrap_or_else(|_| json!({"code": "internal"}));
    if role != Role::Admin
        && let Some(object) = value.as_object_mut()
    {
        object.remove("fields");
        object.remove("current_version");
        object.remove("current_generation");
        object.remove("saved");
    }
    let mut response = json_response(value);
    *response.status_mut() = status;
    if matches!(
        status,
        StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
    ) {
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("5"));
    }
    if error.code == ErrorCode::Unauthorized {
        eprintln!("angara-web: writer authorization failed; check angara-web group membership");
    }
    response
}

fn redirect(location: &str) -> Response<WebBody> {
    let mut response = empty(StatusCode::SEE_OTHER);
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, value);
    }
    response
}

fn empty(status: StatusCode) -> Response<WebBody> {
    let mut response = Response::new(full_body(Bytes::new()));
    *response.status_mut() = status;
    apply_security_headers(response.headers_mut());
    response
}

fn full_body(bytes: Bytes) -> WebBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn apply_security_headers(headers: &mut http::HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(WEB_CSP));
}

fn set_cookie(response: &mut Response<WebBody>, name: &str, value: &str, max_age: u64) {
    let cookie =
        format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age}");
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(SET_COOKIE, value);
    }
}

fn cookie_value(headers: &http::HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(http::header::COOKIE) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for pair in value.split(';') {
            let mut parts = pair.trim().splitn(2, '=');
            if parts.next() == Some(name) {
                return parts.next().map(str::to_owned);
            }
        }
    }
    None
}

fn form_content_type(request: &Request<Incoming>) -> bool {
    request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|value| {
            value
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
        .unwrap_or(false)
}

fn tokens_equal(left: &str, right: &str) -> bool {
    constant_time_equal(left.as_bytes(), right.as_bytes())
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

enum BodyError {
    TooLarge,
    Invalid,
}

async fn read_body(request: Request<Incoming>, limit: usize) -> Result<Vec<u8>, BodyError> {
    if let Some(length) = request
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        && length > limit
    {
        return Err(BodyError::TooLarge);
    }
    let collected = Limited::new(request.into_body(), limit)
        .collect()
        .await
        .map_err(|error| {
            if error
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                BodyError::TooLarge
            } else {
                BodyError::Invalid
            }
        })?;
    Ok(collected.to_bytes().to_vec())
}

fn parse_form(body: &[u8]) -> HashMap<String, String> {
    let Ok(text) = std::str::from_utf8(body) else {
        return HashMap::new();
    };
    let mut form = HashMap::new();
    for pair in text.split('&') {
        let mut parts = pair.splitn(2, '=');
        let key = percent_decode(parts.next().unwrap_or_default());
        let value = percent_decode(parts.next().unwrap_or_default());
        if !key.is_empty() && form.len() < 8 {
            form.insert(key, value);
        }
    }
    form
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                output.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let high = hex(bytes[index + 1]);
                let low = hex(bytes[index + 2]);
                if let (Some(high), Some(low)) = (high, low) {
                    output.push((high << 4) | low);
                    index += 3;
                } else {
                    output.push(bytes[index]);
                    index += 1;
                }
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn safe_log_value(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(64)
        .collect()
}

fn limiter_key(username: &str) -> String {
    username
        .chars()
        .filter(|character| !character.is_control())
        .take(64)
        .collect()
}

fn project_snapshot(value: Value, role: Role) -> Value {
    if role == Role::Admin {
        return value;
    }
    let mut projected = allow_fields(
        &value,
        &[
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
        ],
    );
    let Some(object) = projected.as_object_mut() else {
        return projected;
    };
    if let Some(status) = value.get("status") {
        object.insert("status".to_owned(), project_status_value(status));
    }
    if let Some(access) = value.get("access") {
        object.insert(
            "access".to_owned(),
            allow_fields(access, &["rule_count", "ip_rule_count", "ip_default"]),
        );
    }
    if let Some(routing) = value.get("routing") {
        object.insert(
            "routing".to_owned(),
            allow_fields(routing, &["default_egress", "rule_count"]),
        );
    }
    if let Some(counters) = value.get("counters") {
        object.insert(
            "counters".to_owned(),
            allow_fields(
                counters,
                &[
                    "tcp_accepted",
                    "tcp_rejected",
                    "http_completed",
                    "http_cancelled",
                    "http_4xx",
                    "http_5xx",
                    "connect_completed",
                    "connect_error",
                    "auth_ok",
                    "auth_invalid",
                    "dns_error",
                    "reload_applied",
                    "reload_rejected",
                    "cache_hit",
                    "cache_miss",
                    "log_dropped",
                ],
            ),
        );
    }
    if let Some(limits) = value.get("limits") {
        object.insert(
            "limits".to_owned(),
            allow_fields(
                limits,
                &[
                    "max_line_bytes",
                    "max_page",
                    "max_clients",
                    "max_subscribers",
                    "event_ring",
                    "subscriber_queue",
                ],
            ),
        );
    }
    projected
}

fn project_status(value: Value, role: Role) -> Value {
    if role == Role::Admin {
        value
    } else {
        project_status_value(&value)
    }
}

fn project_status_value(value: &Value) -> Value {
    let mut projected = allow_fields(
        value,
        &[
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
        ],
    );
    let Some(object) = projected.as_object_mut() else {
        return projected;
    };
    if let Some(listeners) = value.get("listeners").and_then(Value::as_array) {
        object.insert(
            "listeners".to_owned(),
            Value::Array(
                listeners
                    .iter()
                    .map(|listener| allow_fields(listener, &["id", "transport"]))
                    .collect(),
            ),
        );
    }
    if let Some(egress) = value.get("egress").and_then(Value::as_array) {
        object.insert(
            "egress".to_owned(),
            Value::Array(
                egress
                    .iter()
                    .map(|entry| allow_fields(entry, &["id", "mode"]))
                    .collect(),
            ),
        );
    }
    projected
}

fn allow_fields(value: &Value, fields: &[&str]) -> Value {
    let mut projected = Map::new();
    if let Some(object) = value.as_object() {
        for field in fields {
            if let Some(value) = object.get(*field) {
                projected.insert((*field).to_owned(), value.clone());
            }
        }
    }
    Value::Object(projected)
}

struct LoginLimiter {
    per_pair: HashMap<(String, IpAddr), VecDeque<Instant>>,
    service: VecDeque<Instant>,
    per_pair_limit: u32,
    service_limit: u32,
}

impl LoginLimiter {
    fn new(per_pair_limit: u32, service_limit: u32) -> Self {
        Self {
            per_pair: HashMap::new(),
            service: VecDeque::new(),
            per_pair_limit,
            service_limit,
        }
    }

    fn allowed(&mut self, username: &str, client: IpAddr) -> bool {
        self.cleanup();
        let pair = self
            .per_pair
            .get(&(username.to_owned(), client))
            .map_or(0, VecDeque::len) as u32;
        pair < self.per_pair_limit && self.service.len() < self.service_limit as usize
    }

    fn record(&mut self, username: &str, client: IpAddr) {
        self.cleanup();
        let pair = self
            .per_pair
            .entry((username.to_owned(), client))
            .or_default();
        pair.push_back(Instant::now());
        self.service.push_back(Instant::now());
        if self.per_pair.len() > 1024 {
            self.per_pair.retain(|_, entries| !entries.is_empty());
        }
    }

    fn clear(&mut self, username: &str, client: IpAddr) {
        self.per_pair.remove(&(username.to_owned(), client));
    }

    fn cleanup(&mut self) {
        let cutoff = Instant::now() - Duration::from_secs(60);
        for entries in self.per_pair.values_mut() {
            while entries.front().is_some_and(|time| *time < cutoff) {
                entries.pop_front();
            }
        }
        self.per_pair.retain(|_, entries| !entries.is_empty());
        while self.service.front().is_some_and(|time| *time < cutoff) {
            self.service.pop_front();
        }
    }
}

type WebBody = BoxBody<Bytes, Infallible>;

struct SseBody {
    receiver: mpsc::Receiver<Bytes>,
    state: Arc<WebState>,
    session_id: String,
}

impl Drop for SseBody {
    fn drop(&mut self) {
        self.state.sessions.end_sse(&self.session_id);
    }
}

impl Body for SseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.get_mut().receiver).poll_recv(context) {
            Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

fn spawn_account_reload(state: Arc<WebState>) {
    #[cfg(unix)]
    tokio::spawn(async move {
        let Ok(mut hangup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        else {
            return;
        };
        while hangup.recv().await.is_some() {
            state.reload_accounts().await;
        }
    });
    #[cfg(not(unix))]
    let _ = state;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_js_has_closed_stream_fallback() {
        for needle in [
            "EventSource.CLOSED",
            "__angaraFallback",
            "setInterval",
            "12000",
            "connections-page",
            "__angaraPendingReload",
            "angara-connection-focus",
            "selectionchange",
            "addEventListener(\"open\"",
        ] {
            assert!(
                APP_JS.contains(needle),
                "app.js is missing closed-stream fallback marker {needle:?}"
            );
        }
    }

    #[test]
    fn writer_authorization_failure_is_not_a_web_401_or_403() {
        let response = api_error_response(
            &ApiError::new(ErrorCode::Unauthorized, "writer rejected web"),
            Role::Admin,
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let response = api_error_response(
            &ApiError::new(ErrorCode::Unauthorized, "writer rejected web"),
            Role::Observer,
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn writer_busy_and_timeout_are_mapped() {
        let busy = api_error_response(&ApiError::new(ErrorCode::Busy, "busy"), Role::Admin);
        assert_eq!(busy.status(), StatusCode::TOO_MANY_REQUESTS);
        let timeout =
            api_error_response(&ApiError::new(ErrorCode::Timeout, "timeout"), Role::Admin);
        assert_eq!(timeout.status(), StatusCode::GATEWAY_TIMEOUT);
    }
}
