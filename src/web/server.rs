//! HTTPS web-panel server, login/session routes and the bounded writer view.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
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
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::sync::{RwLock, Semaphore, broadcast, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;
use tokio_rustls::TlsAcceptor;

use crate::auth;
use crate::control_protocol::{AccessChange, ApiError, ErrorCode};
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
  const formDefaults = new WeakMap();
  document.querySelectorAll("form[data-api], form[data-access-form]").forEach((form) => {
    const defaults = new Map();
    for (const element of form.elements) {
      if (["hidden", "submit", "button", "reset"].includes(element.type)) continue;
      defaults.set(
        element,
        element.type === "checkbox" || element.type === "radio"
          ? element.defaultChecked
          : element.value,
      );
    }
    formDefaults.set(form, defaults);
  });
  const formDraft = () => {
    for (const form of document.querySelectorAll("form[data-api], form[data-access-form]")) {
      if (form.contains(document.activeElement)) return true;
      const defaults = formDefaults.get(form);
      if (!defaults) continue;
      for (const [element, initial] of defaults) {
        if (element.type === "checkbox" || element.type === "radio") {
          if (element.checked !== initial) return true;
        } else if (element.value !== initial) {
          return true;
        }
      }
    }
    return false;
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
      if (window.__angaraHoldResult) {
        showStale("Данные устарели: показан результат операции; обновите страницу вручную.");
        return;
      }
      if ((screen === "users" || screen === "blocks" || screen === "access") && formDraft()) {
        showStale("Данные устарели: есть несохранённый черновик, обновление отложено.");
        window.__angaraPendingDraft = true;
        return;
      }
      showStale("Данные устарели: получено событие, экран обновляется.");
      reloadSoon();
    });
    source.addEventListener("resync", () => {
      if (window.__angaraHoldResult) {
        showStale("Данные устарели: показан результат операции; обновите страницу вручную.");
        return;
      }
      if ((screen === "users" || screen === "blocks" || screen === "access") && formDraft()) {
        showStale("Данные устарели: требуется сверка, обновление отложено из-за черновика.");
        window.__angaraPendingDraft = true;
        return;
      }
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

  const result = document.getElementById("write-result");
  const showResult = (text, ok) => {
    if (!result) return;
    result.textContent = text;
    result.className = ok ? "ok" : "stale";
    result.hidden = false;
  };
  const outcomeForWrite = (data) => {
    const version = data.current_version ? " Действует версия: " + data.current_version + "." : "";
    const detail = data.detail || data.message || "";
    const fields = Array.isArray(data.fields) && data.fields.length
      ? " Поля: " + data.fields.join(", ") + "."
      : "";
    if (data.state === "applied" && data.applied === true) {
      return { text: "Применено. Экран обновляется.", ok: true, hold: false, applied: true };
    }
    if (data.state === "unknown" || data.code === "unknown_result") {
      return { text: "Результат неизвестен: проверьте объект и версию, повторяйте только вручную." + version, ok: false, hold: true, applied: false };
    }
    if (data.state === "saved") {
      return { text: "Сохранено на диске, но не применено. Повторите проверку или примените конфигурацию." + version, ok: false, hold: true, applied: false };
    }
    if (data.state === "checked") {
      return { text: "Проверено; изменений нет." + version, ok: true, hold: true, applied: false };
    }
    if (data.state === "rejected" || data.code === "invalid_candidate") {
      return { text: "Отклонено: " + (detail || "кандидат отклонён") + "." + fields + version, ok: false, hold: true, applied: false };
    }
    if (data.state === "restart_required") {
      return { text: "Требуется перезапуск; активна прежняя политика. " + (detail || "изменение требует перезапуска") + "." + fields + version, ok: false, hold: true, applied: false };
    }
    if (data.state === "conflict" || data.code === "conflict") {
      return { text: "Конфликт: " + (detail || "файл изменён с момента открытия формы") + "." + version, ok: false, hold: true, applied: false };
    }
    if (data.state === "applied") {
      return { text: "Применение не подтверждено: сверьте активную версию и повторите вручную." + version, ok: false, hold: true, applied: false };
    }
    return { text: "Не применено: " + (detail || data.code || "ошибка") + "." + fields + version, ok: false, hold: true, applied: false };
  };
  const csrfFor = (form) => {
    const input = form.querySelector('input[name="csrf"]');
    return input ? input.value : "";
  };
  const newOperationId = () => {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return "web-" + Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  };
  const refreshOperationId = (form) => {
    const input = form.querySelector('input[name="operation_id"]');
    if (input) input.value = newOperationId();
  };
  const formPayload = (form) => {
    const payload = {};
    for (const [key, value] of new FormData(form)) {
      if (key !== "csrf") payload[key] = value;
    }
    return payload;
  };
  document.querySelectorAll("form[data-api]").forEach((form) => {
    form.addEventListener("reset", () => {
      window.setTimeout(() => {
        if (window.__angaraPendingDraft) {
          window.__angaraPendingDraft = false;
          window.location.reload();
        }
      }, 0);
    });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const kind = form.dataset.kind || "json";
      const payload = formPayload(form);
      let url = form.dataset.api || "";
      if (kind === "block") {
        const mode = payload.mode;
        const duration = payload.duration_seconds;
        const untilLocal = payload.until_local;
        delete payload.mode;
        delete payload.duration_seconds;
        delete payload.until_local;
        if (mode === "permanent") {
          payload.permanent = true;
        } else if (mode === "duration") {
          const seconds = Number(duration);
          if (!Number.isFinite(seconds) || seconds <= 0) {
            showResult("Выберите длительность блокировки.", false);
            return;
          }
          payload.permanent = false;
          payload.duration_seconds = seconds;
        } else if (mode === "until") {
          const parsed = new Date(untilLocal);
          if (!untilLocal || Number.isNaN(parsed.getTime())) {
            showResult("Укажите дату окончания блокировки.", false);
            return;
          }
          payload.permanent = false;
          payload.until = parsed.toISOString();
        } else {
          showResult("Выберите режим блокировки.", false);
          return;
        }
      }
      if (kind === "password") {
        url = url.replace("{username}", encodeURIComponent(payload.username || ""));
        delete payload.username;
      } else {
        url = url.replace("{username}", encodeURIComponent(payload.username || ""));
      }
      window.__angaraHoldResult = true;
      try {
        const response = await fetch(url, {
          method: "POST",
          cache: "no-store",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfFor(form),
          },
          body: JSON.stringify(payload),
        });
        let data = {};
        try {
          data = await response.json();
        } catch (_) {}
        form.querySelectorAll('input[type="password"]').forEach((input) => {
          input.value = "";
        });
        const outcome = outcomeForWrite(data);
        const refreshOperation = data.state === "checked"
          || data.state === "saved"
          || (data.state === "applied" && data.applied !== true)
          || data.state === "rejected"
          || data.state === "restart_required"
          || data.state === "conflict"
          || data.code === "conflict"
          || data.code === "invalid_candidate";
        if (refreshOperation) refreshOperationId(form);
        window.__angaraHoldResult = !outcome.applied;
        showResult(outcome.text, outcome.ok);
        if (outcome.applied) window.setTimeout(() => window.location.reload(), 300);
      } catch (_) {
        window.__angaraHoldResult = true;
        form.querySelectorAll('input[type="password"]').forEach((input) => {
          input.value = "";
        });
        showResult("Результат неизвестен: связь потеряна. Сверьте версию и повторите вручную.", false);
      }
    });
  });

  const accessCsrf = () => {
    const input = document.querySelector('input[name="csrf"]');
    return input ? input.value : "";
  };
  const accessVersion = () => {
    const input = document.getElementById("access-version");
    return input ? input.value : "";
  };
  const accessPreview = document.getElementById("access-preview");
  const accessApply = document.getElementById("access-apply");
  let pendingAccess = null;
  const showAccess = (text) => {
    if (!accessPreview) return;
    accessPreview.textContent = text;
    accessPreview.hidden = false;
  };
  const postAccess = async (path, payload) => {
    const response = await fetch(path, {
      method: "POST",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": accessCsrf(),
      },
      body: JSON.stringify(payload),
    });
    let data = {};
    try {
      data = await response.json();
    } catch (_) {}
    return { response, data };
  };
  const previewAccess = async (change) => {
    try {
      const { response, data } = await postAccess("/api/access/preview", {
        change,
        expected_version: accessVersion(),
      });
      if (!response.ok) {
        pendingAccess = null;
        if (accessApply) accessApply.hidden = true;
        const fields = data.fields ? " Поля: " + data.fields.join(", ") + "." : "";
        showAccess("Ошибка предпросмотра: " + (data.message || data.code || "invalid") + "." + fields);
        return;
      }
      pendingAccess = change;
      const parts = [data.summary || "Предпросмотр готов."];
      if (data.before) parts.push("До: " + data.before);
      if (data.after) parts.push("После: " + data.after);
      if (data.neighbor_before) parts.push("Сосед до: " + data.neighbor_before);
      if (data.neighbor_after) parts.push("Сосед после: " + data.neighbor_after);
      parts.push("Показано правил: " + (data.valid ? "кандидат валиден." : "кандидат невалиден."));
      showAccess(parts.join("\n"));
      window.__angaraHoldResult = true;
      if (accessApply) accessApply.hidden = false;
    } catch (_) {
      pendingAccess = null;
      if (accessApply) accessApply.hidden = true;
      showAccess("Предпросмотр не получен: связь потеряна.");
    }
  };
  document.querySelectorAll("[data-access-change]").forEach((button) => {
    button.addEventListener("click", () => {
      try {
        previewAccess(JSON.parse(button.dataset.accessChange));
      } catch (_) {
        showAccess("Некорректное изменение ACL.");
      }
    });
  });
  document.querySelectorAll("[data-access-edit]").forEach((button) => {
    button.addEventListener("click", () => {
      const kind = button.dataset.accessEditKind;
      const form = document.querySelector('form[data-access-form="' + kind + '"]');
      if (!form) return;
      let rule = {};
      try {
        rule = JSON.parse(button.dataset.accessEdit);
      } catch (_) {
        return;
      }
      form.querySelector('[name="index"]').value = button.dataset.accessEditIndex;
      form.querySelector('[name="id"]').value = rule.id || "";
      form.querySelector('[name="action"]').value = rule.action || "allow";
      if (kind === "rule") {
        for (const key of ["listeners", "sources", "methods", "ports", "users", "host_exact", "host_suffix"]) {
          form.querySelector('[name="' + key + '"]').value = (rule[key] || []).join(", ");
        }
      } else {
        form.querySelector('[name="networks"]').value = (rule.networks || []).join(", ");
        form.querySelector('[name="allow_special"]').checked = Boolean(rule.allow_special);
      }
    });
  });
  const listValues = (form, name) => {
    const input = form.querySelector('[name="' + name + '"]');
    if (!input) return [];
    return input.value
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean);
  };
  const optionalIndex = (form) => {
    const input = form.querySelector('[name="index"]');
    if (!input || !input.value.trim()) return null;
    const value = Number(input.value);
    return Number.isInteger(value) && value >= 0 ? value : null;
  };
  document.querySelectorAll("form[data-access-form]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const kind = form.dataset.accessForm;
      if (kind === "source") {
        const value = form.querySelector('[name="value"]').value.trim();
        if (!value) return;
        const index = optionalIndex(form);
        previewAccess(index === null ? { kind: "source_add", value } : { kind: "source_add", value, index });
      } else if (kind === "source_replace") {
        previewAccess({ kind: "source_replace", values: listValues(form, "values") });
      } else if (kind === "rule") {
        const rule = {
          id: form.querySelector('[name="id"]').value.trim(),
          action: form.querySelector('[name="action"]').value.trim(),
        };
        for (const key of ["listeners", "sources", "methods", "ports", "users", "host_exact", "host_suffix"]) {
          const values = listValues(form, key);
          if (values.length) rule[key] = key === "ports" ? values.map(Number) : values;
        }
        if (rule.ports && rule.ports.some((value) => !Number.isInteger(value))) {
          showAccess("Порты должны быть целыми числами.");
          return;
        }
        const index = optionalIndex(form);
        previewAccess(index === null ? { kind: "rule_create", rule } : { kind: "rule_update", index, rule });
      } else if (kind === "ip") {
        const rule = {
          id: form.querySelector('[name="id"]').value.trim(),
          action: form.querySelector('[name="action"]').value.trim(),
          networks: listValues(form, "networks"),
          allow_special: form.querySelector('[name="allow_special"]').checked,
        };
        const index = optionalIndex(form);
        previewAccess(index === null ? { kind: "ip_create", rule } : { kind: "ip_update", index, rule });
      } else if (kind === "ip_default") {
        previewAccess({ kind: "ip_default", value: form.querySelector('[name="value"]').value });
      }
    });
  });
  if (accessApply) {
    accessApply.addEventListener("click", async () => {
      if (!pendingAccess) return;
      window.__angaraHoldResult = true;
      try {
        const { data } = await postAccess("/api/access/apply", {
          change: pendingAccess,
          expected_version: accessVersion(),
        });
        const outcome = outcomeForWrite(data);
        showResult(outcome.text, outcome.ok);
        pendingAccess = null;
        accessApply.hidden = true;
        window.__angaraHoldResult = !outcome.applied;
        if (outcome.applied) window.setTimeout(() => window.location.reload(), 300);
      } catch (_) {
        pendingAccess = null;
        accessApply.hidden = true;
        window.__angaraHoldResult = true;
        showResult("Результат неизвестен: связь потеряна. Сверьте версию и повторите вручную.", false);
      }
    });
  }

  const configResult = document.getElementById("config-result");
  const showConfig = (text, ok) => {
    if (!configResult) return;
    configResult.textContent = text;
    configResult.className = ok ? "ok" : "stale";
    configResult.hidden = false;
  };
  document.querySelectorAll("[data-config-action]").forEach((button) => {
    button.addEventListener("click", async () => {
      const action = button.dataset.configAction;
      const path = action === "validate" ? "/api/config/validate" : "/api/config/apply";
      const payload = {};
      if (action === "apply") {
        const version = document.getElementById("config-version");
        const generation = document.getElementById("config-generation");
        if (version && version.value) payload.expected_version = version.value;
        if (generation && generation.value) payload.expected_generation = Number(generation.value);
        window.__angaraHoldResult = true;
      }
      try {
        const response = await fetch(path, {
          method: "POST",
          cache: "no-store",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": accessCsrf(),
          },
          body: JSON.stringify(payload),
        });
        let data = {};
        try {
          data = await response.json();
        } catch (_) {}
        if (action === "validate") {
          let text = "Проверка: " + JSON.stringify(data);
          let ok = false;
          if (data.Valid) {
            text = "Конфигурация валидна; поколение " + data.Valid.generation + ".";
            ok = true;
          } else if (data.Invalid) {
            text = "Конфигурация отклонена. Поля: " + (data.Invalid.fields || []).join(", ") + ".";
          } else if (data.RestartRequired) {
            text = "Требуется перезапуск. Поля: " + (data.RestartRequired.fields || []).join(", ") + ".";
          } else if (data.Conflict) {
            text = "Конфликт поколения: действует " + data.Conflict.current + ".";
          }
          showConfig(text, ok);
          return;
        }
        const outcome = outcomeForWrite(data);
        showConfig(outcome.text, outcome.ok);
        window.__angaraHoldResult = !outcome.applied;
        if (outcome.applied) window.setTimeout(() => window.location.reload(), 300);
      } catch (_) {
        if (action === "apply") window.__angaraHoldResult = true;
        showConfig("Результат неизвестен: связь потеряна.", false);
      }
    });
  });
})();
"#;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserWriteBody {
    username: String,
    password: String,
    password_confirm: String,
    operation_id: String,
    expected_version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessWriteBody {
    change: AccessChange,
    #[serde(default)]
    expected_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigApplyBody {
    expected_version: String,
    expected_generation: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyBody {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordWriteBody {
    password: String,
    password_confirm: String,
    operation_id: String,
    expected_version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockSetBody {
    username: String,
    expected_version: String,
    #[serde(default)]
    permanent: bool,
    #[serde(default)]
    until: Option<String>,
    #[serde(default)]
    duration_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockClearBody {
    expected_version: String,
}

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
    let path = request.uri().path();
    let write_request = request.method() == Method::POST
        && (matches!(
            path,
            "/api/users"
                | "/api/blocks"
                | "/api/access/preview"
                | "/api/access/apply"
                | "/api/config/validate"
                | "/api/config/apply"
        ) || (path.starts_with("/api/users/") && path.ends_with("/password"))
            || (path.starts_with("/api/blocks/") && path.ends_with("/clear")));
    let timeout = if write_request {
        Duration::from_millis(state.config.limits.request_timeout_ms).max(Duration::from_secs(80))
    } else {
        Duration::from_millis(state.config.limits.request_timeout_ms)
    };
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
        (Method::GET, "/users") => users_page(&state, &request).await,
        (Method::GET, "/blocks") => blocks_page(&state, &request).await,
        (Method::GET, "/access") => access_page(&state, &request).await,
        (Method::GET, "/config") => config_page(&state, &request).await,
        (Method::GET, "/events") => events_page(&state, &request),
        (Method::GET, "/api/session") => session_json(&state, &request),
        (Method::GET, "/api/snapshot") => snapshot_json(&state, &request).await,
        (Method::GET, "/api/status") => status_json(&state, &request).await,
        (Method::GET, "/api/connections") => connections_json(&state, &request).await,
        (Method::GET, "/api/users") => users_json(&state, &request).await,
        (Method::GET, "/api/blocks") => blocks_json(&state, &request).await,
        (Method::GET, "/api/access") => access_json(&state, &request).await,
        (Method::GET, "/api/config") => config_json(&state, &request).await,
        (Method::GET, "/api/events") => events(Arc::clone(&state), &request),
        (Method::POST, "/api/users") => user_add(&state, request).await,
        (Method::POST, path) if user_password_path(path).is_some() => {
            user_password(&state, request).await
        }
        (Method::POST, "/api/blocks") => block_set(&state, request).await,
        (Method::POST, path) if block_clear_path(path).is_some() => {
            block_clear(&state, request).await
        }
        (Method::POST, "/api/access/preview") => access_preview(&state, request).await,
        (Method::POST, "/api/access/apply") => access_apply(&state, request).await,
        (Method::POST, "/api/config/validate") => config_validate(&state, request).await,
        (Method::POST, "/api/config/apply") => config_apply(&state, request).await,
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
        "/api/users" | "/users" | "/api/blocks" | "/blocks" => &["query", "offset", "limit"],
        "/api/access" | "/access" => &["section", "offset", "limit"],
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

fn list_query(request: &Request<Incoming>) -> Result<(String, usize, usize), ()> {
    let mut query = String::new();
    let mut offset = 0_usize;
    let mut limit = 50_usize;
    if let Some(raw) = request.uri().query() {
        for pair in raw.split('&') {
            let mut parts = pair.splitn(2, '=');
            let key = parts.next().unwrap_or_default();
            let value = parts.next().unwrap_or_default();
            match key {
                "query" => query = percent_decode(value),
                "offset" => offset = value.parse().map_err(|_| ())?,
                "limit" => limit = value.parse().map_err(|_| ())?,
                _ => return Err(()),
            }
        }
    }
    if !(1..=100).contains(&limit) {
        return Err(());
    }
    Ok((query, offset, limit))
}

fn access_query(request: &Request<Incoming>) -> Result<(String, usize, usize), ()> {
    let mut section = "summary".to_owned();
    let mut offset = 0_usize;
    let mut limit = 50_usize;
    if let Some(raw) = request.uri().query() {
        for pair in raw.split('&') {
            let mut parts = pair.splitn(2, '=');
            let key = parts.next().unwrap_or_default();
            let value = parts.next().unwrap_or_default();
            match key {
                "section" => section = percent_decode(value),
                "offset" => offset = value.parse().map_err(|_| ())?,
                "limit" => limit = value.parse().map_err(|_| ())?,
                _ => return Err(()),
            }
        }
    }
    if !matches!(
        section.as_str(),
        "summary" | "source" | "rules" | "ip_rules"
    ) {
        return Err(());
    }
    if !(1..=100).contains(&limit) {
        return Err(());
    }
    Ok((section, offset, limit))
}

fn project_config(value: Value, role: Role) -> Value {
    if role == Role::Admin {
        return value;
    }
    let mut value = value;
    if let Some(object) = value.as_object_mut() {
        for field in ["config_path", "users_path", "detail", "writable"] {
            object.remove(field);
        }
    }
    value
}

async fn users_version(state: &WebState) -> Result<String, ApiError> {
    let snapshot = state.snapshot_value().await?;
    Ok(snapshot
        .get("users_version")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned())
}

fn new_operation_id() -> Option<String> {
    let mut bytes = [0_u8; 16];
    OsRng.try_fill_bytes(&mut bytes).ok()?;
    let mut result = String::with_capacity(36);
    result.push_str("web-");
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut result, "{byte:02x}");
    }
    Some(result)
}

fn valid_web_operation_id(value: &str) -> bool {
    value.len() == 36
        && value.starts_with("web-")
        && value[4..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn path_param(path: &str, prefix: &str, suffix: &str) -> Option<String> {
    let value = path.strip_prefix(prefix)?.strip_suffix(suffix)?;
    if value.is_empty() || value.contains('/') {
        return None;
    }
    Some(percent_decode(value))
}

fn user_password_path(path: &str) -> Option<String> {
    path_param(path, "/api/users/", "/password")
}

fn block_clear_path(path: &str) -> Option<String> {
    path_param(path, "/api/blocks/", "/clear")
}

fn url_encode(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            result.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut result, "%{byte:02X}");
        }
    }
    result
}

fn write_outcome_response(value: Value) -> Response<WebBody> {
    let conflict = value
        .get("state")
        .and_then(Value::as_str)
        .is_some_and(|state| state == "conflict");
    let mut response = json_response(value);
    if conflict {
        *response.status_mut() = StatusCode::CONFLICT;
    }
    response
}

fn api_json_error(status: StatusCode, code: &str, message: &str) -> Response<WebBody> {
    let mut response = json_response(json!({"code": code, "message": message}));
    *response.status_mut() = status;
    response
}

fn json_content_type(request: &Request<Incoming>) -> bool {
    request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
}

async fn read_json_body<T: DeserializeOwned>(
    state: &WebState,
    request: Request<Incoming>,
    info: &SessionInfo,
) -> Result<T, Response<WebBody>> {
    let Some(token) = request
        .headers()
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
    else {
        return Err(api_json_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "invalid CSRF token",
        ));
    };
    if !tokens_equal(token, &info.csrf) {
        return Err(api_json_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "invalid CSRF token",
        ));
    }
    if !json_content_type(&request) {
        return Err(api_json_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_request",
            "expected an application/json body",
        ));
    }
    let body = match read_body(request, state.config.limits.max_body_bytes).await {
        Ok(body) => body,
        Err(BodyError::TooLarge) => {
            return Err(api_json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_large",
                "request body is too large",
            ));
        }
        Err(BodyError::Invalid) => {
            return Err(api_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "invalid request body",
            ));
        }
    };
    let body = zeroize::Zeroizing::new(body);
    serde_json::from_slice(&body).map_err(|_| {
        api_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid JSON body",
        )
    })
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

fn writer_error_html(error: &ApiError) -> String {
    format!(
        "<p class=\"state stale\">Writer недоступен: {}</p>",
        escape_html(error.message.as_str())
    )
}

fn hidden_write_fields(info: &SessionInfo, version: &str, operation_id: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"expected_version\" value=\"{}\"><input type=\"hidden\" name=\"operation_id\" value=\"{}\">",
        escape_html(&info.csrf),
        escape_html(version),
        escape_html(operation_id)
    )
}

async fn users_page(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return redirect("/login");
    };
    if info.role != Role::Admin {
        return plain(StatusCode::FORBIDDEN, "admin role required");
    }
    let (query, offset, limit) = match list_query(request) {
        Ok(query) => query,
        Err(()) => return plain(StatusCode::BAD_REQUEST, "invalid page query"),
    };
    let mut body = String::from("<h1>Пользователи</h1>");
    let version = match users_version(state).await {
        Ok(version) => version,
        Err(error) => {
            body.push_str(&writer_error_html(&error));
            return html_response(
                StatusCode::OK,
                page_shell("Пользователи", &info, &body, "users", state.hub().latest()),
            );
        }
    };
    let page = match state
        .control
        .request(
            "users",
            json!({"query": query, "offset": offset, "limit": limit}),
        )
        .await
    {
        Ok(page) => page,
        Err(error) => {
            body.push_str(&writer_error_html(&error));
            return html_response(
                StatusCode::OK,
                page_shell("Пользователи", &info, &body, "users", state.hub().latest()),
            );
        }
    };
    let total = page.get("total").and_then(Value::as_u64).unwrap_or(0);
    let users = page
        .get("users")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    body.push_str(&format!(
        "<form method=\"get\" action=\"/users\"><label>Поиск <input name=\"query\" value=\"{}\"></label><input type=\"hidden\" name=\"limit\" value=\"{limit}\"><button type=\"submit\">Найти</button></form>",
        escape_html(&query)
    ));
    body.push_str(&format!(
        "<p>Показано {offset}–{} из {total}. Пароли и PHC не отображаются.</p>",
        offset.saturating_add(users.len())
    ));
    if users.is_empty() {
        body.push_str("<p>Нет пользователей.</p>");
    } else {
        body.push_str("<table><thead><tr><th>Логин</th><th>Блокировка</th><th>До (UTC)</th><th>Осталось, с</th><th>Действие</th></tr></thead><tbody>");
        for user in users {
            let username = value_text(user.get("username").unwrap_or(&Value::Null));
            body.push_str("<tr><td>");
            body.push_str(&escape_html(&username));
            body.push_str("</td><td>");
            body.push_str(&escape_html(&value_text(
                user.get("block").unwrap_or(&Value::Null),
            )));
            body.push_str("</td><td>");
            body.push_str(&escape_html(&value_text(
                user.get("blocked_until").unwrap_or(&Value::Null),
            )));
            body.push_str("</td><td>");
            body.push_str(&escape_html(&value_text(
                user.get("remaining_seconds").unwrap_or(&Value::Null),
            )));
            body.push_str("</td><td>");
            if info.role == Role::Admin {
                body.push_str(&format!(
                    "<a href=\"/blocks?query={}\">Блокировка</a>",
                    url_encode(&username)
                ));
            }
            body.push_str("</td></tr>");
        }
        body.push_str("</tbody></table>");
        let next = offset.saturating_add(limit);
        if next < total as usize {
            body.push_str(&format!(
                "<p><a href=\"/users?offset={next}&limit={limit}&query={}\">Следующая страница</a></p>",
                url_encode(&query)
            ));
        }
    }

    body.push_str("<h2>Создать пользователя</h2>");
    match new_operation_id() {
        Some(operation_id) if !version.is_empty() => {
            body.push_str("<form data-api=\"/api/users\">");
            body.push_str(&hidden_write_fields(&info, &version, &operation_id));
            body.push_str("<label>Логин <input name=\"username\" autocomplete=\"username\" required></label><label>Пароль <input type=\"password\" name=\"password\" autocomplete=\"new-password\" required></label><label>Повтор пароля <input type=\"password\" name=\"password_confirm\" autocomplete=\"new-password\" required></label><button type=\"submit\">Создать</button></form>");
        }
        _ => body.push_str("<p class=\"state stale\">Создание недоступно: нет users_version или случайного operation_id.</p>"),
    }

    body.push_str("<h2>Сменить пароль</h2>");
    match new_operation_id() {
        Some(operation_id) if !version.is_empty() => {
            body.push_str("<form data-api=\"/api/users/{username}/password\" data-kind=\"password\">");
            body.push_str(&hidden_write_fields(&info, &version, &operation_id));
            body.push_str("<label>Логин <input name=\"username\" autocomplete=\"username\" required></label><label>Новый пароль <input type=\"password\" name=\"password\" autocomplete=\"new-password\" required></label><label>Повтор пароля <input type=\"password\" name=\"password_confirm\" autocomplete=\"new-password\" required></label><button type=\"submit\">Сменить пароль</button></form>");
        }
        _ => body.push_str("<p class=\"state stale\">Смена пароля недоступна: нет users_version или случайного operation_id.</p>"),
    }
    body.push_str("<div id=\"write-result\" class=\"notice\" hidden></div>");

    html_response(
        StatusCode::OK,
        page_shell("Пользователи", &info, &body, "users", state.hub().latest()),
    )
}

async fn blocks_page(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return redirect("/login");
    };
    if info.role != Role::Admin {
        return plain(StatusCode::FORBIDDEN, "admin role required");
    }
    let (query, offset, limit) = match list_query(request) {
        Ok(query) => query,
        Err(()) => return plain(StatusCode::BAD_REQUEST, "invalid page query"),
    };
    let mut body = String::from("<h1>Блокировки</h1>");
    let version = match users_version(state).await {
        Ok(version) => version,
        Err(error) => {
            body.push_str(&writer_error_html(&error));
            return html_response(
                StatusCode::OK,
                page_shell("Блокировки", &info, &body, "blocks", state.hub().latest()),
            );
        }
    };
    let page = match state
        .control
        .request(
            "blocks",
            json!({"query": query, "offset": offset, "limit": limit}),
        )
        .await
    {
        Ok(page) => page,
        Err(error) => {
            body.push_str(&writer_error_html(&error));
            return html_response(
                StatusCode::OK,
                page_shell("Блокировки", &info, &body, "blocks", state.hub().latest()),
            );
        }
    };
    let total = page.get("total").and_then(Value::as_u64).unwrap_or(0);
    let blocks = page
        .get("blocks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    body.push_str(&format!(
        "<form method=\"get\" action=\"/blocks\"><label>Поиск <input name=\"query\" value=\"{}\"></label><input type=\"hidden\" name=\"limit\" value=\"{limit}\"><button type=\"submit\">Найти</button></form>",
        escape_html(&query)
    ));
    body.push_str(&format!(
        "<p>Показано {offset}–{} из {total}. Время — UTC; абсолютное время вводится в часовом поясе браузера.</p>",
        offset.saturating_add(blocks.len())
    ));
    if blocks.is_empty() {
        body.push_str("<p>Нет активных блокировок.</p>");
    } else {
        body.push_str("<table><thead><tr><th>Логин</th><th>Вид</th><th>До (UTC)</th><th>Осталось, с</th><th>Действие</th></tr></thead><tbody>");
        for block in blocks {
            let username = value_text(block.get("username").unwrap_or(&Value::Null));
            body.push_str("<tr><td>");
            body.push_str(&escape_html(&username));
            body.push_str("</td><td>");
            body.push_str(&escape_html(&value_text(
                block.get("kind").unwrap_or(&Value::Null),
            )));
            body.push_str("</td><td>");
            body.push_str(&escape_html(&value_text(
                block.get("blocked_until").unwrap_or(&Value::Null),
            )));
            body.push_str("</td><td>");
            body.push_str(&escape_html(&value_text(
                block.get("remaining_seconds").unwrap_or(&Value::Null),
            )));
            body.push_str("</td><td>");
            if !version.is_empty() {
                body.push_str(&format!(
                    "<form data-api=\"/api/blocks/{}/clear\" data-kind=\"clear\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"expected_version\" value=\"{}\"><button type=\"submit\">Снять</button></form>",
                    url_encode(&username),
                    escape_html(&info.csrf),
                    escape_html(&version)
                ));
            }
            body.push_str("</td></tr>");
        }
        body.push_str("</tbody></table>");
        let next = offset.saturating_add(limit);
        if next < total as usize {
            body.push_str(&format!(
                "<p><a href=\"/blocks?offset={next}&limit={limit}&query={}\">Следующая страница</a></p>",
                url_encode(&query)
            ));
        }
    }

    body.push_str("<h2>Заблокировать пользователя</h2>");
    if version.is_empty() {
        body.push_str("<p class=\"state stale\">Блокировка недоступна: нет users_version.</p>");
    } else {
        body.push_str("<form data-api=\"/api/blocks\" data-kind=\"block\">");
        body.push_str(&format!(
            "<input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"expected_version\" value=\"{}\">",
            escape_html(&info.csrf),
            escape_html(&version)
        ));
        body.push_str(&format!(
            "<label>Логин <input name=\"username\" value=\"{}\" autocomplete=\"username\" required></label>",
            escape_html(&query)
        ));
        body.push_str("<label>Режим <select name=\"mode\"><option value=\"permanent\">Бессрочно</option><option value=\"duration\" selected>Длительность</option><option value=\"until\">До даты</option></select></label>");
        body.push_str("<label>Длительность <select name=\"duration_seconds\"><option value=\"1800\">30 минут</option><option value=\"3600\" selected>1 час</option><option value=\"28800\">8 часов</option><option value=\"86400\">24 часа</option><option value=\"604800\">7 дней</option></select></label>");
        body.push_str("<label>До (местное время) <input type=\"datetime-local\" name=\"until_local\"></label>");
        body.push_str("<button type=\"submit\">Заблокировать</button></form>");
    }
    body.push_str("<div id=\"write-result\" class=\"notice\" hidden></div>");

    html_response(
        StatusCode::OK,
        page_shell("Блокировки", &info, &body, "blocks", state.hub().latest()),
    )
}

async fn users_json(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    if info.role != Role::Admin {
        return api_json_error(StatusCode::FORBIDDEN, "forbidden", "admin role required");
    }
    let (query, offset, limit) = match list_query(request) {
        Ok(query) => query,
        Err(()) => {
            return api_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "invalid page query",
            );
        }
    };
    match state
        .control
        .request(
            "users",
            json!({"query": query, "offset": offset, "limit": limit}),
        )
        .await
    {
        Ok(value) => json_response(value),
        Err(error) => api_error_response(&error, info.role),
    }
}

async fn blocks_json(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    if info.role != Role::Admin {
        return api_json_error(StatusCode::FORBIDDEN, "forbidden", "admin role required");
    }
    let (query, offset, limit) = match list_query(request) {
        Ok(query) => query,
        Err(()) => {
            return api_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "invalid page query",
            );
        }
    };
    match state
        .control
        .request(
            "blocks",
            json!({"query": query, "offset": offset, "limit": limit}),
        )
        .await
    {
        Ok(value) => json_response(value),
        Err(error) => api_error_response(&error, info.role),
    }
}

async fn user_add(state: &WebState, request: Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, &request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    if info.role != Role::Admin {
        return api_json_error(StatusCode::FORBIDDEN, "forbidden", "admin role required");
    }
    let body: UserWriteBody = match read_json_body(state, request, &info).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    if !valid_web_operation_id(&body.operation_id) {
        return api_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "operation_id must be web- followed by 32 lowercase hex digits",
        );
    }
    let username = body.username.clone();
    let operation_id = body.operation_id.clone();
    let password = zeroize::Zeroizing::new(body.password);
    let password_confirm = zeroize::Zeroizing::new(body.password_confirm);
    if !tokens_equal(password.as_str(), password_confirm.as_str()) {
        return api_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "password confirmation does not match",
        );
    }
    let args = json!({
        "username": body.username,
        "password": password.as_str(),
        "password_confirm": password_confirm.as_str(),
        "operation_id": operation_id,
        "expected_version": body.expected_version,
    });
    let started = Instant::now();
    match state.control.request_write("user.add", args).await {
        Ok(value) => {
            log_write(
                "user.add",
                &value,
                &info,
                Some(&username),
                Some(&operation_id),
                started.elapsed().as_millis(),
            );
            json_response(value)
        }
        Err(error) => {
            log_write_error(
                "user.add",
                &error,
                &info,
                Some(&username),
                Some(&operation_id),
                started.elapsed().as_millis(),
            );
            api_error_response(&error, info.role)
        }
    }
}

async fn user_password(state: &WebState, request: Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, &request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    if info.role != Role::Admin {
        return api_json_error(StatusCode::FORBIDDEN, "forbidden", "admin role required");
    }
    let Some(username) = user_password_path(request.uri().path()) else {
        return api_json_error(StatusCode::NOT_FOUND, "not_found", "user not found");
    };
    let body: PasswordWriteBody = match read_json_body(state, request, &info).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    if !valid_web_operation_id(&body.operation_id) {
        return api_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "operation_id must be web- followed by 32 lowercase hex digits",
        );
    }
    let operation_id = body.operation_id.clone();
    let password = zeroize::Zeroizing::new(body.password);
    let password_confirm = zeroize::Zeroizing::new(body.password_confirm);
    if !tokens_equal(password.as_str(), password_confirm.as_str()) {
        return api_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "password confirmation does not match",
        );
    }
    let args = json!({
        "username": username.clone(),
        "password": password.as_str(),
        "password_confirm": password_confirm.as_str(),
        "operation_id": operation_id,
        "expected_version": body.expected_version,
    });
    let started = Instant::now();
    match state.control.request_write("user.password", args).await {
        Ok(value) => {
            log_write(
                "user.password",
                &value,
                &info,
                Some(&username),
                Some(&operation_id),
                started.elapsed().as_millis(),
            );
            json_response(value)
        }
        Err(error) => {
            log_write_error(
                "user.password",
                &error,
                &info,
                Some(&username),
                Some(&operation_id),
                started.elapsed().as_millis(),
            );
            api_error_response(&error, info.role)
        }
    }
}

async fn block_set(state: &WebState, request: Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, &request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    if info.role != Role::Admin {
        return api_json_error(StatusCode::FORBIDDEN, "forbidden", "admin role required");
    }
    let body: BlockSetBody = match read_json_body(state, request, &info).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.permanent && (body.until.is_some() || body.duration_seconds.is_some()) {
        return api_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "permanent block must not carry an end time",
        );
    }
    let until = if body.permanent {
        None
    } else if let Some(until) = body.until {
        if body.duration_seconds.is_some() || until.trim().is_empty() {
            return api_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "block end time is invalid",
            );
        }
        Some(until)
    } else if let Some(seconds) = body.duration_seconds {
        if seconds == 0 || seconds > 31_536_000 {
            return api_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "block duration is out of range",
            );
        }
        Some(
            (Utc::now() + ChronoDuration::seconds(seconds as i64))
                .to_rfc3339_opts(SecondsFormat::Secs, true),
        )
    } else {
        return api_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "block end time or duration is required",
        );
    };
    let username = body.username.clone();
    let mut args = json!({
        "username": body.username,
        "expected_version": body.expected_version,
        "permanent": body.permanent,
    });
    if let (Some(object), Some(until)) = (args.as_object_mut(), until) {
        object.insert("until".to_owned(), Value::String(until));
    }
    let started = Instant::now();
    match state.control.request_write("block.set", args).await {
        Ok(value) => {
            log_write(
                "block.set",
                &value,
                &info,
                Some(&username),
                None,
                started.elapsed().as_millis(),
            );
            json_response(value)
        }
        Err(error) => {
            log_write_error(
                "block.set",
                &error,
                &info,
                Some(&username),
                None,
                started.elapsed().as_millis(),
            );
            api_error_response(&error, info.role)
        }
    }
}

async fn block_clear(state: &WebState, request: Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, &request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    if info.role != Role::Admin {
        return api_json_error(StatusCode::FORBIDDEN, "forbidden", "admin role required");
    }
    let Some(username) = block_clear_path(request.uri().path()) else {
        return api_json_error(StatusCode::NOT_FOUND, "not_found", "block not found");
    };
    let body: BlockClearBody = match read_json_body(state, request, &info).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let args = json!({
        "username": username.clone(),
        "expected_version": body.expected_version,
    });
    let started = Instant::now();
    match state.control.request_write("block.clear", args).await {
        Ok(value) => {
            log_write(
                "block.clear",
                &value,
                &info,
                Some(&username),
                None,
                started.elapsed().as_millis(),
            );
            json_response(value)
        }
        Err(error) => {
            log_write_error(
                "block.clear",
                &error,
                &info,
                Some(&username),
                None,
                started.elapsed().as_millis(),
            );
            api_error_response(&error, info.role)
        }
    }
}

fn access_edit_button(label: &str, kind: &str, index: usize, rule: &Value) -> String {
    let value = serde_json::to_string(rule).unwrap_or_default();
    format!(
        "<button type=\"button\" class=\"access-edit\" data-access-edit-kind=\"{}\" data-access-edit-index=\"{index}\" data-access-edit=\"{}\">{}</button>",
        escape_html(kind),
        escape_html(&value),
        escape_html(label)
    )
}

fn access_change_button(label: &str, change: &AccessChange) -> String {
    let value = serde_json::to_string(change).unwrap_or_default();
    format!(
        "<button type=\"button\" class=\"access-preview\" data-access-change=\"{}\">{}</button>",
        escape_html(&value),
        escape_html(label)
    )
}

async fn access_page(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return redirect("/login");
    };
    if info.role != Role::Admin {
        return plain(StatusCode::FORBIDDEN, "admin role required");
    }
    let (section, offset, limit) = match access_query(request) {
        Ok(query) => query,
        Err(()) => return plain(StatusCode::BAD_REQUEST, "invalid access query"),
    };
    let config = match state.control.request("config", Value::Null).await {
        Ok(config) => config,
        Err(error) => {
            let body = writer_error_html(&error);
            return html_response(
                StatusCode::OK,
                page_shell("ACL", &info, &body, "access", state.hub().latest()),
            );
        }
    };
    let version = config
        .get("disk_config_version")
        .and_then(Value::as_str)
        .or_else(|| config.get("active_config_version").and_then(Value::as_str))
        .unwrap_or_default()
        .to_owned();
    let active_version = config
        .get("active_config_version")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let page = match state
        .control
        .request(
            "access",
            json!({"section": section, "offset": offset, "limit": limit}),
        )
        .await
    {
        Ok(page) => page,
        Err(error) => {
            let body = writer_error_html(&error);
            return html_response(
                StatusCode::OK,
                page_shell("ACL", &info, &body, "access", state.hub().latest()),
            );
        }
    };
    let source = page
        .get("source_allow")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let rules = page
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let ip_rules = page
        .get("ip_rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let total = page.get("total").and_then(Value::as_u64).unwrap_or(0);
    let ip_default = page
        .get("ip_default")
        .and_then(Value::as_str)
        .unwrap_or("deny");
    let shown = match section.as_str() {
        "source" => source.len(),
        "rules" => rules.len(),
        "ip_rules" => ip_rules.len(),
        _ => 0,
    };
    let mut body = format!(
        "<h1>ACL</h1><input id=\"access-version\" type=\"hidden\" value=\"{}\"><p><a href=\"/access?section=summary\">Сводка</a> · <a href=\"/access?section=source\">Source</a> · <a href=\"/access?section=rules\">Правила</a> · <a href=\"/access?section=ip_rules\">IP-правила</a></p><p>Показано {offset}–{} из {total}.</p>",
        escape_html(&version),
        offset.saturating_add(shown)
    );
    if !version.is_empty() && !active_version.is_empty() && version != active_version {
        body.push_str("<p class=\"state stale\">Таблица показывает активную политику, а изменения применяются к файлу на диске; индексы могут не совпадать — сверьте «До:» в preview.</p>");
    }
    let access_snapshot = state
        .snapshot_value()
        .await
        .ok()
        .and_then(|snapshot| snapshot.get("access").cloned())
        .unwrap_or(Value::Null);
    let rule_count = access_snapshot
        .get("rule_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ip_rule_count = access_snapshot
        .get("ip_rule_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    match section.as_str() {
        "source" => {
            body.push_str("<h2>Source allow</h2>");
            if source.is_empty() {
                body.push_str("<p>Список пуст.</p>");
            } else {
                body.push_str("<table><thead><tr><th>#</th><th>CIDR</th><th>Действие</th></tr></thead><tbody>");
                for (index, value) in source.iter().enumerate() {
                    let global = offset.saturating_add(index);
                    body.push_str("<tr><td>");
                    body.push_str(&global.to_string());
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(&value_text(value)));
                    body.push_str("</td><td>");
                    body.push_str(&access_change_button(
                        "Удалить",
                        &AccessChange::SourceRemove { index: global },
                    ));
                    body.push_str("</td></tr>");
                }
                body.push_str("</tbody></table>");
            }
            body.push_str("<h3>Добавить / заменить</h3>");
            body.push_str("<form data-access-form=\"source\"><label>CIDR <input name=\"value\" required></label><label>Позиция <input name=\"index\" type=\"number\" min=\"0\"></label><button type=\"submit\">Предпросмотр добавления</button></form>");
            body.push_str("<form data-access-form=\"source_replace\"><label>Все CIDR через запятую <textarea name=\"values\" rows=\"3\" cols=\"60\"></textarea></label><button type=\"submit\">Предпросмотр замены</button></form>");
        }
        "rules" => {
            body.push_str("<h2>Правила запросов</h2>");
            if rules.is_empty() {
                body.push_str("<p>Правил нет.</p>");
            } else {
                body.push_str("<table><thead><tr><th>#</th><th>ID</th><th>Action</th><th>Селекторы</th><th>Порядок</th></tr></thead><tbody>");
                for (index, rule) in rules.iter().enumerate() {
                    let global = offset.saturating_add(index);
                    body.push_str("<tr><td>");
                    body.push_str(&global.to_string());
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(&value_text(
                        rule.get("id").unwrap_or(&Value::Null),
                    )));
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(&value_text(
                        rule.get("action").unwrap_or(&Value::Null),
                    )));
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(&value_text(rule)));
                    body.push_str("</td><td>");
                    if global > 0 {
                        body.push_str(&access_change_button(
                            "Выше",
                            &AccessChange::RuleMove {
                                from: global,
                                to: global - 1,
                            },
                        ));
                    }
                    if global.saturating_add(1) < total as usize {
                        body.push_str(&access_change_button(
                            "Ниже",
                            &AccessChange::RuleMove {
                                from: global,
                                to: global + 1,
                            },
                        ));
                    }
                    body.push_str(&access_change_button(
                        "Удалить",
                        &AccessChange::RuleDelete { index: global },
                    ));
                    body.push_str(&access_edit_button("Изменить", "rule", global, rule));
                    body.push_str("</td></tr>");
                }
                body.push_str("</tbody></table>");
            }
            body.push_str("<h3>Создать или изменить правило</h3>");
            body.push_str("<form data-access-form=\"rule\"><label>Индекс для update <input name=\"index\" type=\"number\" min=\"0\"></label><label>ID <input name=\"id\" required></label><label>Action <input name=\"action\" value=\"allow\" required></label><label>Listeners <input name=\"listeners\"></label><label>Sources <input name=\"sources\"></label><label>Methods <input name=\"methods\"></label><label>Ports <input name=\"ports\"></label><label>Users <input name=\"users\"></label><label>Host exact <input name=\"host_exact\"></label><label>Host suffix <input name=\"host_suffix\"></label><button type=\"submit\">Предпросмотр правила</button></form>");
        }
        "ip_rules" => {
            body.push_str("<h2>IP-правила назначения</h2>");
            body.push_str(&format!(
                "<p>ip_default: <strong>{}</strong></p>",
                escape_html(ip_default)
            ));
            body.push_str("<form data-access-form=\"ip_default\"><label>ip_default <select name=\"value\"><option value=\"deny\">deny</option><option value=\"public_only\">public_only</option></select></label><button type=\"submit\">Предпросмотр ip_default</button></form>");
            if ip_rules.is_empty() {
                body.push_str("<p>IP-правил нет.</p>");
            } else {
                body.push_str("<table><thead><tr><th>#</th><th>ID</th><th>Action</th><th>Networks</th><th>Allow special</th><th>Порядок</th></tr></thead><tbody>");
                for (index, rule) in ip_rules.iter().enumerate() {
                    let global = offset.saturating_add(index);
                    body.push_str("<tr><td>");
                    body.push_str(&global.to_string());
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(&value_text(
                        rule.get("id").unwrap_or(&Value::Null),
                    )));
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(&value_text(
                        rule.get("action").unwrap_or(&Value::Null),
                    )));
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(&value_text(
                        rule.get("networks").unwrap_or(&Value::Null),
                    )));
                    body.push_str("</td><td>");
                    body.push_str(&escape_html(&value_text(
                        rule.get("allow_special").unwrap_or(&Value::Null),
                    )));
                    body.push_str("</td><td>");
                    if global > 0 {
                        body.push_str(&access_change_button(
                            "Выше",
                            &AccessChange::IpMove {
                                from: global,
                                to: global - 1,
                            },
                        ));
                    }
                    if global.saturating_add(1) < total as usize {
                        body.push_str(&access_change_button(
                            "Ниже",
                            &AccessChange::IpMove {
                                from: global,
                                to: global + 1,
                            },
                        ));
                    }
                    body.push_str(&access_change_button(
                        "Удалить",
                        &AccessChange::IpDelete { index: global },
                    ));
                    body.push_str(&access_edit_button("Изменить", "ip", global, rule));
                    body.push_str("</td></tr>");
                }
                body.push_str("</tbody></table>");
            }
            body.push_str("<h3>Создать или изменить IP-правило</h3>");
            body.push_str("<form data-access-form=\"ip\"><label>Индекс для update <input name=\"index\" type=\"number\" min=\"0\"></label><label>ID <input name=\"id\" required></label><label>Action <input name=\"action\" value=\"allow\" required></label><label>Networks через запятую <input name=\"networks\"></label><label><input type=\"checkbox\" name=\"allow_special\" value=\"1\"> allow_special</label><button type=\"submit\">Предпросмотр IP-правила</button></form>");
        }
        _ => {
            body.push_str("<h2>Сводка</h2><dl><dt>Source entries</dt><dd>");
            body.push_str(&source.len().to_string());
            body.push_str("</dd><dt>Rules</dt><dd>");
            body.push_str(&rule_count.to_string());
            body.push_str("</dd><dt>IP rules</dt><dd>");
            body.push_str(&ip_rule_count.to_string());
            body.push_str("</dd><dt>IP default</dt><dd>");
            body.push_str(&escape_html(ip_default));
            body.push_str("</dd></dl>");
        }
    }
    body.push_str("<div id=\"access-preview\" class=\"notice\" hidden></div><button id=\"access-apply\" type=\"button\" hidden>Применить предпросмотр</button><div id=\"write-result\" class=\"notice\" hidden></div>");
    html_response(
        StatusCode::OK,
        page_shell("ACL", &info, &body, "access", state.hub().latest()),
    )
}

async fn access_json(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    if info.role != Role::Admin {
        return api_json_error(StatusCode::FORBIDDEN, "forbidden", "admin role required");
    }
    let (section, offset, limit) = match access_query(request) {
        Ok(query) => query,
        Err(()) => {
            return api_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "invalid access query",
            );
        }
    };
    match state
        .control
        .request(
            "access",
            json!({"section": section, "offset": offset, "limit": limit}),
        )
        .await
    {
        Ok(value) => json_response(value),
        Err(error) => api_error_response(&error, info.role),
    }
}

async fn config_page(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return redirect("/login");
    };
    let config = match state.control.request("config", Value::Null).await {
        Ok(config) => project_config(config, info.role),
        Err(error) => {
            let body = writer_error_html(&error);
            return html_response(
                StatusCode::OK,
                page_shell("Конфигурация", &info, &body, "config", state.hub().latest()),
            );
        }
    };
    let generation = config
        .get("generation")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let disk_version = config
        .get("disk_config_version")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let active_version = config
        .get("active_config_version")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut body = format!(
        "<h1>Конфигурация</h1><dl><dt>Активная версия</dt><dd>{}</dd><dt>Версия на диске</dt><dd>{}</dd><dt>Поколение</dt><dd>{}</dd><dt>Активная users-версия</dt><dd>{}</dd><dt>Users на диске</dt><dd>{}</dd><dt>Валидна</dt><dd>{}</dd><dt>Последнее применение</dt><dd>{}</dd></dl>",
        escape_html(active_version),
        escape_html(disk_version),
        generation,
        escape_html(
            config
                .get("active_users_version")
                .and_then(Value::as_str)
                .unwrap_or("—")
        ),
        escape_html(
            config
                .get("disk_users_version")
                .and_then(Value::as_str)
                .unwrap_or("—")
        ),
        escape_html(&value_text(config.get("valid").unwrap_or(&Value::Null))),
        escape_html(&value_text(
            config.get("last_reload").unwrap_or(&Value::Null)
        ))
    );
    if info.role == Role::Admin {
        body.push_str("<dl>");
        if let Some(path) = config.get("config_path").and_then(Value::as_str) {
            body.push_str(&format!(
                "<dt>Config path</dt><dd>{}</dd>",
                escape_html(path)
            ));
        }
        if let Some(path) = config.get("users_path").and_then(Value::as_str) {
            body.push_str(&format!(
                "<dt>Users path</dt><dd>{}</dd>",
                escape_html(path)
            ));
        }
        body.push_str(&format!(
            "<dt>Writable</dt><dd>{}</dd><dt>Last reload</dt><dd>{}</dd>",
            escape_html(&value_text(config.get("writable").unwrap_or(&Value::Null))),
            escape_html(&value_text(
                config.get("last_reload").unwrap_or(&Value::Null)
            ))
        ));
        if let Some(detail) = config.get("detail").and_then(Value::as_str) {
            body.push_str(&format!(
                "<dt>Детали</dt><dd class=\"state stale\">{}</dd>",
                escape_html(detail)
            ));
        }
        body.push_str("</dl>");
        body.push_str(&format!(
            "<input id=\"config-version\" type=\"hidden\" value=\"{}\"><input id=\"config-generation\" type=\"hidden\" value=\"{}\"><h2>Проверка и применение</h2><p><button type=\"button\" data-config-action=\"validate\">Проверить</button> <button type=\"button\" data-config-action=\"apply\">Применить</button></p><div id=\"config-result\" class=\"notice\" hidden></div>",
            escape_html(disk_version),
            generation
        ));
    }
    html_response(
        StatusCode::OK,
        page_shell("Конфигурация", &info, &body, "config", state.hub().latest()),
    )
}

async fn config_json(state: &WebState, request: &Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    match state.control.request("config", Value::Null).await {
        Ok(value) => json_response(project_config(value, info.role)),
        Err(error) => api_error_response(&error, info.role),
    }
}

async fn access_preview(state: &WebState, request: Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, &request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    if info.role != Role::Admin {
        return api_json_error(StatusCode::FORBIDDEN, "forbidden", "admin role required");
    }
    let body: AccessWriteBody = match read_json_body(state, request, &info).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let mut args = json!({"change": body.change});
    if let (Some(object), Some(version)) = (args.as_object_mut(), body.expected_version)
        && !version.is_empty()
    {
        object.insert("expected_version".to_owned(), Value::String(version));
    }
    match state.control.request("access.preview", args).await {
        Ok(value) => json_response(value),
        Err(error) => api_error_response(&error, info.role),
    }
}

async fn access_apply(state: &WebState, request: Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, &request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    if info.role != Role::Admin {
        return api_json_error(StatusCode::FORBIDDEN, "forbidden", "admin role required");
    }
    let body: AccessWriteBody = match read_json_body(state, request, &info).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Some(expected_version) = body.expected_version else {
        return api_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "expected_version is required",
        );
    };
    let args = json!({"change": body.change, "expected_version": expected_version});
    let started = Instant::now();
    match state.control.request_write("access.apply", args).await {
        Ok(value) => {
            log_write(
                "access.apply",
                &value,
                &info,
                None,
                None,
                started.elapsed().as_millis(),
            );
            write_outcome_response(value)
        }
        Err(error) => {
            log_write_error(
                "access.apply",
                &error,
                &info,
                None,
                None,
                started.elapsed().as_millis(),
            );
            api_error_response(&error, info.role)
        }
    }
}

async fn config_validate(state: &WebState, request: Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, &request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    if info.role != Role::Admin {
        return api_json_error(StatusCode::FORBIDDEN, "forbidden", "admin role required");
    }
    let _body: EmptyBody = match read_json_body(state, request, &info).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let started = Instant::now();
    match state
        .control
        .request_write("config.validate", Value::Null)
        .await
    {
        Ok(value) => {
            log_operation(
                "config.validate",
                reload_result_name(&value),
                &info,
                started.elapsed().as_millis(),
            );
            json_response(value)
        }
        Err(error) => {
            log_write_error(
                "config.validate",
                &error,
                &info,
                None,
                None,
                started.elapsed().as_millis(),
            );
            api_error_response(&error, info.role)
        }
    }
}

async fn config_apply(state: &WebState, request: Request<Incoming>) -> Response<WebBody> {
    let Some((_, info)) = session(state, &request) else {
        return api_json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "authentication required",
        );
    };
    if info.role != Role::Admin {
        return api_json_error(StatusCode::FORBIDDEN, "forbidden", "admin role required");
    }
    let body: ConfigApplyBody = match read_json_body(state, request, &info).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let args = json!({
        "expected_version": body.expected_version,
        "expected_generation": body.expected_generation,
    });
    let started = Instant::now();
    match state.control.request_write("config.apply", args).await {
        Ok(value) => {
            log_write(
                "config.apply",
                &value,
                &info,
                None,
                None,
                started.elapsed().as_millis(),
            );
            write_outcome_response(value)
        }
        Err(error) => {
            log_write_error(
                "config.apply",
                &error,
                &info,
                None,
                None,
                started.elapsed().as_millis(),
            );
            api_error_response(&error, info.role)
        }
    }
}

fn reload_result_name(value: &Value) -> &'static str {
    if value.get("Valid").is_some() {
        "valid"
    } else if value.get("Invalid").is_some() {
        "invalid"
    } else if value.get("RestartRequired").is_some() {
        "restart_required"
    } else if value.get("Conflict").is_some() {
        "conflict"
    } else if value.get("Busy").is_some() {
        "busy"
    } else if value.get("TimedOut").is_some() {
        "timeout"
    } else if value.get("Cancelled").is_some() {
        "cancelled"
    } else if value.get("ShuttingDown").is_some() {
        "shutting_down"
    } else {
        "internal"
    }
}

fn log_operation(op: &str, result: &str, info: &SessionInfo, duration_ms: u128) {
    eprintln!(
        "{}",
        write_log_line(op, result, info, None, None, duration_ms)
    );
}

fn error_code_name(error: &ApiError) -> String {
    serde_json::to_value(error.code)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "internal".to_owned())
}

fn write_log_line(
    op: &str,
    result: &str,
    info: &SessionInfo,
    username: Option<&str>,
    operation_id: Option<&str>,
    duration_ms: u128,
) -> String {
    let user = username
        .map(safe_log_value)
        .unwrap_or_else(|| "-".to_owned());
    let operation = operation_id
        .map(safe_log_value)
        .unwrap_or_else(|| "-".to_owned());
    format!(
        "angara-web: class={op} result={result} initiator={} role={} user={user} operation_id={operation} duration_ms={duration_ms}",
        safe_log_value(&info.username),
        info.role.as_str()
    )
}

fn log_write(
    op: &str,
    value: &Value,
    info: &SessionInfo,
    username: Option<&str>,
    operation_id: Option<&str>,
    duration_ms: u128,
) {
    let state = value
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    eprintln!(
        "{}",
        write_log_line(op, state, info, username, operation_id, duration_ms)
    );
}

fn log_write_error(
    op: &str,
    error: &ApiError,
    info: &SessionInfo,
    username: Option<&str>,
    operation_id: Option<&str>,
    duration_ms: u128,
) {
    let code = error_code_name(error);
    eprintln!(
        "{}",
        write_log_line(op, &code, info, username, operation_id, duration_ms)
    );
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
    let admin_nav = if info.role == Role::Admin {
        "<a href=\"/users\">Пользователи</a><a href=\"/blocks\">Блокировки</a><a href=\"/access\">ACL</a>"
    } else {
        ""
    };
    format!(
        r#"<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Angara · {title}</title><link rel="stylesheet" href="/static/app.css"></head>
<body data-screen="{screen}" data-cursor="{cursor}"><header><strong>Angara</strong><nav><a href="/overview">Обзор</a><a href="/routes">Входы</a><a href="/connections">Соединения</a>{admin_nav}<a href="/config">Конфигурация</a><a href="/events">События</a></nav>
<span class="who">{} · {}</span><form method="post" action="/logout"><input type="hidden" name="csrf" value="{}"><button type="submit">Выйти</button></form></header>
<main><p id="freshness" class="stale" hidden></p>{}</main><script src="/static/app.js" defer></script></body></html>"#,
        escape_html(&info.username),
        info.role.as_str(),
        escape_html(&info.csrf),
        body,
        cursor = cursor,
        admin_nav = admin_nav,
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
        ErrorCode::InvalidRequest | ErrorCode::UnsupportedVersion => StatusCode::BAD_REQUEST,
        ErrorCode::InvalidCandidate => StatusCode::UNPROCESSABLE_ENTITY,
        ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::Conflict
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
            "__angaraPendingDraft",
            "__angaraHoldResult",
            "formDraft",
            "refreshOperationId",
            "Сохранено на диске",
            "Требуется перезапуск",
            "unknown_result",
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
    fn write_log_line_has_initiator_role_result_and_no_secret() {
        let info = SessionInfo {
            username: "operator".to_owned(),
            role: Role::Admin,
            csrf: "csrf-token".to_owned(),
        };
        let line = write_log_line(
            "user.add",
            "conflict",
            &info,
            Some("carol"),
            Some("web-0123456789abcdef0123456789abcdef"),
            17,
        );
        assert!(line.contains("class=user.add"), "{line}");
        assert!(line.contains("result=conflict"), "{line}");
        assert!(line.contains("initiator=operator"), "{line}");
        assert!(line.contains("role=admin"), "{line}");
        assert!(line.contains("user=carol"), "{line}");
        assert!(line.contains("duration_ms=17"), "{line}");
        assert!(!line.to_ascii_lowercase().contains("password"), "{line}");
    }

    #[test]
    fn writer_validation_and_internal_errors_match_http_contract() {
        let invalid = api_error_response(
            &ApiError::new(ErrorCode::InvalidRequest, "bad request"),
            Role::Admin,
        );
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        let candidate = api_error_response(
            &ApiError::new(ErrorCode::InvalidCandidate, "candidate"),
            Role::Admin,
        );
        assert_eq!(candidate.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let internal =
            api_error_response(&ApiError::new(ErrorCode::Internal, "internal"), Role::Admin);
        assert_eq!(internal.status(), StatusCode::INTERNAL_SERVER_ERROR);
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
