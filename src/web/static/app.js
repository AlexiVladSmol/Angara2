(() => {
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
  const unknownOutcome = () => ({
    text: "Результат неизвестен: проверьте объект и версию, повторяйте только вручную.",
    ok: false,
    hold: true,
    applied: false,
  });
  const outcomeForWrite = (data) => {
    if (!data || typeof data !== "object" || (!data.state && !data.code)) {
      return unknownOutcome();
    }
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
  // The writer caches by operation_id, op and username, not by password.
  // Changing a password starts a new intent, so it must not reuse a cached
  // result for the previous password.
  document.querySelectorAll('form[data-api] input[type="password"]').forEach((input) => {
    input.addEventListener("input", () => refreshOperationId(input.form));
  });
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
