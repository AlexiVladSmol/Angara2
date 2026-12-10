# M12. Web-панель Angara: контракт и макеты

Статус: **контракт 12.1; реализация 12.2–12.7 отдельными PR**.
Родительский Issue: [#27](https://github.com/AlexiVladSmol/Angara2/issues/27).
Дочерние задачи: [#28](https://github.com/AlexiVladSmol/Angara2/issues/28) (этот документ),
[#29](https://github.com/AlexiVladSmol/Angara2/issues/29), [#30](https://github.com/AlexiVladSmol/Angara2/issues/30),
[#31](https://github.com/AlexiVladSmol/Angara2/issues/31), [#32](https://github.com/AlexiVladSmol/Angara2/issues/32),
[#33](https://github.com/AlexiVladSmol/Angara2/issues/33), [#34](https://github.com/AlexiVladSmol/Angara2/issues/34).

Документ фиксирует проверяемый контракт M12 до реализации. Код, unit-ы и
статические ресурсы в 12.1 не меняются. Числовые значения, помеченные
«предложение», должны быть подтверждены на ревью 12.1; после подтверждения
они становятся частью контракта.

## 1. Цель и границы

M12 — обязательный этап. Администратор открывает локальную web-панель,
видит состояние работающего прокси и выполняет те же операции с
пользователями, блокировками, ACL и конфигурацией, что и в TUI. Изменение
из браузера видно в открытом TUI, изменение из TUI — в браузере. Обе панели
различают «Проверено», «Сохранено на диске», «Применено», «Отклонено»,
«Требуется перезапуск» и «Результат неизвестен».

M12 не является условием готовности v0.1. После реализации M12 получает
отдельный milestone/релиз; это не меняет требования v0.1 и не включает
публикацию панели в интернет.

Вне M12:

- публикация панели в интернет, reverse proxy и multi-server management;
- SSO, LDAP, внешние identity providers;
- управление произвольным TOML, произвольные операции writer-а;
- рестарт прокси из браузера;
- автоматическая генерация TLS-сертификата без явного решения о зависимости;
- управление соединениями (в API v1 нет операции закрытия соединения).

## 2. Компоненты и границы доверия

| Компонент | Ответственность | Что не делает |
| --- | --- | --- |
| Прокси M11 | Авторитетные данные, ACL, users, соединения, reload | Не принимает HTTP из браузера |
| `angara-control.service` (writer) | Единственная запись TOML, проверка версии, атомарная замена, подтверждение применения | Не доверяет браузеру и не принимает произвольные пути/op |
| `angara-web.service` | HTTPS-вход, сессии, роли, CSRF, типизированный адаптер API v1, SSE-fanout | Не получает root, не читает `/etc/angara`, не имеет прямого доступа к `control-read.sock` |
| Браузер | Семантический HTML/CSS/JS, отображение и ввод | Не выбирает сокет, `op`, путь файла или произвольный writer-запрос |

Браузер работает только с same-origin HTTPS. Web-служба обращается к
публичному `/run/angara/control.sock` как локальный клиент; браузер не
получает Unix-сокет и не формирует JSONL API v1 напрямую. TUI остаётся
отдельным локальным клиентом того же публичного сокета.

**Граница безопасности.** Web-процесс входит в `angara-admin`, поэтому его
компрометация эквивалентна компрометации администратора writer-а. Роль
«Наблюдатель» ограничивает интерфейс и ответы web-службы, но не защищает от
RCE web-процесса. Это ограничение фиксируется в документации и тестах.

## 3. Bind, TLS и доступ

### 3.1. Bind

Web-служба читает отдельный конфиг `/etc/angara-web/web.toml`
(`root:angara-web 0640`). IP и порт настраиваются; по умолчанию
`127.0.0.1:7029`.

```toml
schema_version = 1

[server]
# Числовой IPv4/IPv6 без hostname. Wildcard 0.0.0.0/:: запрещён.
bind = "127.0.0.1:7029"

[tls]
cert_chain_file = "/etc/angara-web/tls/panel-chain.pem"
private_key_file = "/etc/angara-web/tls/panel-key.pem"
```

- Допустимы только адреса, назначенные интерфейсам системы; wildcard
  `0.0.0.0` и `::` запрещены, чтобы случайно не открыть панель в сеть.
- Порт — целое `1024..=65535`; порт ниже 1024 требует
  `CAP_NET_BIND_SERVICE`, которого у службы нет, и отклоняется на старте.
- Адрес по умолчанию — loopback. Адрес не из loopback разрешён, но при
  старте пишется предупреждение; ограничение доступа — задача firewall
  администратора. Как посмотреть адреса: `ip -br addr`.
- Несуществующий, занятый или недоступный адрес: `angara-web.service` не
  стартует; proxy и TUI работают. Ошибка содержит bind и errno, без секретов.
- Host/Origin allow-list строится из фактического bind: authority
  `<ip>:<port>`; для IPv6 — `[<ip>]:<port>`; для loopback дополнительно
  разрешается `localhost:<port>` (см. TLS SAN). Никаких wildcard/подстановок
  из заголовков.

### 3.2. TLS

TLS обязателен. HTTP-fallback и автоматический redirect с HTTP нет: на
порту принимается только TLS; обычный HTTP-запрос завершается ошибкой TLS.

- TLS 1.2/1.3, rustls, ALPN `http/1.1`; HTTP/2 не включается в первой
  версии.
- Сертификат должен содержать SAN для фактического bind IP. Для
  `127.0.0.1` обязательны `IP:127.0.0.1` и `DNS:localhost`; для `::1` —
  `IP:0:0:0:0:0:0:0:1` (полная IPv6-запись) и `DNS:localhost`.
- Для не-loopback адреса добавляется IP SAN; DNS SAN — по желанию
  администратора, если он обращается по имени.
- Файлы: каталог `0750 root:angara-web`; chain `0640
  root:angara-web`; key `0640 root:angara-web` (отдельная группа
  `angara-web`, других членов нет). Key не читается из `/etc/angara`.
- Отсутствие, просрочка, несоответствие SAN или ошибка загрузки key:
  web-служба не стартует, proxy/TUI не затрагиваются. В журнал пишется
  безопасная причина.
- Замена сертификата: заменить файлы и перезапустить `angara-web.service`;
  reload TLS в первой версии не обещается.
- Для SSH local forwarding используется адрес из bind:
  `ssh -L 7029:127.0.0.1:7029 user@server` (для другого порта — свой).
  Локальный порт туннеля должен совпадать с портом панели: иначе браузер
  отправит `Host: 127.0.0.1:<другой-порт>` и получит `400`. Браузер открывает
  `https://127.0.0.1:7029/`; CA должен быть доверен браузеру.

Пример локального CA и сертификата для `127.0.0.1` (выполнять в защищённом
каталоге; ключи не коммитить):

```sh
umask 077
openssl req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes \
  -keyout panel-ca.key -out panel-ca.pem \
  -subj "/CN=Angara M12 local CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

cat >panel.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
EOF

openssl req -newkey rsa:3072 -sha256 -nodes \
  -keyout panel-key.pem -out panel.csr \
  -subj "/CN=127.0.0.1"
openssl x509 -req -sha256 -days 825 -in panel.csr \
  -CA panel-ca.pem -CAkey panel-ca.key -CAcreateserial \
  -extfile panel.ext -out panel-chain.pem

# Для другого IP заменить SAN в panel.ext на IP:<адрес> (и DNS при необходимости).
```

Установка:

```sh
sudo install -d -m 0750 -o root -g angara-web /etc/angara-web/tls
sudo install -m 0640 -o root -g angara-web panel-chain.pem \
  /etc/angara-web/tls/panel-chain.pem
sudo install -m 0640 -o root -g angara-web panel-key.pem \
  /etc/angara-web/tls/panel-key.pem
```

CA `panel-ca.pem` импортируется в доверенные корни браузера/ОС. При
использовании другого адреса или имени SAN и `bind` должны совпадать.

## 4. Web-учётки и CLI

Web-учётки полностью отделены от proxy users. Файл:
`/etc/angara-web/accounts.toml`, `root:angara-web 0640`; каталог
`/etc/angara-web` `0750 root:angara-web`.

```toml
version = 1

[[accounts]]
username = "operator"
password_hash = "$argon2id$..."
role = "admin"        # admin | observer
```

- Не более 64 учётных записей; username `1..=64` ASCII
  `[A-Za-z0-9._-]`, без дублей; role только `admin`/`observer`.
- Пароль: Argon2id, те же ограничения длины/NFC и zeroization, что в
  `auth`; PHC никогда не возвращается и не журналируется.
- Пустой/отсутствующий файл: вход закрыт, страница сообщает «вход не
  настроен»; web-админ не создаётся автоматически.
- Атомарная запись под `<path>.lock`, временный файл в том же каталоге,
  `fsync`, `rename`, сохранение owner/group/mode. Ошибка записи не оставляет
  частичный файл.
- CLI (root-only, имена фиксируются здесь):

```text
angara web user add    --username <name> --role admin|observer
angara web user passwd --username <name>
angara web user role   --username <name> --role admin|observer
angara web user revoke --username <name>
angara web user list
```

Пароль читается скрыто из TTY дважды. Для автоматизированных тестов
допускается явный `--password-stdin`, но не argv/env. Команда не печатает
пароль/PHC. После успешной записи CLI посылает `SIGHUP` активной
`angara-web.service`; если служба не запущена, изменения применяются при
следующем старте. Ошибка `SIGHUP` не откатывает уже сохранённый файл, но
печатается; web-служба при следующем старте прочитает новый файл.
- Смена пароля, понижение роли и revoke аннулируют все сессии и SSE этой
  учётной записи. Ошибка разбора файла при reload: web закрывает вход и
  аннулирует все сессии (fail closed); старая копия не продолжает
  действовать.
- Журнал CLI: username (web-логин), действие, результат; без пароля/PHC.

## 5. Сессии, CSRF и HTTP-политика

### 5.1. Сессии

- Session id — 32 случайных байта; cookie
  `__Host-angara_session`, `Secure; HttpOnly; SameSite=Strict; Path=/`,
  без `Domain`. Сервер хранит хэш id, не raw cookie.
- Ротация id при успешном входе; logout, истечение, смена пароля/роли/
  revoke, рестарт web-службы аннулируют сессию.
- Idle timeout 30 минут; absolute 8 часов. Активность продлевают обычные
  авторизованные HTTP-запросы; SSE/heartbeat idle не продлевают.
- Не более 8 сессий на учётную запись и 64 всего; bounded map; cleanup
  каждую минуту. При превышении лимита учётной записи вытесняется самая
  старая её сессия (SSE закрывается); новый вход не блокируется. Чужие
  сессии не вытесняются.
- Проверка пароля выполняется в `spawn_blocking` под общим семафором:
  `web.auth.max_verifying` = 1 по умолчанию (допустимо 1–2). Если семафор
  занят, запрос получает `429`/`503` без неограниченной очереди; Argon2id не
  запускается в async-потоке. Для неизвестного логина выполняется фиктивная
  проверка против фиксированного dummy-PHC с теми же параметрами, чтобы не
  раскрывать существование учётки по времени и не делать ранний return.
- Login rate limit (предложение): неудачи считаются по паре
  `(username, client address)`, 5/минуту на пару и 20/минуту на службу;
  затем `429` с `Retry-After`. Состояние ограничено и очищается; lockout
  только по учётной записи не применяется. Одинаковое сообщение для «нет
  пользователя» и «неверный пароль»; username не пишется в журнал.
- Login CSRF: перед входом сервер выдаёт короткоживущий (5 минут)
  одноразовый CSRF-токен в `__Host-angara_login`, `Secure; HttpOnly;
  SameSite=Strict`; hidden-поле формы проверяется постоянно-временным
  сравнением. После входа токен заменяется.
- CSRF для изменяющих запросов: заголовок `X-CSRF-Token` (fetch) или
  hidden-поле (form), привязан к сессии; отсутствие/несовпадение — `403`
  до writer-а. GET не меняет состояние.

### 5.2. Host/Origin/CORS

- `Host` обязателен и должен точно совпадать с authority из bind; для
  loopback дополнительно `localhost:<port>`. Другие Host — `400` до
  маршрутизации.
- Для POST `Origin` обязателен и должен точно совпадать с
  `https://<authority>`; отсутствие/несовпадение — `403`. Для GET Origin не
  требуется, Host проверяется всегда.
- `Forwarded`, `X-Forwarded-*`, `X-Real-IP` не доверяются и не влияют на
  проверки. CORS не включён: нет `Access-Control-Allow-Origin`, `OPTIONS`
  отклоняется (`405`), same-origin only.
- Методы: `GET`, `POST`; остальные — `405` с `Allow`. `HEAD` в первой
  версии не обещается.

### 5.3. Заголовки и CSP

Для HTML/JSON API:

```text
Cache-Control: no-store
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: same-origin
Content-Security-Policy: default-src 'self'; script-src 'self';
  style-src 'self'; img-src 'self' data:; connect-src 'self';
  frame-ancestors 'none'; base-uri 'none'; object-src 'none';
  form-action 'self'
```

- Только локальные CSS/JS, без inline script/style, CDN, внешних шрифтов и
  `eval`. Версионированные ресурсы; для них допустим
  `Cache-Control: public, max-age=31536000, immutable`.
- Все значения из API/ошибок/событий выводятся как текст (`textContent`),
  не через `innerHTML`. HTML-шаблоны экранируют поля.
- Ошибки не содержат stack trace, путей, PHC, паролей, cookie/CSRF,
  заголовков авторизации, полных URL и тел.

### 5.4. Лимиты (предложение; подтвердить в 12.1)

| Параметр | Значение |
| --- | --- |
| Заголовки запроса | 16 KiB |
| Строка запроса | 8 KiB |
| Тело запроса | 64 KiB |
| JSON-ответ API | 64 KiB (лимит M11) |
| Одновременные HTTP-соединения web | 128 |
| Сессии | 64 всего; 8 на учётку, при превышении вытесняется самая старая сессия этой учётки |
| Проверка пароля | 1–2 одновременно (`web.auth.max_verifying`, default 1), очередь 0 |
| Login failures | 5/мин на пару `(username, client address)`; 20/мин на службу |
| SSE | 1 на сессию; 64 всего |
| Очередь SSE на сессию | 32 события |
| Общий SSE-буфер web | 512 событий (не больше кольца M11) |
| Web→writer | 1 подписка + до 4 одновременных запросов |
| Таймаут заголовков | 5 s |
| Таймаут запроса | 10 s (write — по API, до 75 s) |
| Idle/absolute сессии | 30 min / 8 h |
| Heartbeat SSE | 15 s |

При `busy`/переполнении web возвращает безопасную ошибку/закрывает SSE и
не блокирует writer или другие сессии.

### 5.5. Журнал web-службы

Web-служба пишет в journald безопасную запись: web-логин инициатора,
`operation_id` (если есть), класс операции (`read`/`login`/`user.add`/
`block.set`/`access.apply`/`config.apply` и т.п.), роль, безопасный
результат (`applied`/`conflict`/`rejected`/`unknown`/HTTP-класс), длительность
и, при необходимости, безопасный код ошибки. Writer видит все web-операции
от одного UID, поэтому `web-` префикс и журнал web-службы нужны для
корреляции; session id/cookie/CSRF в журнал не попадают. Пароли, PHC,
тела запросов, URL с query, заголовки авторизации, TLS-ключи и приватные
адреса инфраструктуры не журналируются. Логи ограничены по размеру и
очищаются journald; web не создаёт неограниченный файл журнала.

## 6. Маршруты и API web-службы

Браузер видит только перечисленные маршруты. Web-адаптер не принимает
`op`, путь сокета, путь файла или произвольный JSONL из браузера.

| Метод | Маршрут | Назначение | Роль |
| --- | --- | --- | --- |
| GET | `/login` | форма входа | до входа |
| POST | `/login` | вход + login CSRF | до входа |
| POST | `/logout` | выход + CSRF | любая сессия |
| GET | `/` | redirect на `/overview` | сессия |
| GET | `/overview` | обзор/ресурсы | observer/admin |
| GET | `/routes` | listeners/egress/routing | observer/admin |
| GET | `/connections` | соединения | observer/admin |
| GET | `/users` | пользователи | admin |
| GET | `/blocks` | блокировки | admin |
| GET | `/access` | ACL | admin |
| GET | `/config` | конфигурация | observer/admin (проекция) |
| GET | `/events` | лента событий | observer/admin |
| GET | `/api/snapshot` | снимок | сессия |
| GET | `/api/connections` | страница соединений | сессия |
| GET | `/api/users` | страница users | admin |
| GET | `/api/blocks` | страница blocks | admin |
| GET | `/api/access` | ACL | admin |
| GET | `/api/config` | config state | сессия |
| GET | `/api/events` | SSE | сессия |
| POST | `/api/users` | `user.add` | admin |
| POST | `/api/users/:username/password` | `user.password` | admin |
| POST | `/api/blocks` | `block.set` | admin |
| POST | `/api/blocks/:username/clear` | `block.clear` | admin |
| POST | `/api/access/preview` | `access.preview` | admin |
| POST | `/api/access/apply` | `access.apply` | admin |
| POST | `/api/config/validate` | `config.validate` | admin |
| POST | `/api/config/apply` | `config.apply` | admin |
| GET | `/static/*` | версионированные ресурсы | до входа/сессия |

Правила:

- query только `query`, `offset`, `limit`, `section`; для `/api/events`
  дополнительно `cursor` (неотрицательный integer) или `Last-Event-ID`;
  limit ≤ 100; неизвестные параметры — `400`.
- `POST` принимает только `application/json` (формы login —
  `application/x-www-form-urlencoded`) и требует CSRF/Origin.
- Ответы API — JSON с безопасными DTO; ошибки — `{code,message,fields?,
  current_version?, current_generation?, saved?}`; `message` безопасный.
- `config.apply` передаёт `expected_version` и `expected_generation`;
  `config.validate` — только чтение.
- `operation_id` для `user.add`/`user.password` генерирует web-служба:
  `web-` + 32 lowercase hex (128-bit random), уникальный на попытку. Повтор
  с тем же id допустим только для восстановления неизвестного ответа;
  после смены `instance_id`/10 минут/рестарта writer-а автоматический повтор
  запрещён.
- `saved`/`rejected`/`restart_required`/`conflict`/`unknown` передаются
  без подмены на «успех»; браузер показывает действующую версию.

### 6.1. Экран → операция → роль → результат

| Экран | Операция API v1 | Роль | Результат в UI |
| --- | --- | --- | --- |
| Вход/сессия | `login`/`logout` (web) | до входа/сессия | cookie/CSRF или безопасная ошибка |
| Обзор | `snapshot`, `status` | observer/admin | состояние, поколение, счётчики, свежесть |
| Входы и маршруты | `snapshot`/`status` (проекция) | observer/admin | ID/transport; bind/egress — admin |
| Соединения | `connections` | observer/admin | страницы; завершение выбранной строки только отображается |
| Пользователи | `users`, `user.add`, `user.password` | admin | `WriteOutcome`, conflict/unknown |
| Блокировки | `blocks`, `block.set`, `block.clear` | admin | `WriteOutcome`, 407/200 на реальном запросе |
| Доступ | `access`, `access.preview`, `access.apply` | admin | preview и `applied`/конфликт |
| Конфигурация | `config`, `config.validate`, `config.apply` | observer (read)/admin | `ReloadOutcome`/`WriteOutcome`, restart-required |
| События | `events`, `subscribe`/SSE | observer/admin | отфильтрованное событие/resync |

### 6.2. Ошибки web → HTTP

| API `code` | HTTP | Примечание |
| --- | --- | --- |
| `invalid_request` | 400 | поля/формат |
| `unsupported_version` | 400 | внутренний протокол |
| `unauthorized` (web login/role) | 401/403 | 401 до входа, 403 роль |
| `unauthorized` (writer peer) | 503 | ошибка установки: `angara-web` не в `angara-admin`; журнал, без повтора |
| `not_found` | 404 | объект/страница |
| `conflict` | 409 | expected version/generation |
| `invalid_candidate` | 422 | кандидат отклонён |
| `restart_required` | 409 | активна прежняя политика |
| `unknown_result` | 409 | сверить версии, не повторять автоматически |
| `busy` | 429/503 | `Retry-After` |
| `too_large` | 413 | лимит |
| `timeout` | 504 | writer/операция |
| `unavailable` | 503 | writer/proxy |
| `resync_required` | 409 | нужен снимок |
| `shutting_down` | 503 | остановка |
| `internal` | 500 | без деталей |

### 6.3. Матрица ролей и полей

Фильтрация выполняется **на сервере** до сериализации и до SSE. Скрытое
поле не должно появляться в JSON, HTML, SSE или ошибке.

| Объект/поле | Observer | Admin |
| --- | --- | --- |
| `snapshot.api_version`, `generation`, `config_version`, `users_version`, `event_cursor` | да | да |
| `snapshot.instance_id` | нет | да |
| `snapshot.status.lifecycle`, generation, счётчики, limits, uptime, workers | да | да |
| `snapshot.status.listeners[].bind`, `egress[].bind_ip` | нет | да |
| `snapshot.status.listeners[].id/transport`, `egress[].id/mode` | да | да |
| `snapshot.access.source_allow`, rules details | нет | да |
| `snapshot.access.rule_count/ip_rule_count/ip_default` | да | да |
| `snapshot.routing.default_egress`, `rule_count` | да | да |
| `snapshot.routing.default_parent` | нет | да |
| `snapshot.user_count`, `block_count`, `connection_count` | да (агрегат) | да |
| `snapshot.config_path`, `users_path` | нет | да |
| `snapshot.writable` | нет | да |
| `connections` (id/listener/transport/state/duration/requests) | да | да |
| `users`/`blocks` (строки, логины, сроки) | `403` | да |
| `access` rules/ip_rules/source | `403`; только summary counts | да |
| `config.active/disk versions`, generation, last_reload, valid | да | да |
| `config.config_path/users_path`, `detail` | нет | да |
| `events` kind/cursor/at/generation | да | да |
| `events.username`, `events.detail`, users-specific fields | нет | да |
| ошибки: `code`, безопасный `message` | да | да |
| ошибки: `fields`, `current_version`, `current_generation`, `saved` | нет | да |

Если владелец решит иначе, матрица меняется отдельным решением; UI не может
расширять права. Для observer скрытые страницы возвращают `403`, а не пустой
список, чтобы не имитировать отсутствие данных.

### 6.4. Контрактные примеры

Успешная запись `user.add` (пароль — синтетический placeholder):

```json
POST /api/users
{"username":"alice","password":"<synth>","password_confirm":"<synth>",
 "operation_id":"web-0123456789abcdef0123456789abcdef","expected_version":"sha256:aaaa"}

200 {"state":"applied","saved":true,"version":"sha256:bbbb",
     "generation":43,"applied":true}
```

Конфликт версии — `409`, запись не выполнена:

```json
{"code":"conflict","message":"file changed since the form was opened",
 "current_version":"sha256:cccc","current_generation":43}
```

`invalid_candidate` — `422`, файл не заменён:

```json
{"code":"invalid_candidate","message":"candidate rejected by validator",
 "fields":["access.rules[2].ports"]}
```

`restart_required` — `409`, активна прежняя политика:

```json
{"code":"restart_required","message":"listener change requires restart",
 "current_version":"sha256:dddd","current_generation":43}
```

`unknown_result` — `409`, запись могла произойти; автоматического повтора нет:

```json
{"code":"unknown_result","message":"answer lost after possible write",
 "saved":true,"current_version":"sha256:eeee","current_generation":43}
```

Успешный HTTP-ответ writer-а с `state=unknown` — `200`, но **не успех**:

```json
200 {"state":"unknown","saved":true,"version":"sha256:eeee",
     "generation":43,"applied":false}
```

Обработка `state=unknown` и ошибки `unknown_result` одинакова: сверка
версий/объекта, без автоматического повтора.

Потеря ответа и повтор:

1. API принимает повтор с тем же `operation_id`, если клиент отправляет
   тот же самый запрос: writer помнит id ≤10 минут в пределах одного
   `instance_id`. Повтор с тем же id и payload возвращает сохранённый
   результат; после смены instance или окна — только явная новая операция.
2. Web-панель после «результат неизвестен» сверяет `users_version`/
   `config_version` и объект. Поля паролей очищаются после ответа, поэтому
   новый ввод пароля создаёт новый `operation_id`: панель не повторяет
   старый id автоматически. Если первая запись уже прошла, повтор с прежним
   `expected_version` даёт `conflict`; оператор обновляет страницу и сверяет
   пользователя. Пароль в неоднозначном случае не восстанавливается.

### 6.5. `WriteOutcome.state` → HTTP → UI

| `state` | HTTP | Статус в UI |
| --- | --- | --- |
| `checked` | 200 | «Проверено»; записи нет |
| `saved` | 200 | «Сохранено на диске, не применено» |
| `applied` | 200 | «Применено» только при `applied=true` |
| `rejected` | 200 | «Отклонено»; показать причину/версию |
| `restart_required` | 200 | «Требуется перезапуск»; активна прежняя политика |
| `conflict` | 409 | «Конфликт»; не перезаписывать |
| `unknown` | 200 | «Результат неизвестен»; сверка, без автоповтора |

**Правило:** `200` сам по себе не означает успех. «Применено» показывается
только при `state=applied` и `applied=true`; для `saved`/`rejected`/
`restart_required`/`unknown` UI показывает соответствующее состояние. Ответ
`200` с `state=unknown` и ошибка `unknown_result` обрабатываются одинаково:
сверка версий/объекта и явное решение оператора.

## 7. SSE и синхронизация

### 7.1. Схема

- Одна upstream-подписка `subscribe` на web-службу; fanout всем
  авторизованным сессиям.
- Web-служба хранит ограниченное кольцо последних событий (не больше
  кольца M11, 512) и один общий снимок/версии.
- Каждая сессия имеет свой cursor. `Last-Event-ID` (или `?cursor=`) выбирает
  позицию; если cursor вне кольца — `resync`.
- При `resync_required`, переполнении очереди, смене `instance_id`,
  рестарте writer-а/прокси web делает **один** запрос снимка на службу,
  обновляет общий снимок и рассылает всем сессиям `resync`/safe snapshot.
  Число запросов к writer не растёт с числом вкладок.
- Медленная сессия: очередь 32; при переполнении SSE закрывается, клиент
  переподключается и получает `resync`; остальные сессии не блокируются.
- Heartbeat — комментарий `: keepalive` каждые 15 s; `retry: 3000`.
- Смена роли/revoke/logout/истечение/рестарт web закрывает SSE.
- `instance_id` меняется → все данные помечаются устаревшими; страницы
  перезапрашиваются после снимка.

### 7.2. Формат

```text
event: event
id: 43
data: {"cursor":43,"kind":"users_saved","at":"2026-11-29T10:00:00Z","generation":42}

event: resync
data: {"reason":"cursor_too_old"}
```

Поля `username`/`detail` для observer вырезаются до отправки. Секреты,
пароли, PHC, cookie и CSRF в SSE не попадают.

## 8. Сценарии и состояния

### 8.1. Первый вход

1. `GET /login` выдаёт login CSRF и форму.
2. `POST /login` проверяет CSRF, Origin, Host, rate limit, Argon2id;
   при успехе ротирует session id, ставит `__Host-angara_session`, выдаёт
   CSRF сессии.
3. `GET /api/snapshot` и `/api/events` строят экран; SSE подключается с
   cursor из снимка.

### 8.2. Блокировка (сценарий #27)

1. В `/blocks` выбрать пользователя, указать срок (сервер считает UTC) и
   отправить `block.set` с `expected_version`.
2. `applied` → обновить список/событие; TUI получает `users_saved`/
   `config_applied` и показывает тот же срок.
3. Новый HTTP/CONNECT пользователя → 407; активный CONNECT не рвётся.
4. В TUI `block.clear` → web получает событие и убирает запись; следующий
   запрос → 200.
5. Повторить смену срока и дождаться истечения при закрытых UI; после
   истечения запись исчезает, TOML не перезаписывается (M11).

### 8.3. Конфликт

Форма хранит `expected_version`/`expected_generation`. Если TUI изменил
файл, web получает `conflict`:
- показывает актуальную версию/поколение и несекретный черновик;
- не перезаписывает автоматически;
- предлагает обновить форму/повторить вручную.

### 8.4. Потеря ответа

При обрыве после записи web показывает «результат неизвестен», сверяет
`users_version`/`config_version` и объект. Панель очищает поля паролей;
новый ввод пароля создаёт новый `operation_id`, поэтому повтор из панели —
явная новая операция. Повтор с тем же id остаётся возможностью API для
клиента, который отправляет тот же самый запрос в окне writer-а (10 минут,
до смены `instance_id`). Если первая запись уже прошла, повтор с прежним
`expected_version` даёт `conflict`; нужно обновить страницу и сверить
пользователя. Пароль в неоднозначном случае не восстанавливается.

### 8.5. Соединения

API v1 не имеет операции закрытия. Экран «Соединения» только показывает
страницы и обновляет выбранную строку; если соединение завершилось, UI
явно отмечает это, но не отправляет `close`/kill.

## 9. Unit-изоляция и права ОС

`angara-web.service`:

- `User=angara-web`, primary group `angara-web`; фактическое членство в
  `/etc/group` `angara` (публичный `control.sock`) и `angara-admin`
  (writer peer check). `SupplementaryGroups=` сам по себе недостаточен:
  writer читает `/etc/group`.
- `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `AmbientCapabilities=`,
  `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`,
  `PrivateDevices=true`, `ProtectKernelTunables/Modules/Logs`,
  `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`,
  `RestrictSUIDSGID`, `RestrictNamespaces`, `RestrictRealtime`,
  `LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallArchitectures=native`.
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`; bind только по
  настроенному адресу.
- `InaccessiblePaths=/etc/angara` обязателен: группа `angara` читает
  `0640 root:angara` `angara.toml`, users-файл и TLS-ключи прокси; web не
  должен их видеть. Список всех group-readable путей проверяется в 12.2
  (`find /etc/angara -group angara -perm /g=r`).
- `control-read.sock` **не скрывается** через `InaccessiblePaths`: прокси
  пересоздаёт файл при рестарте, и отсутствие пути на старте ломает unit.
  Сокет `0600 angara:angara`, web UID не его owner; подключение от
  `angara-web` должно давать `EACCES` (B03/B04).
- `ReadOnlyPaths=/etc/angara-web`; собственные данные только чтение.
  `ReadWritePaths` для web не нужны; если появятся — отдельное решение.
- `After=angara.service angara-control.service`, без `Requires`, чтобы web
  не зависел от старта/падения прокси; при недоступном writer показывает
  `unavailable` и не пишет.
- `WantedBy=multi-user.target`; установка не включает службу.

## 10. Упаковка, установка, обновление, откат

- `angara-web.service`, системный пользователь `angara-web`, членство в
  группах и установка выключенной службы входят в 12.2; статические
  ресурсы, обновление/откат и сохранение состояния — в 12.6.
- Установщик/`angaractl` ставят unit и ресурсы, но не выполняют
  `enable`; повторная установка сохраняет `/etc/angara-web`, TLS, web-учётки
  и `enabled`-состояние.
- `--destdir` и `--no-systemd` не вызывают systemctl; staging содержит
  unit/ассеты.
- Обновление сохраняет web-конфиг/TLS/учётки; выключенная служба остаётся
  выключенной. Ошибка web не откатывает proxy.
- `angaractl status` показывает web active/enabled и безопасный путь логов.
- При изменениях `src/`/`packaging/` — `workflow_dispatch` с часовым soak
  на финальном SHA (D57); стендовые проверки — по правилам #20, снимок ВМ
  делает владелец. Не-loopback bind проверяется в CI на veth/dummy; на
  стенде — loopback.

## 11. Макеты

### 11.1. Вход

```text
┌ Angara · вход ───────────────────────────────┐
│ Логин      [_______________________________] │
│ Пароль     [*******************************] │
│             [ Войти ]                        │
│ Вход не настроен: создайте web-учётку        │
│ локальной командой.                          │
└──────────────────────────────────────────────┘
```

### 11.2. Обзор, широкое окно

```text
┌ Обзор ──────────────────────────────┬ Соединения ──────────────┐
│ Running · поколение 42 · writer ok  │ T #101 proxy-http ...   │
│ Клиенты 3/256 · Исходящие 2/256     │ T #102 proxy-http ...   │
│ CONNECT 2 · HTTP 184 · 4xx 1        │ ...                      │
│ Последнее применение 42             │                          │
│ [Обзор] [Входы] [Соединения] ...    │                          │
└─────────────────────────────────────┴──────────────────────────┘
```

Узкое окно: список и карточка последовательно; фильтр и выбранная строка
сохраняются; фокус заметен, Tab/Shift+Tab, Enter, Esc, `/`, `?`.

### 11.3. Блокировка

```text
Блокировка: alice
Срок: ( ) бессрочно  (•) до [2026-11-29 15:30]
Часовой пояс: UTC+03:00 (сервер считает UTC)
[Сохранить] [Отмена]
После сохранения: «Применено · поколение 42».
```

### 11.4. ACL preview

```text
Правило deny-connect (позиция 2)
До:   allow-alice → deny-connect → allow
После: deny-connect → allow-alice → allow
[Применить] [Отмена]
```

### 11.5. Конфликт

```text
Файл изменён в TUI (версия sha256:bbbb…).
Ваш черновик сохранён без пароля. Автоматическая перезапись отключена.
[Обновить форму] [Повторить вручную] [Отмена]
```

## 12. B01–B12: матрица проверок

Обозначения: **A** — автоматическая проверка, **M** — ручная/стендовая.
Планируемые файлы уточняются в 12.2–12.6, но имена фиксируются здесь.

| ID | Автоматическая часть | Ручная часть | Ответственный | Критерий |
| --- | --- | --- | --- | --- |
| B01 | `tests/m12/systemd_web.sh`: install/disable/port/bind/unit isolation | Повторная установка, конфликт порта | DeepSeek/CI; стенд — владелец | Порт закрыт после install; enable только настроенный bind (по умолчанию loopback); web failure не затрагивает proxy/TUI |
| B02 | `tests/m12_web_auth.rs`: TLS, empty store, first admin, proxy-user, roles | Firefox/Chromium SSH-туннель, CA | DeepSeek/CI; браузер — владелец | Вход только с доверенным TLS; proxy-учётка не входит; без сессии данных/SSE нет |
| B03 | `tests/m12_web_auth.rs`, `tests/m12_web_sse.rs`: roles, cookie, CSRF, logout, timeout, revoke, EACCES | Прямой вызов маршрута, смена роли | DeepSeek/CI; браузер — владелец | Observer не пишет и не видит скрытые поля; revoked session теряет HTTP/SSE |
| B04 | `tests/m12_web_http.rs`: Host/Origin/CSRF/CSP/limits/log scan | Синтетические секреты | DeepSeek/CI | Отказ до writer; CSP/экранирование; секретов нет в URL/логах/артефактах |
| B05 | `tests/m12_web_users.rs`: add/duplicate/password, TUI sync | Браузер + TUI | DeepSeek/CI; стенд — владелец | TUI видит изменение; старый 407, новый 200; ACL сохраняется |
| B06 | `tests/m12_web_blocks.rs`: temporary/permanent, HTTP/keep-alive/CONNECT, expiry, restart | Стенд с часами/рестартом | DeepSeek/CI; стенд — владелец | Срок и вид совпадают; 407/200 на границе; активный CONNECT не рвётся |
| B07 | `tests/m12/web_acceptance.py conflict` + `tests/m12/systemd_web.sh`: concurrent web/TUI, conflict | Обе панели и draft | DeepSeek/CI; стенд — владелец | Одна правка applied, вторая conflict; без секрета; синхронизация ≤3 s (20 samples, p95) |
| B08 | `tests/m12_web_acl.rs`: preview/order/first-match HTTP+CONNECT/preserve | Ручной ACL | DeepSeek/CI; стенд — владелец | Preview=apply; посторонние селекторы/комментарии сохранены |
| B09 | `tests/m12_web_writes.rs`: invalid/restart-required/lost response/operation_id/retry | Рестарт writer-а | DeepSeek/CI; стенд — владелец | Состояния различимы; нет двойной записи; после смены instance/10 min нет автоповтора |
| B10 | `tests/m12_web_sse.rs`: writer/proxy restart, instance, disconnect, slow, resync, pages | Медленная вкладка/рестарт | DeepSeek/CI; стенд — владелец | Данные stale и сходятся; страницы >100 доступны; очередь не растёт |
| B11 | `tests/m12_web_load.sh` + `tests/m12/web_acceptance.py load` + `tests/m12_web_auth.rs`: sessions/SSE/writer budget | Нагрузка на стенде | DeepSeek/CI; стенд — владелец | Лимиты; RSS ≤64 MiB, FD ≤256, API p95 ≤100 ms, proxy throughput ≥95% baseline, p95 latency ≤110%; baseline — медиана трёх прогонов |
| B12 | `tests/m08/install.sh`/`tests/m08/upgrade.sh`/`tests/m12/systemd_web.sh` | Firefox/Chromium, wide/narrow, keyboard, screenshots | DeepSeek/CI; браузер — владелец | Архив/обновление/откат сохраняют web-состояние; сценарий #27 воспроизводится |

С M13 по D81 критерий B06 меняется: активный CONNECT заблокированного пользователя закрывается (задача T4). По D80 B03 расширяется режимом доступа к полям соединений (задача T5). См. [M13_TUI2_TOFU](M13_TUI2_TOFU.md).

B11-пороги приняты по ревью 29.11.2026. Baseline для B11 — медиана трёх
прогонов на одном стенде; B07-«3 s» измеряется от подтверждённого API `applied` до
события/отрисовки в обеих панелях на исправной связи.

## 13. Разделение работ

| Шаг | Issue | Результат |
| --- | --- | --- |
| 12.1 | #28 | Этот контракт, макеты, матрица, тест-план |
| 12.2 | #29 | Служба, вход, сессии, TLS, unit, enable/disable |
| 12.3 | #30 | Обзор, routes, connections, events, SSE |
| 12.4 | #31 | Users/blocks и синхронизация |
| 12.5 | #32 | ACL/config и first-match |
| 12.6 | #33 | Упаковка, install/update/rollback, docs |
| 12.7 | #34 | B01–B12, Firefox/Chromium, soak, отчёт |

12.2 не начинается до принятия этого документа. Каждый PR с изменениями
`src/`/`packaging/` требует `workflow_dispatch` с soak на финальном SHA;
запускает владелец.

## 14. Решения и вопросы ревью 12.1

По ревью 29.11.2026 п. 1–4, 6, 7 приняты с позициями ревью; п. 5
подтверждён владельцем. Открытых вопросов по контракту нет; после
повторного ревью документ считается контрактом 12.1.

1. Матрица полей observer/admin принята; `403` вместо пустого списка.
2. B11-пороги приняты; baseline — медиана трёх прогонов на одном стенде.
3. CLI `angara web user ...` и пути `/etc/angara-web/*` приняты;
   файл учёток — `accounts.toml`; `--password-stdin` только для тестов.
4. TLS-профиль принят: операторский cert/key + `openssl`, SAN `IP` +
   `localhost` для loopback, без генерации в web-службе.
5. **Принято владельцем:** wildcard `0.0.0.0`/`::` запрещён; bind — только
   конкретный адрес интерфейса; порт `1024..=65535`.
6. Лимиты и правило «1 подписка + 4 запроса» приняты; добавлен семафор
   проверки пароля 1–2.
7. `control-read.sock` не скрывается; `EACCES` от `angara-web` проверяется;
   `InaccessiblePaths` применяется к `/etc/angara`.

Изменения сверх #27 после этого требуют отдельного решения.
