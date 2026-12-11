# Angara 0.1 — руководство администратора

Документ описывает установку кандидата v0.1 на Ubuntu Server 24.04 x86_64,
запуск через systemd от пользователя `angara`, безопасную начальную проверку,
включение TLS/Basic/ACL, reload, остановку, обновление и откат. С M11
описан терминальный интерфейс `angara tui`, пользователи, блокировки и ACL
через локальный API. Компилятор Rust, Docker и исходники на целевой системе
не нужны.

## 1. Что требуется на сервере

- Ubuntu Server 24.04 x86_64 с systemd в роли PID 1.
- root или sudo для установки и управления сервисом.
- `tar`, `sha256sum`, `python3` (проверка манифеста установщиком).
- `curl` для readiness-проверки и диагностики. Без curl используйте
  `angaractl ... --no-probe`, но тогда готовность подтверждается только
  состоянием unit, а не реальным запросом.
- Свободный локальный порт `3128` для начальной конфигурации.

Архив содержит один бинарник `x86_64-unknown-linux-gnu`, unit, установщик,
`angaractl`, безопасные примеры, документацию, манифест, `SHA256SUMS` и
уведомления о лицензиях зависимостей.

## 2. Проверка поставки

Получите архив и внешний `SHA256SUMS` из доверенного CI run. Проверьте
контрольную сумму **до** запуска установщика:

```sh
sha256sum -c SHA256SUMS
sha256sum angara-0.1.0-linux-x86_64-<sha>.tar.gz
```

Внешняя сумма должна совпасть с суммой из CI. Внутри архива `manifest.json`
содержит полный SHA исходников, SHA упаковщика, target, профиль, версии
rustc/Cargo, SHA-256 `Cargo.lock`, SHA-256 бинарника и список файлов. Сам
манифест покрыт внешней суммой архива. Распаковывайте в приватный каталог:

```sh
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
tar -xzf angara-0.1.0-linux-x86_64-<sha>.tar.gz -C "$tmp" \
  --no-same-owner --no-same-permissions
cd "$tmp"/angara-0.1.0-linux-x86_64-<sha>
```

Установщик дополнительно отклоняет абсолютные пути, `..`, ссылки и
специальные файлы, сверяет каждый файл с манифестом и требует внешний
SHA-256 архива.

## 3. Установка

```sh
sudo ./install.sh \
  --archive /path/to/angara-0.1.0-linux-x86_64-<sha>.tar.gz \
  --sha256 <sha256-из-SHA256SUMS> \
  --expected-source-sha <полный-40-символьный-SHA>
```

Установщик:

- создаёт системного пользователя и группу `angara` без интерактивного входа
  и отдельную группу `angara-admin` для операторов записи;
- раскладывает версию в `/opt/angara/releases/<candidate-id>` с владельцем
  `root:root` и режимом `0755`;
- обновляет `/opt/angara/current` и `/usr/local/bin/angara` атомарной заменой
  ссылки;
- ставит unit `angara.service` и `angara-control.service`;
- создаёт `/etc/angara` с правами `root:angara 0750`, `/run/angara` с правами
  `angara:angara 0750` и начальный `angara.toml` с правами `root:angara 0640`
  только если файла ещё нет;
- не запускает и не включает сервисы;
- при повторной установке сохраняет конфигурацию, users-файл, TLS-ключи,
  группу `angara-admin` и локальные drop-in.

Проверка дерева без прав root:

```sh
./install.sh --archive ... --sha256 ... --destdir "$tmp/stage"
find "$tmp/stage" -maxdepth 5 -printf '%M %u:%g %p\n'
```

В режиме `--destdir` не вызываются `useradd`, `systemctl` и запись в системные
пути; все изменения остаются в staging-каталоге.

Если пользователь `angara` уже существует с интерактивным shell или чужим
home, установщик откажется его использовать. Если `/opt/angara` или
`/etc/angara` являются ссылкой/неуправляемым путём, установка также
завершается с диагностикой.

## 4. Первый запуск и безопасная проверка

```sh
sudo systemctl enable angara.service angara-control.service   # автозапуск после загрузки
sudo systemctl start angara.service angara-control.service
systemctl status angara.service angara-control.service
journalctl -u angara.service -n 30 --no-pager
```

`enable angara-control.service` создаёт ссылку в `angara.service.wants`, а не в
`multi-user.target.wants`. Поэтому последующий `start`/`restart
angara.service` поднимает writer вместе с прокси; `disable
angara-control.service` по-прежнему полностью отключает writer.

Начальный конфиг слушает только `127.0.0.1:3128`, разрешает источник
loopback и не содержит ни одного allow-правила запроса. Поэтому любой
запрос получает `403` до DNS/подключения к origin. Проверьте это на
контролируемом локальном origin:

```sh
python3 -m http.server 18080 --bind 127.0.0.1 &
ORIGIN_PID=$!
code=$(curl --noproxy '' --proxy http://127.0.0.1:3128 \
  -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/)
test "$code" = "403"
kill "$ORIGIN_PID"
```

`403` подтверждает, что запрос дошёл до Angara. Отсутствие accept у origin
подтверждает запрет до dial. Не используйте `--noproxy '*'`: для проверки
нужен именно явный proxy.

Фактические идентичность, права, capabilities и лимиты:

```sh
pid=$(systemctl show -p MainPID --value angara.service)
ps -o pid,uid,gid,groups,args -p "$pid"
cat "/proc/$pid/status" | grep -E '^(Uid|Gid|Groups|CapEff|Threads|VmRSS):'
cat "/proc/$pid/limits" | grep -E 'Max open files|Max processes'
systemctl show -p LimitNOFILE -p TasksMax -p KillMode -p TimeoutStopUSec angara.service
ss -ltnp | grep "pid=$pid,"
```

Unit задаёт `User=angara`, `Group=angara`, `NoNewPrivileges=true`, пустые
`CapabilityBoundingSet`/`AmbientCapabilities`, `ProtectSystem=strict`,
`ProtectHome=true`, `PrivateTmp=true`, `PrivateDevices=true`,
`ProtectKernelTunables=true`, `ProtectKernelModules=true`,
`ProtectControlGroups=true`, `RestrictSUIDSGID=true`, `UMask=0077`,
`LimitNOFILE=16384` и `TasksMax=512`. `KillMode=control-group` и
`TimeoutStopSec=315s` покрывают максимальные 300 000 мс приложения.
Начальный профиль использует `limits.shutdown_timeout_ms = 5000`; значение
можно изменить допустимым hot-reload до следующего shutdown.

## 5. TLS, Basic и ACL

Все секреты создаются администратором. В архиве нет паролей, PHC, приватных
ключей и операторских конфигураций. Каталог `/etc/angara/tls` уже существует
с правами `root:angara 0750`.

### 5.1. Сертификат TLS-listener

Используйте PKI организации либо отдельный тестовый CA. Приватный ключ
прокси должен быть доступен только root и группе `angara`:

```sh
sudo install -m 0640 -o root -g angara \
  /path/to/proxy-key.pem /etc/angara/tls/proxy-key.pem
sudo install -m 0640 -o root -g angara \
  /path/to/proxy-chain.pem /etc/angara/tls/proxy-chain.pem
```

Цепочка и ключ проверяются при `check`/startup. Не используйте `-k`,
`--proxy-insecure` или отключение проверки имени на клиенте. Сертификат
сайта внутри CONNECT остаётся отдельным и проверяется клиентом по своей CA.

### 5.2. Локальные пользователи

Интерактивный ввод не показывает пароль и не передаёт его через argv/env:

```sh
umask 077
tmp=$(mktemp /etc/angara/.users.XXXXXX)
phc=$(angara users hash)   # интерактивно: Password/Confirm
{
  printf 'version = 1\n\n[[users]]\nusername = "alice"\n'
  printf 'password_hash = "%s"\ndisabled = false\n' "$phc"
} >"$tmp"
chown root:angara "$tmp"
chmod 0640 "$tmp"
mv -f "$tmp" /etc/angara/users.local.toml
```

Для автоматической проверки используйте только синтетический секрет и
явный `--password-stdin`, не помещая пароль в argv, environ или историю
shell:

```sh
printf '%s\n' 'synthetic-only-password' | angara users hash --password-stdin
```

PHC считается чувствительным: не выводите его в общий журнал и не храните в
мире-читаемом файле. Users-файл должен быть `root:angara 0640` (или строже).
Добавление/удаление пользователя и смена пароля применяются после restart
или допустимого reload users-файла.

### 5.3. Полный пример HTTP+HTTPS/Basic/ACL

В архиве есть готовый самостоятельный файл
`examples/m08-operations-https-basic.toml`. Это **полный** конфиг, а не
фрагмент: не добавляйте его к начальному `angara.toml` и не вставляйте
отдельные таблицы — замените основной файл целиком. Он уже содержит
`schema_version`, runtime/limits, auth, TLS, оба listener, ACL, IP-политику,
connect, egress и routing.

```sh
# каталоги и конфигурация
sudo install -d -m 0750 -o root -g angara /etc/angara/tls
sudo install -m 0640 -o root -g angara \
  /path/to/angara-0.1.0-linux-x86_64-<sha>/examples/m08-operations-https-basic.toml \
  /etc/angara/angara.toml
sudo install -m 0640 -o root -g angara /path/to/users.local.toml /etc/angara/users.local.toml
sudo install -m 0640 -o root -g angara /path/to/proxy-chain.pem \
  /etc/angara/tls/proxy-chain.pem
sudo install -m 0640 -o root -g angara /path/to/proxy-key.pem \
  /etc/angara/tls/proxy-key.pem

sudo runuser -u angara -- /usr/local/bin/angara check \
  --config /etc/angara/angara.toml
sudo systemctl restart angara.service
```

После изменения listener/TLS/auth-наличия требуется restart. Изменения ACL,
users-файла, allowed_ports, совместимых лимитов и timeout можно применить
через reload. Сначала проверьте файл от служебного UID:

```sh
sudo runuser -u angara -- /usr/local/bin/angara check \
  --config /etc/angara/angara.toml
```

`check` не открывает listener, не выполняет DNS и не подключается к origin.
Ошибка check означает, что рабочий процесс не нужно перезапускать.

Проверка после restart (замените пути на свою CA и локальный TLS-site):

```sh
# HTTP listener: разрешённый запрос
curl --noproxy '' --proxy http://127.0.0.1:3128 \
  http://127.0.0.1:18080/ -o /dev/null -w '%{http_code}\n'

# HTTPS listener без credentials: 407
curl --noproxy '' --proxy https://127.0.0.1:3129 \
  --proxy-cacert /path/to/proxy-ca.pem --proxy-user alice \
  http://127.0.0.1:18080/ -o /dev/null -w '%{http_code}\n'

# HTTPS listener с alice: разрешённый запрос (пароль вводится интерактивно)
curl --noproxy '' --proxy https://127.0.0.1:3129 \
  --proxy-cacert /path/to/proxy-ca.pem --proxy-user alice \
  --cacert /path/to/site-ca.pem https://127.0.0.1:18443/ \
  -o /dev/null -w '%{http_code}\n'
```

Не используйте `--proxy-insecure`, `-k` или отключение проверки имени. Если
CA/имя не совпадают, curl должен завершиться ошибкой сертификата, а не
получить 200. Для проверки без интерактивного ввода используйте curl-config
файл с `proxy-user` в режиме `0600`, не argv.

Перед изменением сохраните согласованный набор файлов и проверьте восстановление:

```sh
sudo install -d -m 0700 /var/lib/angara/backups
sudo tar -C /etc -czf /var/lib/angara/backups/angara-manual.tgz angara
sudo chmod 0600 /var/lib/angara/backups/angara-manual.tgz
sudo systemctl stop angara.service
sudo tar -C /etc -xzf /var/lib/angara/backups/angara-manual.tgz
sudo systemctl start angara.service
sudo runuser -u angara -- /usr/local/bin/angara check \
  --config /etc/angara/angara.toml
```

Резервная копия содержит приватные ключи и users-файл; каталог `0700` и
архив `0600` обязательны. Откат только бинарника не восстанавливает пароль
или ACL — восстанавливайте весь согласованный набор.

## 6. Reload, журнал и остановка

Запомните позицию журнала, примените SIGHUP и проверьте следующий запрос:

```sh
journalctl -u angara.service --since '1 minute ago' --no-pager -o cat
sudo systemctl reload angara.service
journalctl -u angara.service -f -o cat
# ожидается reload_applied либо reload_rejected
```

Успешный `systemctl reload` означает только отправку SIGHUP. Apply/reject
подтверждается JSON-событием и следующим запросом через тот же процесс.
Неверный файл или изменение, требующее restart, оставляет прежние ACL и PID.
Новый keep-alive запрос видит новое поколение; уже открытый CONNECT остаётся
на прежней policy. Серия SIGHUP coalesce-ится без неограниченных задач.

Журнал `serve` — JSON Lines в journald. Секреты, usernames, URL/path/query,
source/destination IP и TLS material в него не пишутся. Для диагностики
используйте event/outcome/reason, generation, listener/egress/rule IDs,
status, elapsed_ms и счётчики байтов. `log_dropped`/`log_sink_errors`
показывают потерю записей при перегрузке; lossless logging не обещается.

Штатная остановка:

```sh
sudo systemctl stop angara.service
```

Angara прекращает accept, закрывает idle pool, ждёт активные HTTP/TLS/CONNECT
в пределах `limits.shutdown_timeout_ms` и затем force-закрывает оставшиеся
сокеты/задачи. Повторный SIGTERM не продлевает исходный deadline. Порт
освобождается до завершения процесса. systemd не должен посылать SIGKILL в
пределах 315 с.

`systemctl restart` под нагрузкой также останавливает accept и ждёт активные
соединения до `shutdown_timeout_ms`; возможен простой до этого срока. Для
смены ACL, users-файла и совместимых лимитов используйте `reload`, а не
`restart`.

## 7. Обновление A → B → A

Обновление выполняет явную остановку A только после проверки B. Подготовьте
архив B и его внешний SHA-256.

```sh
sudo /usr/local/sbin/angaractl upgrade \
  --archive /path/to/angara-0.1.0-linux-x86_64-<B-sha>.tar.gz \
  --sha256 <B-sha256> \
  --confirm
```

До остановки A `angaractl`:

1. проверяет внешний SHA-256, дерево и манифест B;
2. разворачивает B в отдельный `/opt/angara/releases/<B>`;
3. запускает **бинарник B** с рабочей конфигурацией от `angara`
   (`check --config /etc/angara/angara.toml`);
4. делает приватную резервную копию `/etc/angara` в
   `/var/lib/angara/backups/` (0700/0600);
5. только затем останавливает A, атомарно переключает `current`, запускает B
   и выполняет readiness-запрос.

При ошибке старта B команда пытается вернуть A и печатает рабочую команду
отката. Явный откат:

```sh
sudo /usr/local/sbin/angaractl rollback --confirm
```

Обновление и откат, меняющие unit-файлы, выполняют
`systemctl reenable angara-control.service`, если writer был включён: ссылка
переносится из `multi-user.target.wants` в `angara.service.wants`. Writer,
который был выключен или замаскирован, остаётся выключенным. При первом
переходе с версии, где установленный `angaractl` ещё не содержит этот шаг,
выполните `systemctl reenable angara-control.service` один раз после
обновления; последующие обновления и откаты делают это сами.

Откат переключает `current` на предыдущий release-каталог, восстанавливает
unit/служебный скрипт выбранной версии, запускает сервис и проверяет запрос.
Настройки, users-файл и TLS не перезаписываются. Активная web-панель
перезапускается вместе с новым release; откат на релиз без
`angara-web.service` описан в §13.1. Если между остановкой и запуском
произошло прерывание, повторите `upgrade` или выполните `angaractl recover`.

**Перед откатом на M10** снимите все временные блокировки новым бинарником
(users-файл вернётся к `version = 1`) или восстановите users-файл из
резервной копии: M10 не читает `blocked_until` и не стартует с v2.

Проверка фактической версии:

```sh
pid=$(systemctl show -p MainPID --value angara.service)
readlink -f "/proc/$pid/exe"
readlink -f /opt/angara/current
/usr/local/sbin/angaractl status
```

Активная и предыдущая версии сохраняются до решения оператора. Очистка
старых каталогов — отдельное явное действие; автоматического удаления нет.

## 8. Удаление

По умолчанию сохраняются `/etc/angara`, users/TLS и release-каталоги:

```sh
sudo /usr/local/sbin/angaractl uninstall --confirm
```

Полное удаление конфигурации и данных (необратимо):

```sh
sudo /usr/local/sbin/angaractl uninstall --confirm --purge
```

Перед удалением сделайте резервную копию конфигурации и ключей. Откат
бинарника не восстанавливает пароль, users-файл или ACL автоматически.

## 9. Parent proxy (M09)

Parent нужен, когда Angara должна выходить в сеть через другой HTTP-прокси, например Squid. Выбор задаётся в `routing`; остальные клиенты могут продолжать работать напрямую.

```toml
[runtime]
worker_threads = "auto"
instance_id = "edge-a"            # уникален для цепочки Angara

[[parents]]
id = "squid"
endpoint = "127.0.0.1:13128"     # host:port; IPv6: "[::1]:13128"
transport = "http"                # "http" | "https"

[routing]
default_egress = "system"
default_parent = "squid"

[[routing.rules]]
id = "direct-lab"
egress_id = "system"
next_hop = "direct"               # явный direct при настроенном default parent
ports = [18080]
```

Правило выбирает один next hop: `direct` или parent. Если `next_hop` не указан, используется `default_parent`; если и его нет — direct. Ошибка parent не переключает запрос в direct и не выбирает другой parent. Parent definitions, transport, CA и credentials применяются после restart; изменения `routing` входят в hot reload (SIGHUP).

`runtime.instance_id` добавляется в `Via` как `1.1 angara-<id>`. Для цепочки Angara задавайте явный `runtime.instance_id` на каждом экземпляре: значение по умолчанию `<hostname>-<port>` совпадает у клонов VM с одинаковыми hostname и портом, и тогда законная цепочка получит 508. Angara отклоняет запрос только при возврате собственного идентификатора и продолжает чужую цепочку. Прокси, которые вырезают `Via`, ослабляют эту защиту; это документированное ограничение.

### Credentials parent

Пароль хранится отдельно, не в основном TOML:

```toml
# parent-credentials.toml
version = 1
username = "angara-parent"
password = "replace-me"
```

```sh
sudo install -m 0640 -o root -g angara \
  parent-credentials.toml /etc/angara/parent-credentials.toml
```

Укажите файл в parent:

```toml
[[parents]]
id = "squid"
endpoint = "parent.example:3128"
transport = "https"
credentials_file = "parent-credentials.toml"
ca_file = "parent-ca.pem"          # необязательно; иначе системный bundle
```

Файл credentials должен принадлежать root или служебному UID и не быть доступен на запись group/other; режим `0640 root:angara` разрешает чтение службе и соответствует рецепту выше. Для `https` проверяется DNS-имя или IP SAN. Без `ca_file` используется `/etc/ssl/certs/ca-certificates.crt` (Ubuntu). Basic поверх открытого HTTP передаёт credentials обратимо закодированными; в рабочем окружении используйте TLS.

### Что видит parent

- HTTP к домену: Angara разрешает имя, применяет ACL/IP-политику и отправляет parent `CONNECT <числовой-ip>:<порт>`. После 2xx внутри туннеля идёт origin-form с исходным `Host`, path/query.
- HTTP к IP-литералу: parent получает absolute-form `http://<проверенный-ip>:<порт>/...` с исходным `Host`.
- Клиентский CONNECT: parent получает `CONNECT <числовой-ip>:<порт>`; TLS сайта остаётся сквозным.

Клиентский `Proxy-Authorization` поглощается Angara. Credentials parent добавляются только в запрос/внешний CONNECT к parent. `Via: 1.1 angara-<instance_id>` добавляется к HTTP-ответам и запросам к origin. Во внешний CONNECT Angara передаёт полученную цепочку `Via` в исходном порядке и добавляет свой идентификатор последним. Запрос отклоняется только при возврате собственного идентификатора.

### Angara как parent другой Angara

Angara можно использовать как parent для другой Angara. По умолчанию `connect.allowed_ports` разрешает только 443. Для HTTP к имени A открывает к B CONNECT на HTTP-порт назначения; если этого порта нет в списке B, B отвечает 403, а клиент A получает 502.

Открыть HTTP-порт только для A можно существующими правилами B: расширить `connect.allowed_ports` глобально, затем разрешить CONNECT к этому порту только с адреса A и запретить остальным. Правила должны стоять **до** общих allow-правил клиентов: действует первое совпадение.

```toml
[connect]
allowed_ports = [443, 80]

[[access.rules]]
id = "connect-http-only-from-angara-a"
action = "allow"
sources = ["<адрес A>/32"]
methods = ["CONNECT"]
ports = [80]

[[access.rules]]
id = "connect-http-deny-others"
action = "deny"
methods = ["CONNECT"]
ports = [80]

# далее обычные правила клиентов B
```

Проверено на стенде с портом 18480 вместо 80:

| Запрос | Результат |
| --- | --- |
| клиент → A → B, HTTP к имени | 200 |
| другой клиент (источник `127.0.0.2`) → CONNECT через B | 403 |
| другой клиент → обычный HTTP через B | 200 |

Ограничение: доступ привязан к адресу источника, поэтому клиент с того же адреса, что A, получит такой же доступ. Рецепт проверяется `angara check` и интеграционным тестом `m09_parent27_angara_parent_http_port_acl_recipe`.

### Ошибки

| Ответ | Причина |
| --- | --- |
| 502 | parent недоступен, TLS/имя/CA не прошли, parent отверг CONNECT или вернул 407 |
| 504 | истёк срок ожидания ответа parent до начала ответа клиенту |
| 200/4xx | обычный HTTP-ответ parent, кроме 407, передаётся по общим правилам |

### Проверка со Squid

На тестовой VM можно поднять отдельный Squid на `13128`, не трогая системный `squid.service`:

```sh
http_port 127.0.0.1:13128
acl localnet src 127.0.0.1/32
acl SSL_ports port 80 443 18080
acl CONNECT method CONNECT
http_access allow CONNECT localnet SSL_ports
http_access deny CONNECT !SSL_ports
http_access allow localnet
http_access deny all
```

Проверка:

```sh
angara check --config /etc/angara/angara.toml
curl -x http://127.0.0.1:3128 http://127.0.0.1:18080/
curl -p -x http://127.0.0.1:3128 http://127.0.0.1:18080/
```

Для домена добавьте тестовое имя в `/etc/hosts` и проверьте `curl -x ... http://origin.test:18080/`; в access log Squid должен быть `CONNECT 127.0.0.1:18080`, а не имя. Отдельно убедитесь, что CONNECT к порту вне `SSL_ports` даёт 502.

Ограничения M09: parent-соединения не переиспользуются; IP-политика target не применяется к самому parent (это инфраструктура администратора); Squid как HTTPS parent не является стандартным режимом, TLS parent проверяется отдельным fixture.

## 10. HTTP-кеш (M10)

Кеш выключен по умолчанию. Включите его отдельной секцией и перезапустите
службу: параметры `[cache]` применяются при старте, изменение требует restart.

```toml
[cache]
enabled = true
max_bytes = 33554432       # 32 MiB общего учтённого бюджета
max_object_bytes = 1048576 # 1 MiB на объект; не больше max_bytes
max_entries = 512
max_fills = 8
```

Поля необязательны при `enabled = true`; значения выше — defaults. Допустимые
диапазоны: `max_bytes` 65536..=1073741824, `max_object_bytes` 1024..=`max_bytes`,
`max_entries` 1..=65536, `max_fills` 1..=64. `max_object_bytes` ограничивает
учтённый размер объекта: тело, ключ, заголовки и фиксированную запись. Неверные
значения отклоняет `angara check` с путём `cache.*`.

Кешируются только полные `200` на обычный `GET` с HTTP-схемой назначения по
direct-маршруту. Запросы через parent и CONNECT в кеш не входят. Ответ должен
иметь явную свежесть: `s-maxage`, затем `max-age`, затем `Expires` с `Date`.
Без явной свежести ответ не сохраняется. На попадании Angara пересчитывает
`Age` и отдаёт сохранённые end-to-end заголовки.

Не читаются и/или не сохраняются:

- запросы с `Authorization`, `Cookie`, `Range`, `If-Range`, клиентскими
  `If-Match`/`If-None-Match`/`If-Modified-Since`/`If-Unmodified-Since`, телом;
- запросы и ответы с `no-store`; запросы с `no-cache`, `max-age=0`,
  `Pragma: no-cache`;
- ответы с `Set-Cookie`, `private`, ответным `no-cache`, `206`, trailers;
- `Vary`, кроме `Vary: Accept-Encoding`; для него gzip, identity и отсутствие
  заголовка хранятся раздельно.

`only-if-cached` без допустимой свежей записи возвращает 504 без запроса к
origin. `min-fresh` и `max-age` клиента проверяются до выдачи. Просроченная
запись ревалидируется по ETag или Last-Modified; клиент обычного GET получает
полное тело после внутреннего 304. Ошибка origin возвращается как ошибка
прокси, устаревшее тело не подставляется.

После неошибочного `POST`/`PUT`/`DELETE`/`PATCH` URI инвалидируется во всех
вариантах; начатое наполнение старого тела не публикуется. Смена поколения
конфигурации (reload) делает старые записи недоступными.

Ключ включает URI с портом и query, вариант, listener, пользователя/anonymous,
egress, проверенные IP endpoints и поколение. Пароли и заголовки в ключ не
входят. Общий бюджет учитывает тела, ключи, заголовки, фиксированную запись и
консервативную оценку элемента индекса; медленный читатель удерживает свои байты
до завершения. Накладные расходы аллокатора могут быть выше `cache_bytes`. При
нехватке места ответ продолжает потоковую передачу без сохранения.

Метрики кеша: `cache_hit`, `cache_miss`, `cache_bypass`, `cache_revalidation`,
`cache_eviction`, `cache_fill_refusals`, `cache_entries`, `cache_bytes`.
URL, query, ключи, пользователи, заголовки и тела в журналы и метки не
попадают. Начальный ориентир для 10–20 устройств — значения из примера; при
нагрузке следите за `cache_entries`, `cache_bytes`, `cache_eviction` и
`cache_fill_refusals`. Для Ubuntu CI отдельный сценарий
`tests/m08/cache_load.sh` проверяет 10 и 20 клиентов, попадания и прирост RSS.


## 11. Терминальное управление (M11)

### 11.1. Компоненты и права

M11 добавляет два независимых компонента:

| Компонент | UID | Сокет | Назначение |
| --- | --- | --- | --- |
| `angara.service` | `angara` | `/run/angara/control-read.sock` (0600, `angara:angara`) | снимки, статус, соединения, users/blocks/ACL, reload по запросу writer |
| `angara-control.service` | `root` | `/run/angara/control.sock` (0660, `root:angara`) | единственная точка записи конфигурации и users-файла |

Публичный сокет принадлежит привилегированному writer-процессу. Прокси
открывает только приватный сокет; writer подключается к нему как root или
тот же UID и не может использовать его для записи файлов. Каталог
`/run/angara` сохраняется при перезапуске прокси
(`RuntimeDirectoryPreserve=restart`), поэтому аварийный restart не удаляет
публичный сокет writer-а; при остановке каталог и оба сокета удаляются. Writer работает
только с основным TOML и путём из `[auth].users_file`, проверяет тип файла,
владельца, режим и число ссылок, сохраняет owner/group/mode и делает
атомарную замену с `fsync`.

Члены группы `angara` могут **читать** диагностику. Члены группы
`angara-admin` могут **изменять** пользователей, блокировки и ACL. Членство
в `angara` само по себе права записи не даёт: writer проверяет peer UID/GID и
`/etc/group` на стороне сервиса. Добавьте администратора в обе группы:

```sh
sudo usermod -aG angara,angara-admin "$USER"
# выйдите и войдите снова, чтобы группы применились
```

Группа `angara-admin` должна быть локальной группой в `/etc/group`: writer
читает `/etc/group` и `/etc/passwd` напрямую и не видит членство из LDAP/sssd.
Служебный UID `angara` в `angara-admin` не добавляется. Файлы должны иметь
владельца `root` и режим `0640` (группа `angara`); users-файл не должен быть
group/world-writable. Если `users_file` указывает за пределы `/etc/angara`,
добавьте каталог в `ReadWritePaths=` drop-in для `angara-control.service`.

### 11.2. Запуск панели

```sh
angara tui
# явный сокет и автообновление раз в 30 секунд
angara tui --socket /run/angara/control.sock --refresh 30
```

Панель работает по SSH и локально. Закрытие терминала завершает только
клиент; прокси и writer продолжают работу. Основные клавиши: `←/→` —
предыдущий/следующий экран, `↑/↓` — строки или поля формы, `1`–`8` —
экраны, `/` — поиск, `Ctrl+P` — палитра, `?` — справка, `q` — выход,
`a/e/d` — добавить/изменить/удалить, `b`/`u` — блокировать/снять блокировку
на экране «Пользователи», `J/K` — порядок правил, `c/A` —
проверить/применить конфигурацию. В форме `Tab`/`Shift+Tab` и `↑/↓`
переключают поля, `←/→`/`Space` меняют значения allow/deny,
true/false и public_only/deny, `Enter` подтверждает, `Esc` отменяет.
Пока поиск активен, стрелки не переключают экраны.

Автообновление по умолчанию — раз в 10 секунд. `--refresh 0` выключает
его, допустимый интервал — `2..300` секунд. Таймер обновляет статус и
текущий экран, не сбрасывая открытую форму, черновик, фильтр и выбранную
строку.

Экран «Конфигурация» показывает сверку файла на диске с активным процессом:
`c` — проверить, `A` — применить. Экран «События» — журнал действий
администратора в памяти (не более 512 записей), трафик и HTTP-ошибки туда не
пишутся. Базовые действия помещаются в 80×24;
на широком экране список и карточка рядом, на узком — карточка отдельно.
После `Esc`/ошибки/обрыва терминал восстанавливается. `SIGTERM`, `SIGHUP` и
`SIGQUIT` также завершают панель штатно: терминал восстанавливается, код
выхода — `128 + сигнал` (143, 129 и 131 соответственно). Если после первого
сигнала основной цикл не завершился за 3 с или пришёл второй сигнал, процесс
завершается принудительно с кодом `128 + сигнал`; терминал в этом случае
может остаться в raw-режиме. После `SIGKILL` восстановление невозможно;
выполните `reset` в терминале.

Пароль вводится только в скрытом поле формы и передаётся по локальному
сокету в одном запросе. Он не попадает в argv, окружение, историю команд,
журналы, события или preview. `angara users hash` остаётся отдельной
операцией для подготовки PHC.

### 11.3. Пользователи и блокировки

Управление пользователями из TUI работает только при настроенном
`[auth].users_file`. В конфигурации из архива раздела `[auth]` нет, поэтому
формы добавления и блокировки сообщают об ошибке, а не создают файл
самостоятельно. Создайте пустой users-файл (`version = 1`, `users = []`) с
владельцем `root:angara` и режимом `0640` без записи для группы (см. §11.1),
добавьте `[auth]` с путём к нему (обычно рядом с `angara.toml`), выполните
`angara check --config /etc/angara/angara.toml` и перезапустите службы.

- **Добавить пользователя** — логин, два скрытых ввода, Argon2id. Дубликат
  отклоняется. Само добавление не создаёт разрешающее ACL-правило.
- **Сменить пароль** — меняется только `password_hash`; логин, блокировка и
  ACL сохраняются. Новый запрос со старым паролем получает `407`.
- **Блокировка** — одна на пользователя: бессрочная (`disabled = true`) или
  временная (`blocked_until`, абсолютный UTC). В TUI срок можно ввести как
  `30m`, `2h`, `7d`, RFC 3339 с явным смещением или оставить пустым для
  бессрочной блокировки. Относительный срок ограничен `1m..365d`; у RFC 3339
  верхнего предела нет. В форме под полем показывается итоговое время UTC.
  Временная действует, пока серверные часы строго
  меньше срока; на границе и после неё новый запрос проходит обычную
  проверку. Истечение не перезаписывает TOML.
- Проверка выполняется для каждого нового HTTP-запроса (включая keep-alive)
  и каждого нового CONNECT до ACL, кеша и выхода к назначению. Заблокированный
  получает штатный `407`. Уже открытые CONNECT-туннели не разрываются.
- Снятие блокировки сохраняет пользователя, пароль и ACL.

Формат users-файла:

```toml
version = 2

[[users]]
username = "alice"
password_hash = "$argon2id$v=19$m=19456,t=2,p=1$...$..."
# временная блокировка; поле отсутствует у активной учётной записи
blocked_until = "2026-11-27T18:00:00Z"

[[users]]
username = "bob"
password_hash = "$argon2id$..."
disabled = true   # бессрочная блокировка; совместимо с version = 1
```

Новый бинарник читает `version = 1` и `version = 2`. `blocked_until`
допускается только в v2; сочетание `disabled = true` и `blocked_until`
отклоняется. Файл повышается до v2 только при появлении временной
блокировки и понижается до v1, когда временных блокировок не осталось.
Старый бинарник M10 на v2 получает явную ошибку версии или `unknown field`
и не читает файл частично; для отката восстановите users-файл из резервной
копии или снимите временные блокировки новым бинарником.

### 11.4. Версии, сохранение и применение

Версия файла — SHA-256 его содержимого. Форма запоминает версию и передаёт
её при сохранении. Writer под общим `<path>.lock` (`flock`) перечитывает
файл, сверяет версию, меняет только выбранную запись/секцию через
`toml_edit` (комментарии и порядок сохраняются), проверяет кандидат штатным
`Config::load`/users-валидатором, пишет temp в том же каталоге, делает
`fsync`, сохраняет owner/group/mode, `rename` и `fsync` каталога.

Состояния в интерфейсе:

| Состояние | Значение |
| --- | --- |
| Проверено | Кандидат прошёл валидацию; файл ещё не заменён. |
| Сохранено на диске | Файл заменён; подтверждение активной версии ожидается. |
| Применено | Ядро подтвердило именно эту версию и сообщило поколение. |
| Отклонено / требуется перезапуск | Активна предыдущая политика; причина и сохранённая версия видны на экране «Конфигурация». |
| Конфликт / результат неизвестен | Запись не состоялась или ответ потерян; перед повтором сверьте версии. |

Общая блокировка защищает только сотрудничающие инструменты. `nano`/`vim`
могут её обойти; версия обнаруживает уже завершённую внешнюю правку при
следующей проверке или сохранении, но не предотвращает одновременную
перезапись. Для гарантии используйте только `angara tui`/API.

`config.validate` и `config.apply` используют те же `Config::load` и
`load_for_reload`, что CLI и SIGHUP. Успешная валидация или новый файл сами
по себе не означают применение: writer сверяет поколение и версии после
reload. При `restart_required` активная политика остаётся прежней.

### 11.5. ACL

Экран «Доступ» поддерживает `access.source_allow`, упорядоченные
`access.rules`, `access.ip_rules` и `ip_default`; клавиша `v` переключает
разделы, `i` редактирует `ip_default`. Перед заменой показывается
предпросмотр только затронутого фрагмента и соседних правил, без секретов.
Создание, изменение, удаление и перемещение правила проверяются штатным
валидатором; при ошибке рабочая конфигурация не меняется. First-match
проверяется реальным HTTP/CONNECT после применения.

### 11.6. Контракт API

Полные операции, поля, коды ошибок, события и примеры — в
[CONTROL_API.md](CONTROL_API.md). Общие лимиты перечислены ниже.

Протокол v1: JSONL на Unix-сокете, версия `1`. Не более 16 клиентов и 8
подписчиков, строка запроса/ответа до 64 KiB, страница до 100 записей,
кольцо событий 512, очередь подписчика 64 (при переполнении — повторный
снимок), таймауты чтения 5 s и записи 70 s, одна дорогая операция
(Argon2/запись/reload) одновременно. Медленный подписчик не задерживает
прокси. Ошибки имеют стабильные коды: `invalid_request`,
`unsupported_version`, `unauthorized`, `not_found`, `conflict`,
`invalid_candidate`, `restart_required`, `busy`, `timeout`, `unavailable`,
`too_large`, `shutting_down`, `unknown_result`, `resync_required`,
`internal`.

### 11.7. Проверка M11

```sh
systemctl status angara.service angara-control.service
systemctl is-enabled angara-control.service
test -L /etc/systemd/system/angara.service.wants/angara-control.service
ls -l /run/angara/control.sock /run/angara/control-read.sock
runuser -u angara -- test -r /etc/angara/angara.toml
sudo -u nobody test -r /run/angara/control.sock && echo unexpected
```

Скриншоты широкого и узкого экранов на синтетических данных:
[широкий](screenshots/m11-wide.png) и [узкий](screenshots/m11-narrow.png).

## 12. Типичные неисправности

| Симптом | Что проверить |
| --- | --- |
| `address already in use` | `ss -ltnp`, конфликт порта 3128; освободите порт и `systemctl reset-failed angara`, затем запустите снова |
| `status=203/EXEC` | `/opt/angara/current/bin/angara` существует и исполняется; `readlink -f /opt/angara/current` |
| `status=226/NAMESPACE` | sandbox unit несовместим с окружением; проверьте `systemd-analyze verify` и `/etc/systemd/system/angara.service.d/` |
| `check` не читает users/TLS | владелец/режим `root:angara 0640`, каталог `/etc/angara` не world-writable |
| TUI не подключается | проверьте `angara-control.service`, режим сокета и группы `angara`/`angara-admin`; `journalctl -u angara-control` |
| writer не стартует | при невалидном TOML на диске `angara-control.service` падает до открытия сокета; выполните `angara check --config /etc/angara/angara.toml` и `journalctl -u angara-control` |
| reload отклонён | `reload_rejected`, `outcome`; исправьте файл и повторите SIGHUP; PID/ACL должны сохраниться |
| клиент получает 407 | нет/неверные credentials; проверьте `users.local.toml` и `auth` listener |
| клиент получает 403 | нет allow-правила ACL, запрещён source/domain/IP/port или сработал default deny |
| TLS-клиент получает ошибку сертификата | проверьте CA/имя/срок; не отключайте проверку на клиенте |
| сервис ушёл в start-limit | `systemctl reset-failed angara.service`; устраните конфигурацию/порт, затем `systemctl start angara.service`. systemd пишет `angara.service: Start request repeated too quickly.` Writer поднимется сам, если он включён (`systemctl is-enabled angara-control.service`); проверьте оба сокета из §11.7 |
| `Too many open files` | `LimitNOFILE=16384`; проверьте `log_dropped`, активные соединения и pool |
| журнал не содержит записей | `observability.log_level`, journald, `log_dropped`; `serve` пишет JSON только в stderr/journal |

При аварийной остановке сначала сохраните `journalctl -u angara` и
`angaractl status`, затем перезапускайте. Не вставляйте пароли, PHC и
приватные ключи в Issue/PR/CI-артефакты.

## 13. Локальная web-панель M12

Раздел описывает реализованную в 12.2 службу `angara-web.service`.
Полный контракт — [M12_WEB](tasks/M12_WEB.md). Панель обязательна для M12,
но остаётся выключенной по умолчанию; её сбой не затрагивает proxy/TUI.
Экраны мониторинга, users/blocks, ACL/config и SSE-лента реализованы в 12.3–12.5.

### 13.1. Установка и включение

Установщик создаёт системного пользователя `angara-web` (без root) с
фактическим членством в группах `angara` и `angara-admin`, каталоги
`/etc/angara-web` и `/etc/angara-web/tls` (`0750 root:angara-web`) и unit
`angara-web.service`. Служба не включается и не запускается автоматически.
Повторная установка и `angaractl upgrade`/`rollback` между релизами с
`angara-web.service` сохраняют `/etc/angara-web/web.toml`, TLS, web-учётки и
состояние `enabled`: выключенная панель остаётся выключенной, включённая —
включённой. После успешного `upgrade`/`rollback` активная панель
перезапускается (`systemctl try-restart`) и работает с бинарником нового
`current`; ошибка перезапуска web печатает `web=restart_failed` и
предупреждение, но не откатывает proxy. `angaractl status` показывает
`web_service`, `web_active_state`, `web_unit_state` и путь журнала.

Откат на релиз до M12, в котором нет `angara-web.service`, останавливает и
выключает панель и удаляет unit; `/etc/angara-web` с конфигом, TLS и
учётками сохраняется. При последующем возврате на M12 unit ставится
выключенным: включите панель снова командой `systemctl enable --now
angara-web.service`. Для такого отката используйте `angaractl rollback`, а не
полный `install.sh` старого релиза: старый установщик отказывается работать,
когда в группе `angara` есть участник `angara-web`.

Статические CSS/JS входят в release archive в `share/angara-web/static/`,
встроены в бинарник и отдаются с версионированным URL; npm/CDN на стенде не
нужны. Файлы в `share/angara-web/static/` нужны для аудита и манифеста;
служба отдаёт встроенные копии, поэтому правка этих файлов на стенде ничего
не меняет. `angaractl install/upgrade/activate/recover` вызывает
`install.sh --ensure-web-runtime` и создаёт пользователя и каталоги на пути
активации; архив M12 без такой поддержки требует полного `install.sh` до
включения web.

IP и порт задаются в `/etc/angara-web/web.toml` (`0640
root:angara-web`); по умолчанию `127.0.0.1:7029`. Допустим назначенный
системе IPv4/IPv6-адрес; wildcard `0.0.0.0`/`::` и порт ниже 1024
отклоняются. Адрес не из loopback доступен из сети; ограничение firewall —
ответственность администратора. Посмотреть адреса: `ip -br addr`.

При bind не из loopback любой, кто видит порт, может временно закрыть вход
для всех: лимит 20 неудачных попыток в минуту действует на всю службу.
Ограничивайте доступ firewall и не публикуйте панель в интернет.

```toml
schema_version = 1

[server]
bind = "127.0.0.1:7029"

[tls]
cert_chain_file = "/etc/angara-web/tls/panel-chain.pem"
private_key_file = "/etc/angara-web/tls/panel-key.pem"
```

Проверьте владельца и режим: `sudo chown root:angara-web
/etc/angara-web/web.toml && sudo chmod 0640 /etc/angara-web/web.toml`.

После установки TLS и первой учётки:

```sh
sudo systemctl enable --now angara-web.service
sudo systemctl status angara-web.service
```

Занятый или несуществующий адрес, отсутствующий сертификат и ошибка
разбора учёток не дают web-службе стартовать; `angara.service` и TUI
продолжают работать.

### 13.2. TLS и SSH-туннель

TLS обязателен; HTTP-fallback отсутствует. Для `127.0.0.1` сертификат должен
содержать `IP:127.0.0.1` и `DNS:localhost`. Для `::1` — IP SAN `::1` и
`localhost`. Для другого адреса — его IP SAN (DNS — при обращении по имени).
Просроченный сертификат, несовпадение SAN и ошибка ключа отклоняются на
старте. Пример локального CA:

```sh
umask 077
openssl req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes \
  -keyout panel-ca.key -out panel-ca.pem \
  -subj "/CN=Angara M12 local CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
cat >panel.ext <<'EOT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
EOT
openssl req -newkey rsa:3072 -sha256 -nodes \
  -keyout panel-key.pem -out panel.csr -subj "/CN=127.0.0.1"
openssl x509 -req -sha256 -days 825 -in panel.csr \
  -CA panel-ca.pem -CAkey panel-ca.key -CAcreateserial \
  -extfile panel.ext -out panel-chain.pem

sudo install -d -m 0750 -o root -g angara-web /etc/angara-web/tls
sudo install -m 0640 -o root -g angara-web panel-chain.pem \
  /etc/angara-web/tls/panel-chain.pem
sudo install -m 0640 -o root -g angara-web panel-key.pem \
  /etc/angara-web/tls/panel-key.pem
```

Импортируйте `panel-ca.pem` в доверенные корни браузера. Файлы панели лежат
отдельно от `/etc/angara`; web-служба не читает users-файл, конфигурацию и
TLS-ключи прокси.

SSH local forwarding:

```sh
ssh -L 7029:127.0.0.1:7029 user@server
# затем https://127.0.0.1:7029/
```

Локальный порт туннеля должен совпадать с портом панели (`bind`). Вариант
`-L 8443:127.0.0.1:7029` даст `Host: 127.0.0.1:8443` и `400`.

### 13.3. Web-учётки

Web-учётки отделены от пользователей прокси и хранятся в
`/etc/angara-web/accounts.toml` (`0640 root:angara-web`). Первая запись
создаётся локально, скрытым вводом, только root:

```sh
sudo angara web user add --username operator --role admin
sudo angara web user add --username watcher --role observer
sudo angara web user passwd --username operator
sudo angara web user role --username watcher --role admin
sudo angara web user revoke --username watcher
sudo angara web user list
```

`--password-stdin` — только для автоматизированных тестов; пароль не
принимается через argv или переменные окружения. Пустое хранилище закрывает
вход; автоматического «первого администратора» через браузер нет. После
успешной записи CLI посылает `SIGHUP` активной службе. Смена пароля, роли и
отзыв аннулируют сессии этой учётки; ошибка перечитывания файла закрывает
вход и аннулирует все сессии.

### 13.4. Сессии, изоляция и ограничения

Сессия живёт 30 минут без активности и не более 8 часов; SSE её не
продлевает. Cookie `__Host-angara_session` — `Secure`, `HttpOnly`,
`SameSite=Strict`, без `Domain`. Вход и изменяющие запросы защищены CSRF;
`Host` и `Origin` проверяются по адресу из `bind`. Панель принимает только
`GET`/`POST`; CORS и HTTP-fallback отсутствуют.

Служба работает от `angara-web` без root и возможностей, с
`InaccessiblePaths=/etc/angara`; подключение к `control-read.sock`
запрещено правами `0600 angara:angara` и даёт `EACCES`. Публичный
`/run/angara/control.sock` доступен через группу `angara`. Журнал:
`journalctl -u angara-web.service`; пароли, PHC, cookie и тела запросов в
него не попадают.

`angaractl status` показывает `web_service`, `web_active_state`,
`web_unit_state` и безопасную команду просмотра журнала. Панель не
публикуется в интернет, не управляет несколькими серверами, не делает SSO
и не перезапускает прокси. Для работы с другой машины используйте SSH-туннель
и доверенный сертификат.

### 13.5. Мониторинг, соединения и события M12.3

После входа доступны read-only экраны:

- `/overview` — поколение, writer, счётчики, лимиты, свежесть снимка;
- `/routes` — listeners, egress и routing; observer не видит bind/bind_ip и default_parent;
- `/connections` — страницы соединений; закрытие соединения из панели недоступно в API v1;
- `/events` — лента событий через SSE.

`/api/connections` принимает только `offset` и `limit`; `limit` не больше 100. `/api/events` принимает `cursor` или `Last-Event-ID`; при устаревшем курсоре и после рестарта writer-а/смены `instance_id` приходит `resync`, после которого экран автоматически перечитывает снимок и страницы. Пока новые данные не получены, показывается отметка «устарело». Одна upstream-подписка и один общий снимок обслуживают все вкладки; медленная вкладка закрывается по лимиту очереди, не задерживая остальные. Для observer из событий остаются только `cursor`, `kind`, `at`, `generation`.

На экране соединений страница обновляется раз в 5 секунд, пока вкладка видима. Строка с клавиатурным фокусом запоминается в `sessionStorage` и получает фокус после обновления, поэтому навигация по таблице не сбрасывается. Если выделен текст (например, для копирования), обновление откладывается и выполняется после снятия выделения; до этого показывается отметка об устаревании. Выбранная строка сохраняется в `sessionStorage` вместе с `offset` страницы. Если она исчезла после обновления на той же странице, панель явно показывает «Выбранное соединение завершилось»; при переходе на другую страницу ложной отметки нет.

Если поток SSE закрыт (например, вторая вкладка той же сессии получила `429` из-за лимита одного потока на сессию), экран показывает «устарело» и переходит на редкое обновление страницы раз в 12 секунд, пока вкладка видима. После восстановления SSE и `resync` экран снова перечитывает данные.

SSE не продлевает idle-сессию: после 30 минут без обычных запросов сессия истекает, поток закрывается.

### 13.7. ACL и конфигурация M12.5

`/access` доступен только администратору. Разделы `summary`, `source`, `rules`, `ip_rules` используют `access`, `access.preview` и `access.apply`. Изменения передаются типизированным `change`; для `rule_update`/`ip_update` в форму нужно вносить полный набор сохраняемых селекторов — отсутствующие удаляются. Индексы в таблице глобальные (с учётом `offset`). Preview показывает затронутое правило и соседей; применять нужно именно показанный `change` при той же `disk_config_version`. Если активная и дисковая версии конфигурации различаются, страница показывает активную политику и предупреждает, что изменения применяются к файлу на диске: индексы могут не совпадать, сверьте «До:» в preview. Конфликт версии не перезаписывает файл; `invalid_candidate` показывает безопасные поля.

`/config` доступен наблюдателю и администратору. Наблюдатель видит активные/дисковые версии config и users, поколение, `last_reload`, `valid`, но не пути, `detail` и `writable`. Администратор может выполнить `config.validate` и `config.apply`; `apply` передаёт `expected_version` и `expected_generation`. `restart_required` оставляет прежнюю политику, `saved` означает только запись/валидность без применения, `unknown` требует ручной сверки версий. Рестарт прокси из браузера не выполняется.

### 13.6. Пользователи и блокировки M12.4

Экраны `/users` и `/blocks` доступны только роли «Администратор». Наблюдатель получает `403` и на страницы, и на `/api/users`, `/api/blocks`; логины и сроки не попадают в его JSON/SSE.

На `/users` доступны поиск по логину, создание пользователя и смена пароля. Пароль передаётся только в JSON-теле POST, не попадает в URL, журналы и `localStorage`; поля очищаются после ответа. Создание и смена пароля используют `users_version` из снимка как `expected_version` и `operation_id` вида `web-` + 32 hex. `operation_id` относится к точному запросу: writer кэширует результат по id, операции и логину, но не по паролю. Повтор с тем же id допустим для клиента, который отправляет тот же самый запрос в окне writer-а (10 минут, до смены `instance_id`). Панель после «Результат неизвестен» очищает поля паролей; новый ввод пароля создаёт новый id, поэтому повтор из панели — явная новая операция. Если первая запись уже прошла, повтор с прежним `expected_version` даёт «Конфликт»: обновите страницу и сверьте пользователя. Не повторяйте старый id с другим паролем.

На `/blocks` можно задать бессрочную блокировку, длительность из списка (сервер пересчитывает срок в UTC) или абсолютную дату в часовом поясе браузера. Снятие блокировки сохраняет пользователя. Новые HTTP-запросы и CONNECT блокированного пользователя получают `407`, уже установленный CONNECT не разрывается; временная блокировка истекает без перезаписи TOML. `conflict`/`unknown` показывают действующую версию и не повторяют запись автоматически. Пока в форме есть несохранённый черновик или фокус, автоматическое обновление страницы откладывается; после сброса формы или успешной отправки экран перечитывается.
