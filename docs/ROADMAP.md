# Angara — этапы разработки

**M00–M12 завершены.** Первый публичный выпуск — v0.1.0, он включает все эти этапы. Первое рабочее развёртывание остаётся отдельным решением владельца.

## Первый выпуск v0.1

| Этап | Зависимость | Результат | Основная приёмка |
| --- | --- | --- | --- |
| M00 — решения | Нет | DONE: требования и архитектура согласованы, PR #1 слит | Issue #2 закрыт |
| M01 — каркас | M00 | DONE: crate, CLI, TOML, check, runtime, lockfile и CI; PR #4 слит | Повторное ревью ACCEPTED; 53 теста и CI прошли; Issue #3 закрыт |
| M02 — назначение и политика | M01 | DONE: target, source gate, pre-DNS ACL, IP-политика, DNS, egress/routing и dial; PR #7 слит | ACCEPTED на f487996; 127 Linux-тестов и CI, четыре замечания закрыты |
| M03 — HTTP | M02 | DONE: HTTP/1.1 serve, несколько listeners, bounded origin pool; PR #10 слит | ACCEPTED на 96af256; 196 основных + 2 resource теста, R1–R9 закрыты; merge 9330cd5 |
| M04 — CONNECT | M03 | DONE: TCP-туннели, TLS сайта сквозь CONNECT, bounded relay/lifecycle; PR #13 слит | ACCEPTED на e7afedf; 242 основных + 3 resource checks, R1–R5 закрыты; merge 4903788 |
| M05 — пользователи | M04 | DONE: Argon2id users/CLI, Basic, user ACL/routing, pool isolation, bounded auth; PR #16 слит | ACCEPTED на349a4e5; 311 основных + 3 resource checks, R1–R3 закрыты; merge be548e5 |
| M06 — TLS до proxy | M05 | DONE: HTTPS ingress, cert/key snapshot, bounded TLS admission и общий HTTP/CONNECT/auth; PR #19 слит | ACCEPTED на c1b9f1b, R1–R3 закрыты;357+3/CI43403004578; merge60aebda |
| M07 — эксплуатация | M06 | DONE. Атомарный reload, общие лимиты, JSON-журнал, метрики и внутренний сервис управления | PR #22 слит в `4656430` после ACCEPTED на `fdf8046`. 412 основных тестов и три ресурсные проверки |
| M08 — кандидат v0.1 | M07 | DONE: архив Linux с манифестом, установка, обновление и откат, systemd, эксплуатационная документация; PR #25 слит | ACCEPTED на `515365a`, архив B `e6fba641…`; полный CI с часовым soak [44315861684](https://github.com/AlexiVladSmol/Angara/actions/runs/44315861684); merge `b1e82ef`. [M08-r1](tasks/M08_RELEASE_CANDIDATE.md) · [Issue #23](https://github.com/AlexiVladSmol/Angara/issues/23) |

Этапы M00–M08 приняты и слиты. M08 принят 19 ноября 2026 года на `515365a` и слит через PR #25 (`b1e82ef`), Issue #23 закрыто. После слияния тесты и CI доработаны в #28, #30, #32, #34, #36 и #38 без изменения `src/` и `packaging/`; принятый архив прежний. [Заключение M08](https://github.com/AlexiVladSmol/Angara/pull/25#issuecomment-7001950215) · [Полный CI с soak](https://github.com/AlexiVladSmol/Angara/actions/runs/44315861684)

Установка на рабочем сервере остаётся решением владельца.

M02 реализует лимиты, необходимые DNS/connect; M03 и M04 — необходимые пределы сетевых путей; M05 — лимиты auth; M06 — handshake и TLS buffering. M07 объединяет их эксплуатационные настройки и проверяет весь жизненный цикл. Защита ресурсов добавляется вместе с соответствующей функцией.

M06 даёт настоящий защищённый ingress, но release/эксплуатационная готовность v0.1 оценивается после M07/M08. Публичный запуск промежуточной версии не является критерием разработки.

## Обязательное развитие после v0.1 и отдельное возможное расширение

| Этап | Содержание | Статус и условия |
| --- | --- | --- |
| M09 — parent proxy / v0.2 | HTTP/TLS до родителя, отдельные credentials, egress, CONNECT к проверенному IP и защита от петель | DONE. [PR #45](https://github.com/AlexiVladSmol/Angara/pull/45) слит в `83a468c`, [Issue #42](https://github.com/AlexiVladSmol/Angara/issues/42) закрыта. На `b9e0cb4` прошёл [полный CI с часовым soak](https://github.com/AlexiVladSmol/Angara/actions/runs/45135038640) |
| M10 — HTTP cache / v0.3, ОБЯЗАТЕЛЬНО | Ограниченный HTTP-кеш в RAM для прямых маршрутов. Дисковый кеш требует отдельного решения | DONE. [PR #5](https://github.com/AlexiVladSmol/Angara2/pull/5) слит в `a53d3e6`, задача [#1](https://github.com/AlexiVladSmol/Angara2/issues/1) закрыта. В [приёмочном прогоне](https://github.com/AlexiVladSmol/Angara2/actions/runs/45827741649) прошли 12 проверок, включая часовой soak. Доработки по задачам [#6](https://github.com/AlexiVladSmol/Angara2/issues/6), [#7](https://github.com/AlexiVladSmol/Angara2/issues/7) и [#8](https://github.com/AlexiVladSmol/Angara2/issues/8) слиты через [PR #9](https://github.com/AlexiVladSmol/Angara2/pull/9), [PR #10](https://github.com/AlexiVladSmol/Angara2/pull/10) и [PR #11](https://github.com/AlexiVladSmol/Angara2/pull/11). Итоговый [CI на `69d7093`](https://github.com/AlexiVladSmol/Angara2/actions/runs/45997965127) прошёл |
| M11 — TUI, ОБЯЗАТЕЛЬНО | Локальный API, статус, соединения, users/ACL, конфигурация, ресурсы и egress | DONE: TUI, JSONL API v1, writer, users v2, блокировки и ACL; PR #26 слит в `28fb332`, Issue #18 и стендовая #20 закрыты. Полный soak [46189854917](https://github.com/AlexiVladSmol/Angara2/actions/runs/46189854917) прошёл; M11 завершён 29.11.2026 |
| M12 — локальная web-панель, ОБЯЗАТЕЛЬНО | Отдельная `angara-web.service`, HTTPS, web-учётки/роли, мониторинг, users/blocks, ACL/config, SSE, упаковка и приёмка. Bind настраиваемый, по умолчанию `127.0.0.1:7029`; служба выключена по умолчанию. Контракт — [M12_WEB](tasks/M12_WEB.md). Задачи: [#28](https://github.com/AlexiVladSmol/Angara2/issues/28)–[#34](https://github.com/AlexiVladSmol/Angara2/issues/34) | DONE: B01–B12 приняты 04.12.2026, [отчёт](https://github.com/AlexiVladSmol/Angara2/issues/34). Часовой soak [47198008243](https://github.com/AlexiVladSmol/Angara2/actions/runs/47198008243) прошёл. Входит в v0.1.0 |
| M13 — TUI 2 | Навигация стрелками, подсказки, таймер, блокировки с экрана пользователей (T1); полный редактор ACL (T2); соединения с IP, пользователями и назначениями по D80 (T3); закрытие соединений по D81 (T4); web-панель (T5). Контракт — [M13_TUI2_TOFU](tasks/M13_TUI2_TOFU.md) | PLANNED: утверждено 10.12.2026, D80–D83. Каждая задача — с soak по D57 |
| TOFU и выпуск v0.1.1 | `angara tls init`/`angara tls fingerprint` (H1), выпуск v0.1.1 (D84); клиент [Bratsk](https://github.com/AlexiVladSmol/Bratsk): CI и правила (H0), проверка ключа сервера (H2), ручная приёмка (H3) | PLANNED: утверждено 10.12.2026, D82, D84 |

Стендовая [проверка Squid с TLS и Basic](https://github.com/AlexiVladSmol/Angara/issues/46) на реальном родителе выполнена до первого рабочего развёртывания. M11 завершён 29.11.2026: исправления #25/#26 слиты в `28fb332`, #18/#20 закрыты, soak [46189854917](https://github.com/AlexiVladSmol/Angara2/actions/runs/46189854917) прошёл. После v0.1 планируются испытания других Linux-дистрибутивов; конкретная матрица уточняется отдельно. Дополнительные задачи: bandwidth limits, квоты трафика, auth backend, ARM64 и пакеты. Они получают собственные решения и задания; не добавляются в реализацию случайно.

## Порядок выдачи заданий

1. Claude Opus 5.5 уточняет контракты ближайшего этапа, исходя из уже принятого кода.
2. Создаёт Issue с границами, criteria и тестовыми сценариями; перечисляет зависимости и документы.
3. DeepSeek предлагает короткий план, реализует код и тесты, открывает PR.
4. CI проверяет коммит; DeepSeek прикладывает SHA и результаты, включая непрошедшие/пропущенные проверки.
5. Claude Opus 5.5 проводит ревью; DeepSeek исправляет замечания.
6. Владелец принимает изменение или поручает слияние. Claude Opus 5.5 обновляет ход разработки и готовит следующее задание.

Детальный план всех будущих файлов не замораживается заранее. Новые сведения о HTTP-клиентах, нагрузке и ограничениях дистрибутива должны корректировать следующие задания через явные решения.

## Критерий готовности v0.1

- Все F01–F11 и N01–N09 имеют проверку либо согласованное документированное исключение.
- Обязательные проверки текущего релизного SHA проходят; неподтверждённые пропуски закрыты.
- Нет открытых блокирующих замечаний по protocol framing, ACL, credentials, resource exhaustion и утечкам.
- Проверены установка, конфигурация, TLS, авторизация, журналирование, остановка и обновление на целевой системе.
- Зафиксированы поддерживаемые протоколы, известные ограничения и результаты нагрузки; заявлений о более высокой скорости, чем Squid, без измерений нет.
- Владелец согласовал выпуск и сценарий первого развёртывания.
