# Повторное ревью PR #41 (Issue #33, M12.6) на `1cac236`

**Вердикт: APPROVE по коду.** Оба P2 и все три P3 из ревью на `6898a27` закрыты. Блокирующих замечаний нет. Для слияния остался soak по D57 на финальном SHA.

- Head: `1cac2369568d7ed1d65ac57fc9ee8eac9329117d`, два коммита поверх копии ревью `a4c27ea`, без force-push. С `main` `0565d30` сливается без конфликтов.
- PR CI: [46665748240](https://github.com/AlexiVladSmol/Angara2/actions/runs/46665748240), success с четвёртой попытки. Первые три попытки упали только в «Real systemd boot and enable» на шаге debootstrap: зеркало Ubuntu не отдало пакеты (`Couldn't download packages … after 4 attempt(s)`). С изменениями это не связано. Задача «A to B to A upgrade and rollback» с новым сценарием прошла с первой попытки.
- Автор и коммиттер: `AlexiVladSmol` noreply. Новых зависимостей нет, API v1 не меняется.

Тесты сам не запускал. Проверял по diff `a4c27ea..1cac236` и CI.

## Итог по замечаниям

| № | Что сделано | Итог |
| --- | --- | --- |
| P2-1 | `restart_web_if_active` вызывается в конце `activate_candidate` (install, upgrade, rollback, activate) и в `recover`. Если web была active, выполняется `systemctl try-restart`, вывод `web=restarted`. При ошибке выводится `web=restart_failed` и предупреждение в stderr, proxy не откатывается. Выключенная служба не трогается. Тест: M12 → M12 upgrade и rollback, PID web сменился, `/proc/<pid>/exe` указывает в ожидаемый релиз, страница входа отдаёт 200. | закрыт |
| P2-2 | ADMIN_GUIDE §7 и §13.1 описывают откат на релиз без web: unit выключается, останавливается и удаляется, `/etc/angara-web` сохраняется, после возврата панель включается вручную, откатываться только через `angaractl rollback`. В `tests/m08/upgrade.sh` архив A и отдельный «pre-web» вариант собраны без `angara-web.service`. Проверены upgrade и rollback на него и возврат на B: unit удалён и возвращается выключенным, хеши `/etc/angara-web` и `/etc/angara` не меняются, writer snapshot и HTTPS 200 работают. | закрыт |
| P3-1 | `build-release.sh` пропускает статику только без `src/web/`, иначе `die`. | закрыт |
| P3-2 | `asset_version()` через `LazyLock`, возвращает `&'static str`. | закрыт |
| P3-3 | ADMIN_GUIDE: файлы в `share/angara-web/static/` нужны для аудита и манифеста, служба отдаёт встроенные копии. | закрыт |

## P3 (не блокирует)

`angara-web.service` имеет `Type=exec`, поэтому `try-restart` завершается успешно, как только запущен процесс. Если новый бинарник затем падает (например, на bind или TLS), `angaractl` уже напечатал `web=restarted`. Падение видно только в `angaractl status` и журнале. Можно после `try-restart` коротко подождать и проверить `is-active`, либо в ADMIN_GUIDE уточнить, что `web=restarted` означает только запуск процесса. Proxy это не затрагивает.

## Дальше

1. Меняются `src/` и `packaging/`, поэтому перед слиянием владелец запускает `workflow_dispatch` с soak (D57) на head ветки после коммита с этой копией ревью.
2. Я проверяю результат soak. Слияние — по команде владельца.
