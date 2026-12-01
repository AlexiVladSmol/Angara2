# Ревью PR #40 (Issue #32, P3 из M12.5) на `39da2fb`

**Вердикт: APPROVE по коду.** P3 из повторного ревью #39 на `4e0d4c6` закрыт. Блокирующих замечаний нет. Перед слиянием нужен soak по D57 на финальном SHA.

- Head: `39da2fb5337c7b53839703c4eb18cf3701424af6`, база `main` `eed6ad0`. Один коммит, сливается без конфликтов.
- PR CI: [46596894037](https://github.com/AlexiVladSmol/Angara2/actions/runs/46596894037), success. Push CI на `main` `eed6ad0` ([46584098702](https://github.com/AlexiVladSmol/Angara2/actions/runs/46584098702)) тоже success.
- Автор и коммиттер: `AlexiVladSmol` noreply. Изменён только `src/control_edit.rs` (+7/−1). Зависимости, протокол API v1 и поля preview не меняются.

Тесты сам не запускал. Проверял по diff `eed6ad0..39da2fb` и CI.

## Проверка

Для `rule_delete`/`ip_delete` позиция больше не обрезается через `min(len - 1)`. Соседи берутся по стыку в документе после правки: «до» — `post[i-1]`, «после» — `post[i]`. За концом массива `tables.get` возвращает `None`. Все случаи на `[a, b, c]`:

| Удаление | До | После |
| --- | --- | --- |
| 0 | нет | `b` |
| 1 | `a` | `c` |
| 2 | `b` | нет |
| единственное правило | нет | нет (пустой массив, ранний выход) |

Индекс за пределами массива до `access_neighbors` не доходит: `apply_access_edit` отклоняет его раньше (`control_write.rs:806`). Поэтому позицию без обрезки можно использовать безопасно. Для create, update и move ветки не изменились. В тест `access_neighbors_report_post_edit_order` добавлена точная проверка удаления последнего правила. `ip_delete` проходит по той же ветке.

## Nit (не блокирует)

Doc-комментарий над `access_neighbors` (`control_edit.rs:497–499`) остался от первой версии: «`before` selects the pre-edit position for moves; the caller computes the second side after applying the edit». Сейчас оба соседа берутся из документа после правки. Можно поправить при случае, отдельный soak ради этого не нужен.

## Дальше

1. Меняется `src/`, поэтому перед слиянием владелец запускает `workflow_dispatch` с soak (D57) на head ветки после коммита с этой копией ревью.
2. Я проверяю результат soak. Слияние — по команде владельца.
