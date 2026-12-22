# CryptoCore — Спринт 4. SHA-256 и SHA3-256 с нуля

Это **самостоятельная накопительная версия** криптографического учебного проекта. Внутри есть весь код спринтов 1–4 и нет новых функций из будущих спринтов.

## Установка

Python 3.10+:

```powershell
py -m pip install -e ".[test]"
python tests/run_tests.py
```

Linux/macOS: `python3 -m pip install -e '.[test]'` и `python3 tests/run_tests.py`.

Если команда `cryptocore` ещё недоступна, попробуй `python -m cryptocore` с теми же аргументами.

## Что нового

- Добавлена самостоятельная команда cryptocore dgst для хеширования файлов.
- SHA-256 реализован с нуля: блоки по 512 бит, padding с битовой длиной, 64 раунда компрессии и 8 слов состояния.
- SHA3-256 реализован с нуля на основе sponge/Keccak-f[1600], 24 раунда, доменное дополнение 0x06.
- Обработка больших файлов происходит частями; результаты печатаются в нижнем HEX и могут сохраняться в файл.

## Пример команд

```bash
cryptocore dgst --algorithm sha256 --input examples/message.txt
cryptocore dgst --algorithm sha3-256 --input examples/message.txt --output digest.sha3
```

**Входной файл:** `examples/message.txt` (дублируется также в `docs/examples/message.txt`).

## Документы

- `SPRINT_4_REPORT.pdf` — краткий отчёт для преподавателя.
- `SPRINT_4_CHANGES.md` — подробные изменения, новые файлы, формулы, контроль и вывод.
- `requirements_sprint_4.pdf` — исходная методичка для этого спринта.

## Примечания

Это учебная, не прошедшая независимый аудит реализация; ECB и другие классические режимы не обеспечивают целостность. GitHub/GitLab публикация осуществляется отдельно владельцем проекта.

## Дополнительные внешние проверки (17.12.2026)

Подробный текущий статус и подтверждающие логи: `docs/verification/STATUS.md`.


## Проверки после замечаний преподавателя (22.12.2026)

- Основной backend PyCryptodome: `python scripts/check_pycryptodome.py`; **не подтверждён в изолированной среде**. Установите `python -m pip install -e ".[test]"` на Windows/в GitHub Actions.
- Официальный NIST STS: инструкция `docs/NIST_STS.md`, запускающий скрипт `scripts/run_nist_sts.py`. **Не выполнено локально**, официальный пакет не удалось скачать.
- Реальные бенчмарки и логи в `docs/BENCHMARKS.md`. Проверка 1025 МиБ проведена с собственной реализацией SHA-256, ускоренной через JIT: `docs/verification/sprint4_sha256_large_1025MiB.log` (обычная Python-версия на 1+ ГиБ не запускалась).
