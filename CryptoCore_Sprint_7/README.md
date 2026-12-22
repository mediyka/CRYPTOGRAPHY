# CryptoCore — Спринт 7. PBKDF2-HMAC-SHA256 и иерархия ключей

Это **самостоятельная накопительная версия** криптографического учебного проекта. Внутри есть весь код спринтов 1–7 и нет новых функций из будущих спринтов.

## Установка

Python 3.10+:

```powershell
py -m pip install -e ".[test]"
python tests/run_tests.py
```

Linux/macOS: `python3 -m pip install -e '.[test]'` и `python3 tests/run_tests.py`.

Если команда `cryptocore` ещё недоступна, попробуй `python -m cryptocore` с теми же аргументами.

## Что нового

- Добавлен PBKDF2-HMAC-SHA256: последовательности U1..Uc и XOR для каждого блока результата реализованы вручную.
- Системный hashlib.sha256 может ускорять вложенный HMAC; режим pure_python=True использует SHA-256 из спринта 4.
- Вынесена самостоятельная функция derive_key(master_key, context, length) для иерархии ключей; ETM переключён на этот общий модуль.
- Появилась команда cryptocore derive с параметрами пароля, соли HEX, количества итераций и длины; поддержаны пароль из файла и переменной окружения.

## Пример команд

```bash
cryptocore derive --algorithm pbkdf2 --password password --salt 73616c74 --iterations 1000 --length 32
cryptocore derive --password-file examples/message.txt --iterations 100000 --length 32 --output derived.key
```

**Входной файл:** `examples/message.txt` (дублируется также в `docs/examples/message.txt`).

## Документы

- `SPRINT_7_REPORT.pdf` — краткий отчёт для преподавателя.
- `SPRINT_7_CHANGES.md` — подробные изменения, новые файлы, формулы, контроль и вывод.
- `requirements_sprint_7.pdf` — исходная методичка для этого спринта.

## Примечания

Это учебная, не прошедшая независимый аудит реализация; ECB и другие классические режимы не обеспечивают целостность. GitHub/GitLab публикация осуществляется отдельно владельцем проекта.

## Дополнительные внешние проверки (17.12.2026)

Подробный текущий статус и подтверждающие логи: `docs/verification/STATUS.md`.


## Проверки после замечаний преподавателя (22.12.2026)

- Основной backend PyCryptodome: `python scripts/check_pycryptodome.py`; **не подтверждён в изолированной среде**. Установите `python -m pip install -e ".[test]"` на Windows/в GitHub Actions.
- Официальный NIST STS: инструкция `docs/NIST_STS.md`, запускающий скрипт `scripts/run_nist_sts.py`. **Не выполнено локально**, официальный пакет не удалось скачать.
- Реальные бенчмарки и логи в `docs/BENCHMARKS.md`. Проверка 1025 МиБ проведена с собственной реализацией SHA-256, ускоренной через JIT: `docs/verification/sprint4_sha256_large_1025MiB.log` (обычная Python-версия на 1+ ГиБ не запускалась).
- PBKDF2 независимая проверка `openssl kdf`: `docs/verification/sprint7_openssl_kdf_2026-12-22.log` — четыре совпадения.
