# CryptoCore — Спринт 3. CSPRNG и автоматическая генерация ключей

Это **самостоятельная накопительная версия** криптографического учебного проекта. Внутри есть весь код спринтов 1–3 и нет новых функций из будущих спринтов.

## Установка

Python 3.10+:

```powershell
py -m pip install -e ".[test]"
python tests/run_tests.py
```

Linux/macOS: `python3 -m pip install -e '.[test]'` и `python3 tests/run_tests.py`.

Если команда `cryptocore` ещё недоступна, попробуй `python -m cryptocore` с теми же аргументами.

## Что нового

- Появился выделенный модуль cryptocore/csprng.py с функцией generate_random_bytes(num_bytes).
- Генератор использует os.urandom(), а не псевдослучайный random; обработаны некорректные размеры.
- Ключ --key при шифровании теперь необязателен: программа создаёт случайный AES-128 ключ и выводит его HEX ровно один раз; при расшифровке ключ обязателен.
- Генерация IV из спринта 2 перенесена на общий CSPRNG; добавлены тесты уникальности и скрипт подготовки данных для NIST STS.

## Пример команд

```bash
cryptocore --algorithm aes --mode ctr --encrypt --input examples/message.txt --output ctr.enc
cryptocore --algorithm aes --mode ctr --decrypt --key ВСТАВЬ_ВЫВЕДЕННЫЙ_HEX_КЛЮЧ --input ctr.enc --output ctr.dec
```

**Входной файл:** `examples/message.txt` (дублируется также в `docs/examples/message.txt`).

## Документы

- `SPRINT_3_REPORT.pdf` — краткий отчёт для преподавателя.
- `SPRINT_3_CHANGES.md` — подробные изменения, новые файлы, формулы, контроль и вывод.
- `requirements_sprint_3.pdf` — исходная методичка для этого спринта.

## Примечания

Это учебная, не прошедшая независимый аудит реализация; ECB и другие классические режимы не обеспечивают целостность. GitHub/GitLab публикация осуществляется отдельно владельцем проекта.

## Дополнительные внешние проверки (17.12.2026)

Подробный текущий статус и подтверждающие логи: `docs/verification/STATUS.md`.


## Проверки после замечаний преподавателя (22.12.2026)

- Основной backend PyCryptodome: `python scripts/check_pycryptodome.py`; **не подтверждён в изолированной среде**. Установите `python -m pip install -e ".[test]"` на Windows/в GitHub Actions.
- Официальный NIST STS: инструкция `docs/NIST_STS.md`, запускающий скрипт `scripts/run_nist_sts.py`. **Не выполнено локально**, официальный пакет не удалось скачать.
