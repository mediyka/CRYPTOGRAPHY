# CryptoCore — Спринт 1. AES-128: ECB и PKCS#7

Это **самостоятельная накопительная версия** криптографического учебного проекта. Внутри есть весь код спринтов 1–1 и нет новых функций из будущих спринтов.

## Установка

Python 3.10+:

```powershell
py -m pip install -e ".[test]"
python tests/run_tests.py
```

Linux/macOS: `python3 -m pip install -e '.[test]'` и `python3 tests/run_tests.py`.

Если команда `cryptocore` ещё недоступна, попробуй `python -m cryptocore` с теми же аргументами.

## Что нового

- Создана самостоятельная консольная программа cryptocore и структура Python-проекта.
- Подключён библиотечный AES-128: блок и ключ по 16 байт; собственная реализация AES-примитива не требуется.
- Режим ECB написан отдельно: каждый блок шифруется независимо; добавлено PKCS#7 при записи и проверка padding при чтении.
- Реализован ввод/вывод двоичных файлов, проверка ключа HEX и обработка ошибок.

## Пример команд

```bash
cryptocore --algorithm aes --mode ecb --encrypt --key 00112233445566778899aabbccddeeff --input examples/message.txt --output ecb.enc
cryptocore --algorithm aes --mode ecb --decrypt --key 00112233445566778899aabbccddeeff --input ecb.enc --output ecb.dec
```

**Входной файл:** `examples/message.txt` (дублируется также в `docs/examples/message.txt`).

## Документы

- `SPRINT_1_REPORT.pdf` — краткий отчёт для преподавателя.
- `SPRINT_1_CHANGES.md` — подробные изменения, новые файлы, формулы, контроль и вывод.
- `requirements_sprint_1.pdf` — исходная методичка для этого спринта.

## Примечания

Это учебная, не прошедшая независимый аудит реализация; ECB и другие классические режимы не обеспечивают целостность. GitHub/GitLab публикация осуществляется отдельно владельцем проекта.


## Проверки после замечаний преподавателя (22.12.2026)

- Основной backend PyCryptodome: `python scripts/check_pycryptodome.py`; **не подтверждён в изолированной среде**. Установите `python -m pip install -e ".[test]"` на Windows/в GitHub Actions.
