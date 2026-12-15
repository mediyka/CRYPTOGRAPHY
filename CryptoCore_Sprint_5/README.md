# CryptoCore — Спринт 5. HMAC-SHA256 и проверка подлинности

Это **самостоятельная накопительная версия** криптографического учебного проекта. Внутри есть весь код спринтов 1–5 и нет новых функций из будущих спринтов.

## Установка

Python 3.10+:

```powershell
py -m pip install -e ".[test]"
python tests/run_tests.py
```

Linux/macOS: `python3 -m pip install -e '.[test]'` и `python3 tests/run_tests.py`.

Если команда `cryptocore` ещё недоступна, попробуй `python -m cryptocore` с теми же аргументами.

## Что нового

- Написан собственный HMAC-SHA256 поверх SHA-256 из спринта 4.
- Обрабатываются ключи любой длины: длинные предварительно хешируются, короткие дополняются нулями до 64 байт.
- Команда dgst получила --hmac, --key, --verify для создания и проверки MAC файла.
- Сравнение MAC выполняется функцией compare_digest, добавлены тесты подмены файла и неверного ключа.

## Пример команд

```bash
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input examples/message.txt --output message.hmac
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input examples/message.txt --verify message.hmac
```

**Входной файл:** `examples/message.txt` (дублируется также в `docs/examples/message.txt`).

## Документы

- `SPRINT_5_REPORT.pdf` — краткий отчёт для преподавателя.
- `SPRINT_5_CHANGES.md` — подробные изменения, новые файлы, формулы, контроль и вывод.
- `requirements_sprint_5.pdf` — исходная методичка для этого спринта.

## Примечания

Это учебная, не прошедшая независимый аудит реализация; ECB и другие классические режимы не обеспечивают целостность. GitHub/GitLab публикация осуществляется отдельно владельцем проекта.
