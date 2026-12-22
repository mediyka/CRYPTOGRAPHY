# CryptoCore — Спринт 6. AES-GCM и Encrypt-then-MAC

Это **самостоятельная накопительная версия** криптографического учебного проекта. Внутри есть весь код спринтов 1–6 и нет новых функций из будущих спринтов.

## Установка

Python 3.10+:

```powershell
py -m pip install -e ".[test]"
python tests/run_tests.py
```

Linux/macOS: `python3 -m pip install -e '.[test]'` и `python3 tests/run_tests.py`.

Если команда `cryptocore` ещё недоступна, попробуй `python -m cryptocore` с теми же аргументами.

## Что нового

- Написан AES-GCM: CTR-шифрование, умножение в GF(2^128), GHASH, обработка AAD и 128-битный тег.
- Файл GCM: [nonce 12 байт][шифртекст][tag 16 байт]; при шифровании nonce генерируется автоматически.
- Реализована вторая схема Encrypt-then-MAC: AES-CTR + HMAC-SHA256 с разделением ключей; формат [IV16][шифртекст][HMAC32].
- Выполнена двухпроходная проверка аутентификации: при неверном ключе, AAD или повреждённом тексте расшифрованный файл не создаётся.

## Пример команд

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --aad aabbcc --input examples/message.txt --output gcm.enc
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --aad aabbcc --input gcm.enc --output gcm.dec
```

**Входной файл:** `examples/message.txt` (дублируется также в `docs/examples/message.txt`).

## Документы

- `SPRINT_6_REPORT.pdf` — краткий отчёт для преподавателя.
- `SPRINT_6_CHANGES.md` — подробные изменения, новые файлы, формулы, контроль и вывод.
- `requirements_sprint_6.pdf` — исходная методичка для этого спринта.

## Примечания

Это учебная, не прошедшая независимый аудит реализация; ECB и другие классические режимы не обеспечивают целостность. GitHub/GitLab публикация осуществляется отдельно владельцем проекта.

## Дополнительные внешние проверки (17.12.2026)

Подробный текущий статус и подтверждающие логи: `docs/verification/STATUS.md`.


## Проверки после замечаний преподавателя (22.12.2026)

- Основной backend PyCryptodome: `python scripts/check_pycryptodome.py`; **не подтверждён в изолированной среде**. Установите `python -m pip install -e ".[test]"` на Windows/в GitHub Actions.
- Официальный NIST STS: инструкция `docs/NIST_STS.md`, запускающий скрипт `scripts/run_nist_sts.py`. **Не выполнено локально**, официальный пакет не удалось скачать.
- Реальные бенчмарки и логи в `docs/BENCHMARKS.md`. Проверка 1025 МиБ проведена с собственной реализацией SHA-256, ускоренной через JIT: `docs/verification/sprint4_sha256_large_1025MiB.log` (обычная Python-версия на 1+ ГиБ не запускалась).
