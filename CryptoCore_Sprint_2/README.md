# CryptoCore — Спринт 2. Режимы CBC, CFB-128, OFB, CTR

Это **самостоятельная накопительная версия** криптографического учебного проекта. Внутри есть весь код спринтов 1–2 и нет новых функций из будущих спринтов.

## Установка

Python 3.10+:

```powershell
py -m pip install -e ".[test]"
python tests/run_tests.py
```

Linux/macOS: `python3 -m pip install -e '.[test]'` и `python3 tests/run_tests.py`.

Если команда `cryptocore` ещё недоступна, попробуй `python -m cryptocore` с теми же аргументами.

## Что нового

- Добавлены четыре режима AES: CBC, CFB-128, OFB и CTR; логика XOR, обратной связи и счётчика написана самостоятельно.
- CBC дополняет вход по PKCS#7; CFB/OFB/CTR работают как потоковые режимы без дополнения и сохраняют точную длину входа.
- При шифровании IV генерируется через os.urandom(16) и сохраняется перед шифртекстом; при расшифровке берётся из файла либо из --iv HEX.
- Расширены CLI, проверки размера IV и сравнение с OpenSSL в обоих направлениях.

## Пример команд

```bash
cryptocore --algorithm aes --mode cbc --encrypt --key 00112233445566778899aabbccddeeff --input examples/message.txt --output cbc.enc
cryptocore --algorithm aes --mode cbc --decrypt --key 00112233445566778899aabbccddeeff --input cbc.enc --output cbc.dec
```

**Входной файл:** `examples/message.txt` (дублируется также в `docs/examples/message.txt`).

## Документы

- `SPRINT_2_REPORT.pdf` — краткий отчёт для преподавателя.
- `SPRINT_2_CHANGES.md` — подробные изменения, новые файлы, формулы, контроль и вывод.
- `requirements_sprint_2.pdf` — исходная методичка для этого спринта.

## Примечания

Это учебная, не прошедшая независимый аудит реализация; ECB и другие классические режимы не обеспечивают целостность. GitHub/GitLab публикация осуществляется отдельно владельцем проекта.


## Проверки после замечаний преподавателя (22.12.2026)

- Основной backend PyCryptodome: `python scripts/check_pycryptodome.py`; **не подтверждён в изолированной среде**. Установите `python -m pip install -e ".[test]"` на Windows/в GitHub Actions.
