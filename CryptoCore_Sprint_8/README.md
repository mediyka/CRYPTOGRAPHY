# CryptoCore — криптографический учебный проект (спринты 1–8)

**CryptoCore** — консольная программа и библиотека Python для AES-128, классических режимов, AES-GCM, SHA-256, SHA3-256, HMAC-SHA256 и PBKDF2-HMAC-SHA256. Реализация соответствует техническим заданиям `m1_html.pdf` ... `m8_html.pdf`, с оговорками в `docs/TESTING.md`.

> ⚠️ **Учебное ПО, не прошедшее независимый аудит.** Для защиты реальных данных используйте проверенные высокоуровневые библиотеки и современные AEAD-форматы. ECB, CBC, CFB, OFB, CTR не обеспечивают целостность сами по себе. Храните ключи в секрете.

## Установка

Требуется Python **3.10+**, `pip` и для основного AES backend **PyCryptodome 3.23.0**. Для тестов нужны `pytest` и `cryptography` (см. необязательные зависимости в `pyproject.toml`).

```bash
# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
cryptocore --help
```

```powershell
# Windows PowerShell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[test]"
cryptocore --help
```

Если установить пакет нельзя, запустите программу непосредственно из корня проекта: `python -m cryptocore --help`. При отсутствии PyCryptodome предусмотрен резервный **`cryptography`** backend для AES. Это позволило провести локальные проверки без сетевого доступа, но при обычной установке нужно использовать указанный в ТЗ PyCryptodome.

## Быстрый старт

Все ключи, IV, nonce, salt и `--aad` передаются **в шестнадцатеричном виде**. Примеры ключей ниже демонстрационные; не используйте их с настоящими секретами.

```bash
# Спринт 1: ECB/PKCS#7
cryptocore --algorithm aes --mode ecb --encrypt --key 00112233445566778899aabbccddeeff --input docs/examples/message.txt --output ecb.enc
cryptocore --algorithm aes --mode ecb --decrypt --key 00112233445566778899aabbccddeeff --input ecb.enc --output ecb.dec

# Спринт 2: CBC, CFB-128, OFB, CTR; случайный IV автоматически включён в файл
cryptocore --algorithm aes --mode cbc --encrypt --key 00112233445566778899aabbccddeeff --input docs/examples/message.txt --output cbc.enc
cryptocore --algorithm aes --mode cbc --decrypt --key 00112233445566778899aabbccddeeff --input cbc.enc --output cbc.dec

# Спринт 3: ключ не указан — создаётся случайный и выводится в терминал ОДИН раз
cryptocore --algorithm aes --mode ctr --encrypt --input docs/examples/message.txt --output ctr.enc
# Перепишите выведенный Generated random key: <32 hex symbols> и используйте при расшифровке

# Спринт 4: SHA-256, SHA3-256
cryptocore dgst --algorithm sha256 --input docs/examples/message.txt
cryptocore dgst --algorithm sha3-256 --input docs/examples/message.txt

# Спринт 5: HMAC-SHA256 и проверка
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input docs/examples/message.txt --output expected.hmac
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input docs/examples/message.txt --verify expected.hmac

# Спринт 6: AES-GCM с AAD, проверка выполняется при расшифровке
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --aad aabbcc --input docs/examples/message.txt --output gcm.enc
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --aad aabbcc --input gcm.enc --output gcm.dec

# Также реализован учебный Encrypt-then-MAC
cryptocore --algorithm aes --mode etm --encrypt --key 00112233445566778899aabbccddeeff --aad aabbcc --input docs/examples/message.txt --output etm.enc

# Спринт 7: PBKDF2-HMAC-SHA256, вывод: <KEY_HEX> <SALT_HEX>
cryptocore derive --algorithm pbkdf2 --password "A strong passphrase" --iterations 100000 --length 32
# Пароль можно передать без включения в историю команд: --password-file /path/to/secret
```

### Форматы файлов (бинарные)

| Режим | Формат выходного файла | Padding | Аутентификация |
|---|---|---|---|
| ECB | `ciphertext` | PKCS#7 | Нет |
| CBC | `IV[16] || ciphertext` | PKCS#7 | Нет |
| CFB, OFB, CTR | `IV[16] || ciphertext` | Нет | Нет |
| GCM | `nonce[12] || ciphertext || tag[16]` | Нет | Да |
| ETM | `IV[16] || ciphertext || HMAC[32]` | Нет | Да |

При расшифровке без `--iv`/`--nonce` заголовок читается из файла автоматически. Если `--iv`/`--nonce` указан, вход должен содержать **только** ciphertext (для GCM/ETM — ciphertext с последующим тегом), без заголовка.

**GCM поддерживает произвольную длину nonce в низкоуровневом API** (`gcm_encrypt_raw`), но консольная программа генерирует ровно 12 байт. Параметр `--aad-file FILE` позволяет передать большой бинарный AAD потоково вместо `--aad HEX`. В режиме GCM неудачная проверка тега не создаёт выходной файл и не заменяет существующий.

### Структура

```text
CryptoCore/
├── cryptocore/
│   ├── cli.py, aes.py, csprng.py
│   ├── modes/classic.py        # ECB/CBC/CFB/OFB/CTR (с нуля)
│   ├── hash/sha256.py          # SHA-256 (с нуля)
│   ├── hash/sha3_256.py        # Keccak SHA3-256 (с нуля)
│   ├── mac/hmac.py             # HMAC-SHA256 (с нуля)
│   ├── aead/gcm.py, etm.py     # GCM/GHASH и Encrypt-then-MAC
│   └── kdf/pbkdf2.py, hierarchy.py
├── tests/unit, tests/integration, tests/vectors, tests/run_tests.py
├── docs/API.md, USERGUIDE.md, DEVELOPMENT.md, TESTING.md, REPORT_RU.md
├── scripts/generate_nist_data.py, scripts/benchmarks.py
├── pyproject.toml, requirements.txt, CHANGELOG.md, CONTRIBUTING.md, SECURITY.md
└── README.md
```

## Тесты

```bash
python -m pytest -q
# или
python tests/run_tests.py
# покрытие с ветвлениями (если установлен pytest-cov)
python -m pytest --cov=cryptocore --cov-branch --cov-report=term
```

В контрольной среде прошли **227 автоматических проверок**, покрытие строк и ветвлений в совокупности **91%**, проверено соответствие OpenSSL для всех пяти классических AES-режимов и независимый эталон AES-GCM. **NIST STS, гигабайтный тест и внешний аудит не выполнялись**; инструкции для проверки см. `docs/TESTING.md`.

## Криптографические важные детали

- AES primitive не переписывается с нуля: основной backend PyCryptodome. Шифровальные **режимы** пишутся самостоятельно.
- SHA-256, SHA3-256, HMAC, GHASH, логика GCM и PBKDF2 — собственные учебные реализации.
- В PBKDF2 ручной алгоритм и ручная HMAC-конструкция могут использовать оптимизированную SHA-256 (`hashlib.sha256`) для скорости, **либо** свою SHA-256 (`pure_python=True`) для полностью учебного исполнения. `hashlib.pbkdf2_hmac()` не вызывается.
- AES-GCM защищает конфиденциальность и подлинность. Никогда не повторяйте nonce с одним и тем же ключом.
- Python не позволяет гарантированно стереть все копии пароля из памяти; передавать пароль через `--password` небезопасно для истории команд и списка процессов.

Полная документация: [`docs/USERGUIDE.md`](docs/USERGUIDE.md), [`docs/API.md`](docs/API.md), [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md), [`docs/TESTING.md`](docs/TESTING.md), отчёт на русском [`docs/REPORT_RU.md`](docs/REPORT_RU.md).

## Отчёт о текущем спринте

`SPRINT_8_CHANGES.md` и `SPRINT_8_REPORT.pdf` описывают только новые действия спринта 8.

## Дополнительные внешние проверки (17.12.2026)

Подробный текущий статус и подтверждающие логи: `docs/verification/STATUS.md`.


## Проверки после замечаний преподавателя (22.12.2026)

- Основной backend PyCryptodome: `python scripts/check_pycryptodome.py`; **не подтверждён в изолированной среде**. Установите `python -m pip install -e ".[test]"` на Windows/в GitHub Actions.
- Официальный NIST STS: инструкция `docs/NIST_STS.md`, запускающий скрипт `scripts/run_nist_sts.py`. **Не выполнено локально**, официальный пакет не удалось скачать.
- Реальные бенчмарки и логи в `docs/BENCHMARKS.md`. Проверка 1025 МиБ проведена с собственной реализацией SHA-256, ускоренной через JIT: `docs/verification/sprint4_sha256_large_1025MiB.log` (обычная Python-версия на 1+ ГиБ не запускалась).
- PBKDF2 независимая проверка `openssl kdf`: `docs/verification/sprint7_openssl_kdf_2026-12-22.log` — четыре совпадения.
- Спринт 8: отдельный реальный запуск `scripts/large_file_test.py` на 1025 МиБ: `docs/verification/sprint8_large_file_test.log`.
