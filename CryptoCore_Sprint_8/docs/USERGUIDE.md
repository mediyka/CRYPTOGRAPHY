# USERGUIDE — руководство пользователя CryptoCore

Версия: 1.0.0. Поддерживаемые платформы: Windows, macOS, Linux с Python >= 3.10. Установка — в корневом `README.md`. Python должен находиться в PATH; в активном окружении команда `cryptocore` устанавливается через pip. Без установки: `python -m cryptocore`.

## Справка

```
cryptocore --help
cryptocore dgst --help
cryptocore derive --help
```

## Файловое шифрование

```bash
cryptocore --algorithm aes --mode ctr --encrypt --key 00112233445566778899aabbccddeeff --input report.pdf --output report.pdf.enc
cryptocore --algorithm aes --mode ctr --decrypt --key 00112233445566778899aabbccddeeff --input report.pdf.enc --output report-restored.pdf
```

Вместо `ctr` допустимы `ecb`, `cbc`, `cfb`, `ofb`, `gcm`, `etm`. В ECB нет IV; в CBC, CFB, OFB, CTR и ETM используется 16-байтовый IV; в GCM — 12-байтовый nonce по умолчанию. **Все IV/nonce для шифрования генерируются автоматически, пользователь не задаёт их вручную.** Они записываются в начало файла, чтобы расшифрование могло их прочитать.

Если файл зашифрован через OpenSSL и не имеет встроенного IV, задайте `--iv HEX` при расшифровке CBC/CFB/OFB/CTR. GCM поддерживает `--nonce HEX` при расшифровании входа без заголовка. При ручном параметре не включайте префикс IV/nonce в передаваемый ciphertext.

Параметр `--output` необязателен: по умолчанию имя исходного файла дополняется `.enc` или `.dec`. Содержимое исходного файла программа не изменяет; одинаковые пути на вход и выход запрещены.

## Аутентифицированное шифрование: GCM

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --input message.bin --output protected.bin --aad 0a0b0c
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --input protected.bin --output restored.bin --aad 0a0b0c
```

`--aad` — hex-строка дополнительных данных, которые не шифруются, но аутентифицируются. Можно не указывать — тогда AAD пустой. Для больших AAD используйте `--aad-file metadata.bin`. Опции `--aad` и `--aad-file` взаимоисключающие. Если ключ, AAD, ciphertext, nonce или тег не совпадут, расшифровка завершится ошибкой, а выходной файл не будет создан или перезаписан. Не путайте AAD и пароль: это разные значения.

## Проверка хеша и HMAC

```bash
cryptocore dgst --algorithm sha256 --input file.bin --output file.sha256
cryptocore dgst --algorithm sha256 --input file.bin --verify file.sha256
cryptocore dgst --algorithm sha3-256 --input file.bin
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input file.bin --output file.hmac
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input file.bin --verify file.hmac
```

Формат текста: `<hex_digest><два пробела><имя файла>`. При проверке берётся первое шестнадцатеричное поле, название файла игнорируется. SHA-256 и SHA3-256 хешируют потоками; HMAC тоже обрабатывает файлы чанками. Поддерживается чтение из stdin при `--input -`.

Хеш без ключа **не доказывает авторство**, если противник может заменить и файл, и хеш. HMAC защищает целостность и подлинность только при условии секретности ключа.

## Генерация ключей и PBKDF2

```bash
cryptocore --algorithm aes --mode cbc --encrypt --input file.bin --output file.enc
# Программа выводит 16-байтовый ключ в stdout: сохраните его безопасно.
cryptocore derive --algorithm pbkdf2 --password-file password.bin --iterations 100000 --length 32 --output derived.key
cryptocore derive --password "example" --salt 00112233445566778899aabbccddeeff --iterations 100000 --length 16
```

Вывод `derive`: `KEY_HEX SALT_HEX`. Если `--output` задан, файл содержит **только сырые байты ключа**, а соль остаётся в stdout. Для дальнейшего повторения derivation сохраните соль и используйте ровно тот же пароль, число итераций и длину. Соль не является секретом; должна быть случайной и достаточно длинной (рекомендуется 16 байт или более). Значение по умолчанию `--iterations 100000` дано по учебному ТЗ, для реальной системы нужно подобрать актуальные параметры сложности.

Для уменьшения утечек пароля используйте `--password-file` или `--password-env VARIABLE`; аргумент `--password` виден в истории оболочки и потенциально в списке процессов.

## Справка по выбору режима

- Для новых файлов выбирайте **GCM** или проверенное высокоуровневое AEAD-решение.
- **ETM** — дополнительная учебная композиция AES-CTR + HMAC. Для совместимости с другими приложениями формат нужно согласовывать отдельно.
- CBC/CFB/OFB/CTR шифруют без проверки подлинности: неправильно защищать ими файлы от активной подмены без отдельного MAC.
- ECB использовать только для учебных демонстраций и тестов.

## Разбор типовых ошибок

| Ошибка | Причина | Решение |
|---|---|---|
| `--key is required` | Расшифрование без ключа | Указать сохранённый hex-ключ |
| `AES key must be exactly 16 bytes` | Ключ неверной длины | Использовать 32 символа hex |
| `IV...shorter` | Зашифрованный файл без заголовка | Указать `--iv`/`--nonce` и передать ciphertext без заголовка |
| `Invalid PKCS#7 padding` | Неверный ключ/повреждение или некорректный файл | Проверить ключ/формат; CBC/ECB не аутентифицируют данные |
| `Authentication failed` | Неверные ключ/AAD или повреждённые данные | Проверить входные данные, ничего не восстанавливать по частям |
| `No such file or directory` | Неверный путь | Указать существующий файл и доступный каталог |
| `cryptocore: command not found` | Пакет не установлен / окружение не активировано | Использовать `python -m cryptocore` либо установить проект |

## Шпаргалка

`--algorithm aes` — шифрование; `--mode MODE` — режим; `--encrypt/--decrypt` — одна операция; `--key HEX` — ключ (при шифровании можно не указывать); `--input PATH` — файл; `--output PATH` — выход; `--iv HEX` — внешний IV при расшифровке; `--nonce HEX` — внешний GCM nonce при расшифровке; `--aad HEX` или `--aad-file PATH` — аутентифицируемый контекст; `dgst` — SHA/HMAC; `derive` — PBKDF2.

По сравнению с OpenSSL и GPG: CryptoCore — учебная CLI-библиотека с узким набором режимов и собственными реализациями нескольких алгоритмов; OpenSSL — крупный проверенный криптографический инструментарий, GPG — система шифрования и подписи сообщений/файлов на основе OpenPGP. CryptoCore не реализует OpenPGP и не является их заменой.
