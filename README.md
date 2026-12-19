# Threat Monitor

Небольшой инструмент на Python
Читает логи Suricata (EVE JSON), достаёт оттуда IP, домены и URL, проверяет их по threat-intel источникам, считает риск и сохраняет отчёт с графиком

## Что используется

Python 3.10+, requests для запросов к API, pandas для агрегации, CSV и подготовки данных для графика, matplotlib для PNG, json из стандартной библиотеки для чтения EVE и локального фида

Источники данных: логи Suricata, URLhaus API, VirusTotal API v3 при наличии ключа, локальный фид индикаторов в json. VirusTotal из России напрямую не открывается, поэтому он опциональный, без ключа просто не вызывается

## Как работает скрипт

Скрипт читает Suricata EVE JSONL построчно. Битые строки не роняют программу, а пропускаются и считаются в отчёте отдельным полем. Из событий извлекаются уникальные индикаторы: src_ip, dest_ip, DNS-имена, HTTP hostname и URL, TLS SNI. Внутренние адреса (private, loopback, link-local и другие не глобальные) во внешние API не отправляются, только в локальный фид

Каждый индикатор обогащается по доступным источникам. Локальный фид ищет точные совпадения, причём malicious: false считается чистым свидетельством, а отсутствие записи чистым не считается. URLhaus проверяет домены и URL через API с Auth-Key. VirusTotal проверяет IP, домены и URL, если задан ключ. Ошибки и таймауты API логируются, скрипт не падает и продолжает работу с доступными источниками. Для URLhaus есть повторы на 429 и 5xx, Retry-After разбирается и как число секунд, и как HTTP-дата

После сбора свидетельств считается риск по взвешенной формуле (см. раздел «Задание повышенной сложности»). По риску выставляется вердикт: malicious, suspicious, low_risk или unknown. Responder ничего не блокирует по-настоящему, а выставляет рекомендацию: would_block, alert, monitor или manual_review. Порог настраивается, по умолчанию 70

В конце сохраняются три файла: JSON-отчёт со всеми индикаторами и свидетельствами, CSV-отчёт по тем же данным и PNG с распределением вердиктов. Все настройки и ключи лежат в .env, в репозитории только .env.example, сам .env в .gitignore

## Запуск

Благодаря Docker, все операции можно проводить через него

```
docker compose up --build
```

После запуска в папке output появятся threat-report-*.json, threat-report-*.csv и verdicts.png

<img width="1338" height="426" alt="image" src="https://github.com/user-attachments/assets/ba57719c-99bb-42b7-8bd3-b34834c945ed" />
<img width="444" height="116" alt="image" src="https://github.com/user-attachments/assets/3b36dfb1-f767-47b7-bce5-eba628725e8e" />

## Тесты

```
docker compose run --rm threat-monitor pytest -v
```

18 тестов: скоринг и нормализация весов, валидация статистики VirusTotal, локальный фид, парсинг EVE, Retry-After для URLhaus

<img width="1338" height="301" alt="image" src="https://github.com/user-attachments/assets/1ba26b07-680e-433f-80e7-d4777c6e0e9c" />

## Задание повышенной сложности

Выполнены оба блока - А и Б

### Блок А. Корреляция данных и оценка риска

Сделана корреляция по общему признаку, где один и тот же индикатор (IP, домен или URL) из логов Suricata проверяется сразу по нескольким источникам - локальному фиду, URLhaus и VirusTotal. Результаты по каждому источнику сохраняются в отчёте в поле evidence, чтобы было видно, кто что вернул

Риск считается по формуле:

```
risk = (score_local * 0.25 + score_urlhaus * 0.35 + score_virustotal * 0.40) / (сумма весов доступных источников)
```

score каждого источника - число от 0 до 100 (для локального фида 100 при malicious: true и 0 при malicious: false, для URLhaus 100 при query_status ok и 0 при no_results, для VirusTotal - доля детектов от общего числа движков, умноженная на 100). Если источник недоступен или вернул невалидные данные, его вес исключается, а оставшиеся веса нормализуются, чтобы итог всё равно был в диапазоне 0–100. Если валидных свидетельств нет вообще, риск остаётся null, а вердикт становится unknown

Уровни риска: malicious при риске больше или равно порогу (по умолчанию 70), suspicious при риске больше или равно половине порога, low_risk ниже, unknown при отсутствии данных. Реагирование различается по уровню: would_block при malicious, alert при suspicious, monitor при low_risk, manual_review при unknown. В отчёт для каждого индикатора пишутся risk_score, verdict и recommended_action. Дополнительный график - verdicts.png с распределением по вердиктам

### Блок Б. Надёжность и качество кода

Ключи и настройки вынесены из кода в .env, в репозитории лежит только .env.example, сам .env в .gitignore и в git не попадает. Переменные: VIRUSTOTAL_API_KEY, URLHAUS_AUTH_KEY, THREAT_MONITOR_EVE, THREAT_MONITOR_FEED, THREAT_MONITOR_OUTPUT, THREAT_MONITOR_THRESHOLD, THREAT_MONITOR_TIMEOUT, THREAT_MONITOR_RETRIES

Скрипт запускается из командной строки с параметрами через argparse: --eve (путь к логам), --feed (путь к локальному фиду), --output (каталог отчётов), --threshold (порог риска), --verbose (подробный лог). Пример с параметрами

```
docker compose run --rm threat-monitor python -m threat_monitor --eve /app/eve.json --feed /app/data/local_feed.example.json --output /app/output --threshold 70 --verbose
```

Ошибки обрабатываются: таймауты и ошибки VirusTotal и URLhaus логируются, при 429 и 5xx для URLhaus делаются повторы с учётом Retry-After, битые строки в логах пропускаются и считаются, отсутствие файла логов приводит к понятному сообщению в логе, а не к аварийному завершению. Логирование идёт через модуль logging, уровень зависит от --verbose.

Автотесты написаны на pytest, их 18, все проходят. Команда запуска:

```
docker compose run --rm threat-monitor pytest -v
```

Тесты покрывают скоринг и нормализацию весов, валидацию статистики VirusTotal (в том числе total == 0), локальный фид с явным malicious: false, парсинг Suricata и битых строк, Retry-After для URLhaus и запрет отправки внутренних IP во внешние API
