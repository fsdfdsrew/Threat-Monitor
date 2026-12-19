# Threat Monitor

Небольшой инструмент на Python
Читает логи Suricata (EVE JSON), достаёт оттуда IP, домены и URL, проверяет их по threat-intel источникам, считает риск и сохраняет отчёт с графиком

## Что используется

Python 3.10+, requests для запросов к API, pandas для агрегации, CSV и подготовки данных для графика, matplotlib для PNG, json из стандартной библиотеки для чтения EVE и локального фида

Источники данных: логи Suricata, URLhaus API, VirusTotal API v3 при наличии ключа, локальный фид индикаторов в json. VirusTotal из России напрямую не открывается, поэтому он опциональный, без ключа просто не вызывается

## Что сделано

Сбор данных. Читаем Suricata EVE JSONL, битые строки пропускаем и считаем в отчёте. Извлекаем src_ip, dest_ip, DNS-имена, HTTP hostname и URL, TLS SNI

Анализ. Каждый индикатор обогащается по локальному фиду, URLhaus и VirusTotal (если есть ключ). Внутренние адреса (private, loopback, link-local и другие не-глобальные) во внешние API не отправляются, только в локальный фид. В локальном фиде malicious: false считается чистым свидетельством, а отсутствие записи чистым не считается

Риск. Взвешенная сумма по доступным источникам: VirusTotal 0.40, URLhaus 0.35, локальный фид 0.25. Если источник недоступен или вернул невалидные данные, его вес исключается, оставшиеся веса нормализуются. Вердикты: malicious, suspicious, low_risk, unknown

Реагирование. Responder ничего не блокирует по-настоящему, а выставляет рекомендацию: would_block, alert, monitor или manual_review. Порог настраивается, по умолчанию 70

Отчёт и график. Сохраняются json-отчёт, csv-отчёт и png с распределением вердиктов

Настройки. Все ключи и пути лежат в .env, в репозитории только .env.example. Сам .env в .gitignore и в git не попадает. Переменные: VIRUSTOTAL_API_KEY, URLHAUS_AUTH_KEY, THREAT_MONITOR_EVE, THREAT_MONITOR_FEED, THREAT_MONITOR_OUTPUT, THREAT_MONITOR_THRESHOLD, THREAT_MONITOR_TIMEOUT, THREAT_MONITOR_RETRIES

Ошибки. Таймауты и ошибки API логируются, скрипт не падает и продолжает работу с доступными источниками. Для URLhaus есть повторы на 429 и 5xx, Retry-After разбирается и как число секунд, и как HTTP-дата

## Запуск

Благодаря Docker, все операции можно проводить через него

```
docker compose up --build
```

После запуска в папке output появятся threat-report-*.json, threat-report-*.csv и verdicts.png

<img width="444" height="116" alt="image" src="https://github.com/user-attachments/assets/3b36dfb1-f767-47b7-bce5-eba628725e8e" />

## Тесты

```
docker compose run --rm threat-monitor pytest -v
```

18 тестов: скоринг и нормализация весов, валидация статистики VirusTotal, локальный фид, парсинг EVE, Retry-After для URLhaus

<img width="1338" height="301" alt="image" src="https://github.com/user-attachments/assets/1ba26b07-680e-433f-80e7-d4777c6e0e9c" />
