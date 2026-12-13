# Лабораторна робота №4

**Тема:** Інтеграція із зовнішніми Web API та автоматизоване тестування Python-коду
**Варіант 13 (28):** низький вплив на цілісність

Консольна утиліта шукає запис CVE у NVD CVE API 2.0 (або читає локальну відповідь),
перевіряє структуру даних, вибирає оцінку CVSS v3.1 і застосовує правило варіанта.

## Правило варіанта

| Варіант | Поріг `T` | Поле `field` | Значення `expected` |
| --- | --- | --- | --- |
| 13 | `6.0` | `integrityImpact` | `LOW` |

`review`, якщо `baseScore >= 6.0` і `cvssData.integrityImpact == "LOW"` у **тій самій**
вибраній оцінці. Номер варіанта береться з `shared.student.VARIANT_NUMBER`.

Вибір оцінки: перший елемент `metrics.cvssMetricV31` з `type="Primary"`, інакше перший
елемент списку. Інші версії CVSS не аналізуються, оцінка з вектора не перераховується.

## Структура

```
labs/lab04/
├── __init__.py
├── main.py            # CLI: аргументи, вибір джерела, коди завершення, повідомлення
├── api_client.py      # build_headers(), fetch_response(): один GET до NVD
├── analysis.py        # extract_record(), build_report(): перевірка даних і правило
├── data/
│   └── nvd_sample.json  # синтетичний запис CVE-2099-10001
├── tests/
│   ├── __init__.py
│   ├── conftest.py      # заборона справжніх запитів, видалення NVD_API_KEY
│   ├── factories.py     # побудова синтетичних відповідей NVD
│   ├── test_analysis.py
│   ├── test_api_client.py
│   └── test_main.py
└── README.md
```

## Встановлення

З кореня репозиторію, у віртуальному середовищі з Python 3.12+:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Для ЛР №4 потрібні `requests`, `pytest` і `ruff` (версії зафіксовано в `requirements.txt`).

## Запуск

Локальний режим (без мережі):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Один запит до NVD:

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Ключ NVD необов'язковий. Якщо змінна `NVD_API_KEY` непорожня, ключ передається в
заголовку `apiKey` (не в URL і не через Bearer):

```bash
export NVD_API_KEY="<ваш ключ>"
```

Параметри запиту: `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=...`,
`timeout=(3.05, 10)`, `allow_redirects=False`, перевірка TLS увімкнена.

| Аргумент | Опис |
| --- | --- |
| `--cve` | обов'язковий, повний збіг з `CVE-[0-9]{4}-[0-9]{4,}` з урахуванням регістру |
| `--input` | шлях до UTF-8 JSON-відповіді NVD; якщо задано, мережа не використовується |

## Формат звіту

У `stdout` виводиться один JSON-об'єкт (`ensure_ascii=False`), помилки — у `stderr`.

| Ключ | Значення |
| --- | --- |
| `cve_id` | запитаний ідентифікатор |
| `variant` | номер варіанта |
| `description` | перший непорожній англійський опис або `null` |
| `vuln_status` | статус NVD або `null` |
| `cvss_version` | `"3.1"` або `null` |
| `score` | `baseScore` вибраної оцінки або `null` |
| `score_source` | `source` вибраної оцінки або `null` |
| `vector` | `vectorString` вибраної оцінки або `null` |
| `rule` | `{"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"}` |
| `observed` | значення `integrityImpact` вибраної оцінки або `null` |
| `decision` | `not_found`, `rejected`, `insufficient_data`, `review`, `other` |

Для синтетичного файла варіант 13 дає `other` (`integrityImpact = HIGH`).

| Код | Зміст |
| --- | --- |
| `0` | звіт сформовано (зокрема `not_found` чи `insufficient_data`) |
| `1` | помилка мережі, HTTP, JSON, читання файла або структури даних |
| `2` | неправильні аргументи або номер варіанта в `shared/student.py` |

## Тести та стиль

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `conftest.py` видаляє `requests.sessions.Session.request`
і змінну `NVD_API_KEY` перед кожним тестом, а клієнт перевіряється підміною
`api_client.requests.get`.

## Відомі обмеження

- Перевіряються лише поля, потрібні програмі; це не повний валідатор JSON-схем NVD і CVSS.
- Автоматичних повторів, кешування та пакетних запитів немає.
- `review` — відповідність навчальному правилу, а не пріоритет усунення; `other` та
  `insufficient_data` не означають, що вразливість безпечна.
