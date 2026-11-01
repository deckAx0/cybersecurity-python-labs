# Лабораторна робота №3

**Тема:** Прикладні бібліотеки Python для побудови веб-застосунків
**Варіант 13 (28):** Реєстр ризиків хмарної конфігурації

## Предметна область

Web API для обліку знахідок навчального аудиту хмарної конфігурації. Дані зберігаються
у файловій базі SQLite, робота з базою — без ORM, лише через `sqlite3` і параметризовані запити.

| Поле | Зміст |
| --- | --- |
| `categories.name` | напрям перевірки: `iam`, `storage`, `network` |
| `records.code` | унікальний код знахідки, формат `V13-01` |
| `records.title` | назва знахідки, `Знахідка хмарного аудиту NN` |
| `records.category_id` | посилання на категорію (зв'язок «один до багатьох») |
| `records.value` | навчальна оцінка ризику, `float`, одиниця `score`, від 0 до 10 включно |
| `records.status` | стан опрацювання: `new`, `in_progress`, `done` |

**Поріг реагування:** `7.0`. Знахідки з `value >= 7.0` вибираються запитом
`GET /records?min_value=7.0`.

## Структура

```
labs/lab03/
├── __init__.py
├── main.py
├── config.py
├── database.py
├── schema.sql
├── repository.py
├── schemas.py
├── seed.py
├── routers/
│   ├── __init__.py
│   ├── categories.py
│   └── records.py
├── data/
│   ├── seed.json
│   └── lab3.sqlite3
└── README.md
```

| Модуль | Призначення |
| --- | --- |
| `main.py` | FastAPI-застосунок, `lifespan` зі створенням таблиць, `/ping`, `/student`, обробник помилок SQLite → 500 |
| `config.py` | одиниця вимірювання, межі `value`, поріг, статуси, обмеження параметрів списку та пакета |
| `database.py` | наданий код: з'єднання з `PRAGMA foreign_keys = ON` і виконання `schema.sql` |
| `schema.sql` | наданий SQL-скрипт для варіантів 13–15 (таблиці `categories`, `records`) |
| `repository.py` | усі SQL-запити (параметризовані), транзакції, `JOIN` для `category_name` |
| `schemas.py` | Pydantic-моделі `CategoryCreate/Read`, `RecordCreate/Replace/Read`, пакет, `SeedData` |
| `seed.py` | читання й перевірка `data/seed.json`, заповнення порожньої бази в одній транзакції |
| `routers/` | маршрути `/categories` і `/records` через `APIRouter` |

`data/lab3.sqlite3` створюється програмою і не додається до Git.

## Встановлення

З кореня репозиторію, у віртуальному середовищі з Python 3.10+:

```bash
pip install -r requirements.txt
```

## Запуск

```bash
python -m labs.lab03.database
python -m labs.lab03.seed
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

`database` лише створює відсутні таблиці. `seed` заповнює порожню базу трьома категоріями
та вісьмома записами; повторний запуск повідомляє, що дані вже є, і нічого не змінює.
Некоректний `seed.json` або порушення обмежень скасовує весь пакет.

Щоб відтворити базу з нуля, видаліть `labs/lab03/data/lab3.sqlite3` і повторіть `seed`.

Документація: http://127.0.0.1:8000/docs, схема: http://127.0.0.1:8000/openapi.json.

## Маршрути

| Метод і маршрут | Успіх | Помилки |
| --- | --- | --- |
| `GET /ping` | 200 `{"status": "ok"}` | — |
| `GET /student` | 200 `student_name`, `group_name`, `variant_number` | — |
| `GET /categories` | 200 список за зростанням `id` | — |
| `POST /categories` | 201 | 409 дублікат назви, 422 |
| `DELETE /categories/{category_id}` | 204 | 404, 409 категорія містить записи, 422 |
| `GET /records` | 200 список | 422 |
| `GET /records/{record_id}` | 200 | 404, 422 |
| `POST /records` | 201 | 404 категорії немає, 409 дублікат `code`, 422 |
| `PUT /records/{record_id}` | 200 | 404, 409, 422 |
| `DELETE /records/{record_id}` | 204 | 404, 422 |
| `POST /records/bulk` | 201 список створених | 404, 409, 422; жоден елемент не зберігається |

Параметри `GET /records`: `category_id` (> 0), `status`, `min_value` (0–10), `q` (1–120 символів,
буквальний підрядок `title` з урахуванням регістру), `limit` (1–100, типово 20), `offset` (≥ 0).
Фільтри об'єднуються через `AND`, сортування за `id`.

## Приклади запитів

```bash
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0"
curl -i "http://127.0.0.1:8000/records?min_value=7.0"

curl -i -X POST "http://127.0.0.1:8000/records" \
  -H "Content-Type: application/json" \
  -d '{"code":"V13-TEST","title":"Навчальна знахідка","category_id":1,"value":7.5,"status":"new"}'

curl -i -X PUT "http://127.0.0.1:8000/records/9" \
  -H "Content-Type: application/json" \
  -d '{"code":"V13-TEST","title":"Навчальна знахідка (оновлено)","category_id":2,"value":8.5,"status":"in_progress"}'

curl -i -X DELETE "http://127.0.0.1:8000/records/9"

curl -i -X POST "http://127.0.0.1:8000/records/bulk" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V13-ROLLBACK","title":"Перший елемент","category_id":1,"value":4.0,"status":"new"},{"code":"V13-01","title":"Дублікат коду","category_id":2,"value":5.0,"status":"new"}]'
```

Останній запит повертає `409`, а `V13-ROLLBACK` не зберігається.

## Перевірка стилю

```bash
ruff check labs/lab03
ruff format --check labs/lab03
```

## Відомі обмеження

- `value` і `category_id` у тілі запиту перевіряються в strict-режимі: рядок `"7.5"` чи `true` дають 422.
- Схема без `AUTOINCREMENT`, тому SQLite може повторно використати `id` останнього видаленого запису.
- Порівняння назв категорій і `code` чутливе до регістру, як і `UNIQUE` у SQLite.
