# cybersecurity-python-labs

Репозиторій лабораторних робіт з Python у контексті кібербезпеки.

## Структура

```
cybersecurity-python-labs/
├── .gitignore
├── requirements.txt
├── shared/            # спільні модулі для всіх ЛР
│   ├── __init__.py
│   └── student.py     # персональні дані студента (ПІБ, група, варіант)
└── labs/
    ├── __init__.py
    ├── lab01/
    │   ├── __init__.py
    │   ├── task1.py
    │   ├── task2.py
    │   ├── task3.py
    │   └── data/
    ├── lab02/
    │   ├── __init__.py
    │   ├── main.py    # підкоманди demo та analyze
    │   ├── task1.py   # ООП-модель (User, Admin, Session, AuditLog, UserAccount)
    │   ├── task2.py   # PII-сканер (варіант 13)
    │   ├── README.md
    │   └── data/
    └── lab03/
        ├── main.py    # FastAPI-застосунок (реєстр ризиків хмарної конфігурації)
        ├── database.py, schema.sql, repository.py, schemas.py, config.py, seed.py
        ├── routers/   # /categories, /records
        ├── README.md
        └── data/seed.json
```

Деталі ЛР №2 — у `labs/lab02/README.md`, ЛР №3 — у `labs/lab03/README.md`.
