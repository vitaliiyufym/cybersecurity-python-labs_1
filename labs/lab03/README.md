# Лабораторна робота №3. Web API на FastAPI та SQLite

**Варіант 11:** облік завантаження каналів зв'язку.

## Встановлення

З кореня репозиторію, з активованим `.venv`:

```bash
pip install -r requirements.txt
```

## Структура файлів

```text
labs/lab03/
├── __init__.py
├── main.py          # FastAPI-застосунок
├── database.py      # з'єднання з SQLite, виконання schema.sql
├── schema.sql       # схема таблиць categories і records
├── repository.py    # параметризовані SQL-запити
├── schemas.py       # Pydantic-моделі
├── config.py        # параметри варіанта 11
├── seed.py          # початкове заповнення з JSON
├── README.md
├── routers/
│   ├── categories.py
│   ├── records.py
│   └── errors.py    # перетворення помилок на HTTP-коди
└── data/
    └── seed.json    # початкові дані (lab3.sqlite3 у Git не потрапляє)
```

## Запуск

Усі команди виконуються з кореня репозиторію.

Заповнення бази (3 категорії, 8 записів):

```bash
python -m labs.lab03.seed
```

Запуск сервера:

```bash
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

Документація Swagger UI: http://127.0.0.1:8000/docs

## Маршрути

| Метод і маршрут | Призначення |
| --- | --- |
| `GET /ping`, `GET /student` | Службові |
| `GET /categories`, `POST /categories`, `DELETE /categories/{id}` | Категорії |
| `GET /records`, `POST /records` | Список із фільтрами, створення |
| `GET /records/{id}`, `PUT /records/{id}`, `DELETE /records/{id}` | Робота з одним записом |
| `POST /records/bulk` | Пакетне створення в одній транзакції |

Фільтри `GET /records`: `category_id`, `status`, `min_value`, `q`, `limit`, `offset`.

## Перевірка коду

```bash
ruff check labs/lab03
ruff format --check labs/lab03
```