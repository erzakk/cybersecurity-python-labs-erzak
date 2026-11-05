# ЛР №3. Облік подій поштової безпеки (варіант 6)

Web API на FastAPI з базою SQLite (без ORM, лише `sqlite3`).

**Предметна область.** Сервіс зберігає підсумки перевірки поштових повідомлень.

| Сутність | Поля | Зміст |
|---|---|---|
| `categories` | `id`, `name` | тип події: `phishing`, `malicious_attachment`, `spam` |
| `records` | `id`, `code`, `title`, `category_id`, `value`, `status` | одне спостереження |

* `value` — кількість виявлених подій у спостереженні, одиниця `events`, ціле число ≥ 0;
* `status` — стан опрацювання: `new`, `in_progress`, `done`;
* орієнтовний поріг — 10 подій (довідковий, у логіці API не використовується);
* зв’язок «одна категорія — багато записів», `ON DELETE RESTRICT`.

## Встановлення

З кореня репозиторію (Python 3.10+, активоване віртуальне середовище):

```bash
pip install fastapi uvicorn pydantic ruff
pip install pytest httpx   # лише для необов’язкових автотестів
pip freeze                 # перенесіть версії до requirements.txt
```

## Початкове заповнення

```bash
python -m labs.lab03.seed
```

Створює базу `labs/lab03/data/lab3.sqlite3`, додає 3 категорії та 8 записів
в одній транзакції. Повторний запуск нічого не змінює.

## Запуск API

```bash
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

Swagger UI: <http://127.0.0.1:8000/docs>, OpenAPI: <http://127.0.0.1:8000/openapi.json>.

## Приклади запитів

```bash
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/student"
curl -i "http://127.0.0.1:8000/categories"
curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0"

curl -i -X POST "http://127.0.0.1:8000/records" \
  -H "Content-Type: application/json" \
  -d '{"code":"V06-TEST","title":"Навчальне спостереження","category_id":1,"value":7,"status":"new"}'

# скасування пакета: V06-01 уже існує -> 409, V06-ROLLBACK не зберігається
curl -i -X POST "http://127.0.0.1:8000/records/bulk" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V06-ROLLBACK","title":"Перший елемент","category_id":1,"value":4,"status":"new"},{"code":"V06-01","title":"Дублікат коду","category_id":2,"value":5,"status":"new"}]'

# значення — не ціле число -> 422
curl -i -X POST "http://127.0.0.1:8000/records" \
  -H "Content-Type: application/json" \
  -d '{"code":"V06-BAD","title":"Дробове значення","category_id":1,"value":1.5,"status":"new"}'
```

## Перевірка

```bash
python -m pytest labs/lab03 -q
ruff check . && ruff format --check .
```
