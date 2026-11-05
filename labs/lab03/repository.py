"""Параметризовані SQL-запити. Модуль не залежить від FastAPI."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from typing import Any

from labs.lab03.database import get_connection

Row = dict[str, Any]

SELECT_RECORD = """
SELECT r.id, r.code, r.title, r.category_id,
       c.name AS category_name, r.value, r.status
FROM records AS r
JOIN categories AS c ON c.id = r.category_id
"""


class RepositoryError(Exception):
    """Базова помилка шару доступу до даних."""


class NotFoundError(RepositoryError):
    """Запис або категорія не існує."""


class ConflictError(RepositoryError):
    """Дублікат унікального значення або категорія містить записи."""


def _connect() -> sqlite3.Connection:
    """Нове з’єднання; рядки результату доступні за назвами стовпців."""
    connection = get_connection()
    connection.row_factory = sqlite3.Row
    return connection


@contextmanager
def _integrity_guard(
    unique_message: str | None = None,
    foreign_key_error: RepositoryError | None = None,
) -> Iterator[None]:
    """Перетворити порушення обмежень SQLite на помилки предметної області."""
    try:
        yield
    except sqlite3.IntegrityError as exc:
        text = str(exc)
        if unique_message and "UNIQUE" in text:
            raise ConflictError(unique_message) from exc
        if foreign_key_error and "FOREIGN KEY" in text:
            raise foreign_key_error from exc
        raise


def _category_exists(connection: sqlite3.Connection, category_id: int) -> bool:
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?", (category_id,)
    ).fetchone()
    return row is not None


def _require_category(connection: sqlite3.Connection, category_id: int) -> None:
    if not _category_exists(connection, category_id):
        raise NotFoundError("Категорію не знайдено")


def _record_exists(connection: sqlite3.Connection, record_id: int) -> bool:
    row = connection.execute(
        "SELECT 1 FROM records WHERE id = ?", (record_id,)
    ).fetchone()
    return row is not None


def _fetch_record(connection: sqlite3.Connection, record_id: int) -> Row | None:
    row = connection.execute(f"{SELECT_RECORD} WHERE r.id = ?", (record_id,)).fetchone()
    return dict(row) if row else None


def _insert_record(connection: sqlite3.Connection, data: Row) -> int:
    cursor = connection.execute(
        "INSERT INTO records (code, title, category_id, value, status) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            data["code"],
            data["title"],
            data["category_id"],
            data["value"],
            data["status"],
        ),
    )
    if cursor.lastrowid is None:
        raise sqlite3.DatabaseError("Не вдалося отримати id нового запису")
    return cursor.lastrowid


# ---------------------------------------------------------------- категорії


def create_category(name: str) -> Row:
    """Створити категорію; дублікат назви -> ConflictError."""
    guard = _integrity_guard(unique_message="Категорія з такою назвою вже існує")
    with closing(_connect()) as connection, guard, connection:
        cursor = connection.execute("INSERT INTO categories (name) VALUES (?)", (name,))
    return {"id": cursor.lastrowid, "name": name}


def list_categories() -> list[Row]:
    """Усі категорії за зростанням id."""
    with closing(_connect()) as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id ASC"
        ).fetchall()
    return [dict(row) for row in rows]


def delete_category(category_id: int) -> None:
    """Видалити порожню категорію."""
    with closing(_connect()) as connection:
        guard = _integrity_guard(
            foreign_key_error=ConflictError("Категорія містить записи"),
        )
        with guard, connection:
            _require_category(connection, category_id)
            used = connection.execute(
                "SELECT COUNT(*) FROM records WHERE category_id = ?",
                (category_id,),
            ).fetchone()[0]
            if used:
                raise ConflictError("Категорія містить записи")
            connection.execute("DELETE FROM categories WHERE id = ?", (category_id,))


# ------------------------------------------------------------------ записи


def create_record(data: Row) -> Row:
    """Створити запис і повернути його разом із category_name."""
    with closing(_connect()) as connection:
        guard = _integrity_guard(
            unique_message="Запис із таким code вже існує",
            foreign_key_error=NotFoundError("Категорію не знайдено"),
        )
        with guard, connection:
            _require_category(connection, data["category_id"])
            new_id = _insert_record(connection, data)
            created = _fetch_record(connection, new_id)
        if created is None:
            raise sqlite3.DatabaseError("Створений запис не знайдено")
        return created


def get_record(record_id: int) -> Row:
    """Запис за id або NotFoundError."""
    with closing(_connect()) as connection:
        record = _fetch_record(connection, record_id)
    if record is None:
        raise NotFoundError("Запис не знайдено")
    return record


def list_records(
    *,
    category_id: int | None,
    status: str | None,
    min_value: int | None,
    q: str | None,
    limit: int,
    offset: int,
) -> list[Row]:
    """Список записів з фільтрами (через AND), сортування за id."""
    conditions: list[str] = []
    params: list[Any] = []
    # У SQL потрапляють лише фіксовані фрагменти; значення — лише через "?".
    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    where = f" WHERE {' AND '.join(conditions)}" if conditions else ""
    query = f"{SELECT_RECORD}{where} ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with closing(_connect()) as connection:
        rows = connection.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def replace_record(record_id: int, data: Row) -> Row:
    """Повністю замінити змінювані поля запису; id не змінюється."""
    with closing(_connect()) as connection:
        guard = _integrity_guard(
            unique_message="Запис із таким code вже існує",
            foreign_key_error=NotFoundError("Категорію не знайдено"),
        )
        with guard, connection:
            if not _record_exists(connection, record_id):
                raise NotFoundError("Запис не знайдено")
            _require_category(connection, data["category_id"])
            connection.execute(
                "UPDATE records "
                "SET code = ?, title = ?, category_id = ?, value = ?, status = ? "
                "WHERE id = ?",
                (
                    data["code"],
                    data["title"],
                    data["category_id"],
                    data["value"],
                    data["status"],
                    record_id,
                ),
            )
            updated = _fetch_record(connection, record_id)
        if updated is None:
            raise sqlite3.DatabaseError("Оновлений запис не знайдено")
        return updated


def delete_record(record_id: int) -> None:
    """Видалити запис або NotFoundError."""
    with closing(_connect()) as connection, connection:
        if not _record_exists(connection, record_id):
            raise NotFoundError("Запис не знайдено")
        connection.execute("DELETE FROM records WHERE id = ?", (record_id,))


def create_records_bulk(items: list[Row]) -> list[Row]:
    """Додати пакет записів в одній транзакції (все або нічого)."""
    with closing(_connect()) as connection:
        guard = _integrity_guard(
            unique_message="Запис із таким code вже існує",
            foreign_key_error=NotFoundError("Категорію не знайдено"),
        )
        # Один блок "with connection": єдиний commit() у кінці, rollback()
        # — за будь-якого винятку всередині.
        with guard, connection:
            for category_id in sorted({item["category_id"] for item in items}):
                _require_category(connection, category_id)

            codes = [item["code"] for item in items]
            if len(set(codes)) != len(codes):
                raise ConflictError("Пакет містить повторювані значення code")

            new_ids = [_insert_record(connection, item) for item in items]
            created = [_fetch_record(connection, new_id) for new_id in new_ids]
        return [record for record in created if record is not None]


# ------------------------------------------------------ початкове заповнення


def is_database_empty() -> bool:
    """Чи порожні обидві таблиці."""
    with closing(_connect()) as connection:
        row = connection.execute(
            "SELECT EXISTS (SELECT 1 FROM categories) OR EXISTS (SELECT 1 FROM records)"
        ).fetchone()
    return not row[0]


def seed_database(categories: list[Row], records: list[Row]) -> None:
    """Додати категорії (з явними id) і записи в одній транзакції."""
    with closing(_connect()) as connection, connection:
        connection.executemany(
            "INSERT INTO categories (id, name) VALUES (?, ?)",
            [(item["id"], item["name"]) for item in categories],
        )
        for record in records:
            _insert_record(connection, record)
