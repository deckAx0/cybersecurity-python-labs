import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from typing import Any

from .database import get_connection

RECORD_SELECT = """
    SELECT r.id, r.code, r.title, r.category_id, r.value, r.status,
           c.name AS category_name
    FROM records AS r
    JOIN categories AS c ON c.id = r.category_id
"""

RECORD_INSERT = """
    INSERT INTO records (code, title, category_id, value, status)
    VALUES (:code, :title, :category_id, :value, :status)
"""


class NotFoundError(Exception):
    pass


class ConflictError(Exception):
    pass


@contextmanager
def _open() -> Iterator[sqlite3.Connection]:
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        yield connection


def _category_exists(connection: sqlite3.Connection, category_id: int) -> bool:
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?",
        (category_id,),
    ).fetchone()
    return row is not None


def _record_exists(connection: sqlite3.Connection, record_id: int) -> bool:
    row = connection.execute(
        "SELECT 1 FROM records WHERE id = ?",
        (record_id,),
    ).fetchone()
    return row is not None


def _require_category(connection: sqlite3.Connection, category_id: int) -> None:
    if not _category_exists(connection, category_id):
        raise NotFoundError(f"Категорію з id={category_id} не знайдено")


def _require_record(connection: sqlite3.Connection, record_id: int) -> None:
    if not _record_exists(connection, record_id):
        raise NotFoundError(f"Запис з id={record_id} не знайдено")


def _fetch_record(connection: sqlite3.Connection, record_id: int) -> dict[str, Any]:
    row = connection.execute(
        f"{RECORD_SELECT} WHERE r.id = ?",
        (record_id,),
    ).fetchone()
    if row is None:
        raise NotFoundError(f"Запис з id={record_id} не знайдено")
    return dict(row)


def _record_params(data: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "code": data["code"],
        "title": data["title"],
        "category_id": data["category_id"],
        "value": data["value"],
        "status": data["status"],
    }


def list_categories() -> list[dict[str, Any]]:
    with _open() as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id"
        ).fetchall()
    return [dict(row) for row in rows]


def create_category(name: str) -> dict[str, Any]:
    with _open() as connection:
        with connection:
            cursor = connection.execute(
                "INSERT INTO categories (name) VALUES (?)",
                (name,),
            )
        return {"id": cursor.lastrowid, "name": name}


def delete_category(category_id: int) -> None:
    with _open() as connection, connection:
        _require_category(connection, category_id)
        used = connection.execute(
            "SELECT 1 FROM records WHERE category_id = ? LIMIT 1",
            (category_id,),
        ).fetchone()
        if used is not None:
            raise ConflictError(
                f"Категорія з id={category_id} містить записи, видалення заборонено"
            )
        connection.execute(
            "DELETE FROM categories WHERE id = ?",
            (category_id,),
        )


def get_record(record_id: int) -> dict[str, Any]:
    with _open() as connection:
        return _fetch_record(connection, record_id)


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    conditions: list[str] = []
    params: list[Any] = []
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
    params.extend((limit, offset))
    with _open() as connection:
        rows = connection.execute(
            f"{RECORD_SELECT}{where} ORDER BY r.id LIMIT ? OFFSET ?",
            params,
        ).fetchall()
    return [dict(row) for row in rows]


def create_record(data: Mapping[str, Any]) -> dict[str, Any]:
    with _open() as connection:
        with connection:
            _require_category(connection, data["category_id"])
            cursor = connection.execute(RECORD_INSERT, _record_params(data))
        return _fetch_record(connection, cursor.lastrowid)


def replace_record(record_id: int, data: Mapping[str, Any]) -> dict[str, Any]:
    params = _record_params(data)
    params["id"] = record_id
    with _open() as connection:
        with connection:
            _require_record(connection, record_id)
            _require_category(connection, data["category_id"])
            connection.execute(
                """
                UPDATE records
                SET code = :code, title = :title, category_id = :category_id,
                    value = :value, status = :status
                WHERE id = :id
                """,
                params,
            )
        return _fetch_record(connection, record_id)


def delete_record(record_id: int) -> None:
    with _open() as connection, connection:
        _require_record(connection, record_id)
        connection.execute("DELETE FROM records WHERE id = ?", (record_id,))


def create_records_bulk(items: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    with _open() as connection:
        with connection:
            for category_id in sorted({item["category_id"] for item in items}):
                _require_category(connection, category_id)
            created_ids = [
                connection.execute(RECORD_INSERT, _record_params(item)).lastrowid
                for item in items
            ]
        return [_fetch_record(connection, record_id) for record_id in created_ids]


def count_rows() -> tuple[int, int]:
    with _open() as connection:
        categories = connection.execute("SELECT COUNT(*) FROM categories").fetchone()
        records = connection.execute("SELECT COUNT(*) FROM records").fetchone()
    return categories[0], records[0]


def insert_seed(
    categories: Sequence[Mapping[str, Any]],
    records: Sequence[Mapping[str, Any]],
) -> None:
    with _open() as connection, connection:
        connection.executemany(
            "INSERT INTO categories (id, name) VALUES (:id, :name)",
            [{"id": item["id"], "name": item["name"]} for item in categories],
        )
        connection.executemany(
            RECORD_INSERT,
            [_record_params(item) for item in records],
        )
