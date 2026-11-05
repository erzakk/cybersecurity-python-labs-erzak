"""Початкове заповнення бази з data/seed.json."""

import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from labs.lab03 import repository
from labs.lab03.database import BASE_DIR, initialize_database
from labs.lab03.schemas import CategoryCreate, PositiveId, RecordCreate

SEED_PATH = BASE_DIR / "data" / "seed.json"
EXPECTED_CATEGORIES = 3
EXPECTED_RECORDS = 8


class SeedCategory(CategoryCreate):
    """Категорія з явним id (лише для початкових даних)."""

    id: PositiveId


class SeedData(BaseModel):
    """Структура seed.json: 3 категорії та 8 записів."""

    model_config = ConfigDict(extra="forbid")

    categories: list[SeedCategory] = Field(
        min_length=EXPECTED_CATEGORIES, max_length=EXPECTED_CATEGORIES
    )
    records: list[RecordCreate] = Field(
        min_length=EXPECTED_RECORDS, max_length=EXPECTED_RECORDS
    )


def load_seed(path: Path = SEED_PATH) -> SeedData:
    """Прочитати та перевірити JSON; за помилки — ValueError."""
    try:
        raw: Any = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"Файл {path.name} не знайдено") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Некоректний JSON: {exc}") from exc

    try:
        data = SeedData.model_validate(raw)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(map(str, err['loc']))}: {err['msg']}" for err in exc.errors()
        )
        raise ValueError(f"Некоректні початкові дані: {details}") from exc

    ids = [category.id for category in data.categories]
    names = [category.name for category in data.categories]
    codes = [record.code for record in data.records]
    if len(set(ids)) != len(ids) or len(set(names)) != len(names):
        raise ValueError("Категорії мають повторювані id або назви")
    if len(set(codes)) != len(codes):
        raise ValueError("Записи мають повторювані code")
    unknown = {record.category_id for record in data.records} - set(ids)
    if unknown:
        raise ValueError(f"Записи посилаються на невідомі категорії: {sorted(unknown)}")
    return data


def main() -> int:
    """Виконати заповнення; повернути код завершення процесу."""
    try:
        initialize_database()
        data = load_seed(SEED_PATH)
        if not repository.is_database_empty():
            print("База вже містить дані: заповнення пропущено, дублікатів немає.")
            return 0
        repository.seed_database(
            [category.model_dump() for category in data.categories],
            [record.model_dump() for record in data.records],
        )
    except ValueError as exc:
        print(f"Помилка: {exc}")
        return 1
    except sqlite3.Error as exc:
        print(f"Помилка бази даних, зміни скасовано: {exc}")
        return 1
    print(f"Додано {len(data.categories)} категорії та {len(data.records)} записів.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
