"""FastAPI-застосунок: облік подій поштової безпеки (варіант 6)."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException

from labs.lab03.config import APP_DESCRIPTION, APP_TITLE, VARIANT_NUMBER
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import StatusRead, StudentRead
from shared import student

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Під час запуску створити відсутні таблиці (дані не змінюються)."""
    initialize_database()
    yield


app = FastAPI(
    title=APP_TITLE, description=APP_DESCRIPTION, version="1.0.0", lifespan=lifespan
)
app.include_router(categories.router)
app.include_router(records.router)


def _student_attr(names: tuple[str, ...], default: Any = None) -> Any:
    """Знайти в shared/student.py перший наявний атрибут зі списку імен."""
    for name in names:
        if hasattr(student, name):
            return getattr(student, name)
    return default


@app.get(
    "/ping", response_model=StatusRead, summary="Перевірка доступності", tags=["Сервіс"]
)
def ping() -> dict[str, str]:
    """Повертає `{"status": "ok"}`, якщо API працює."""
    return {"status": "ok"}


@app.get(
    "/student", response_model=StudentRead, summary="Дані студента", tags=["Сервіс"]
)
def get_student() -> dict[str, Any]:
    """Повертає ПІБ, групу та номер варіанта з `shared/student.py`."""
    name = _student_attr(
        ("STUDENT_NAME", "student_name", "FULL_NAME", "full_name", "NAME", "name")
    )
    group = _student_attr(("GROUP_NAME", "group_name", "GROUP", "group"))
    variant = _student_attr(
        ("VARIANT_NUMBER", "variant_number", "VARIANT", "variant"), VARIANT_NUMBER
    )
    if name is None or group is None:
        logger.error("У shared/student.py не знайдено ім’я або групу")
        raise HTTPException(status_code=500, detail="Дані студента недоступні")
    return {"student_name": name, "group_name": group, "variant_number": variant}
