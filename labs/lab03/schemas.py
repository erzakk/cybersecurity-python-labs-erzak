"""Pydantic-моделі запитів і відповідей."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from labs.lab03.config import MAX_INT, MIN_VALUE, RecordStatus

# strict=True: приймається лише справжнє ціле число. Значення 1.5, "5",
# 4.0 та true/false відхиляються (422), як вимагає варіант 6.
PositiveId = Annotated[int, Field(strict=True, gt=0, le=MAX_INT)]
EventCount = Annotated[
    int,
    Field(
        strict=True,
        ge=MIN_VALUE,
        le=MAX_INT,
        description="Кількість виявлених подій (events), ціле число ≥ 0.",
    ),
]


class StrictModel(BaseModel):
    """Базова модель: обрізає пробіли та забороняє невідомі поля."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")


class CategoryCreate(StrictModel):
    """Дані для створення категорії."""

    name: str = Field(min_length=2, max_length=40, examples=["phishing"])


class CategoryRead(CategoryCreate):
    """Категорія у відповіді API."""

    id: PositiveId


class RecordCreate(StrictModel):
    """Змінювані поля запису (створення)."""

    code: str = Field(min_length=3, max_length=40, examples=["V06-09"])
    title: str = Field(
        min_length=3, max_length=120, examples=["Спостереження пошти 09"]
    )
    category_id: PositiveId
    value: EventCount
    status: RecordStatus


class RecordReplace(RecordCreate):
    """Повна заміна змінюваних полів (PUT): усі поля обов’язкові."""


class RecordRead(RecordCreate):
    """Запис у відповіді API: з id та назвою категорії."""

    id: PositiveId
    category_name: str


class StudentRead(BaseModel):
    """Дані студента з shared/student.py."""

    student_name: str
    group_name: str
    variant_number: int


class StatusRead(BaseModel):
    """Відповідь перевірки доступності."""

    status: str = "ok"


class ErrorDetail(BaseModel):
    """Тіло відповіді з помилкою."""

    detail: str
