"""Маршрути записів."""

from typing import Annotated

from fastapi import APIRouter, Body, Path, Query, Response

from labs.lab03 import repository
from labs.lab03.config import (
    DEFAULT_LIMIT,
    MAX_BATCH_SIZE,
    MAX_INT,
    MAX_LIMIT,
    MIN_VALUE,
    RecordStatus,
)
from labs.lab03.routers.errors import http_errors
from labs.lab03.schemas import ErrorDetail, RecordCreate, RecordRead, RecordReplace

router = APIRouter(prefix="/records", tags=["Записи"])

RecordId = Annotated[
    int, Path(gt=0, le=MAX_INT, description="Ідентифікатор запису (> 0)")
]

NOT_FOUND = {"model": ErrorDetail, "description": "Запис або категорію не знайдено"}
CONFLICT = {"model": ErrorDetail, "description": "Дублікат значення code"}


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Список записів з фільтрами",
    operation_id="list_records",
)
def list_records(
    category_id: Annotated[
        int | None,
        Query(gt=0, le=MAX_INT, description="Лише записи цієї категорії"),
    ] = None,
    status: Annotated[
        RecordStatus | None, Query(description="Лише записи з цим статусом")
    ] = None,
    min_value: Annotated[
        int | None,
        Query(
            ge=MIN_VALUE, le=MAX_INT, description="Кількість подій >= цього значення"
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=120,
            description="Буквальний підрядок у title (з урахуванням регістру)",
        ),
    ] = None,
    limit: Annotated[
        int, Query(ge=1, le=MAX_LIMIT, description="Максимальна кількість записів")
    ] = DEFAULT_LIMIT,
    offset: Annotated[
        int, Query(ge=0, le=MAX_INT, description="Скільки записів пропустити")
    ] = 0,
) -> list[dict]:
    """Фільтри поєднуються через AND; сортування за `id` за зростанням."""
    with http_errors():
        return repository.list_records(
            category_id=category_id,
            status=status,
            min_value=min_value,
            q=q,
            limit=limit,
            offset=offset,
        )


@router.post(
    "",
    response_model=RecordRead,
    status_code=201,
    summary="Створити запис",
    operation_id="create_record",
    responses={404: NOT_FOUND, 409: CONFLICT},
)
def create_record(payload: RecordCreate) -> dict:
    """Створює запис; `id` призначає база даних."""
    with http_errors():
        return repository.create_record(payload.model_dump())


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=201,
    summary="Пакетне створення записів",
    operation_id="create_records_bulk",
    responses={404: NOT_FOUND, 409: CONFLICT},
)
def create_records_bulk(
    payload: Annotated[
        list[RecordCreate],
        Body(
            min_length=1,
            max_length=MAX_BATCH_SIZE,
            description="Від 1 до 100 записів; зберігаються всі або жоден",
        ),
    ],
) -> list[dict]:
    """Додає пакет в одній транзакції: за будь-якої помилки не зберігається нічого."""
    with http_errors():
        return repository.create_records_bulk([item.model_dump() for item in payload])


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати запис",
    operation_id="get_record",
    responses={404: NOT_FOUND},
)
def get_record(record_id: RecordId) -> dict:
    """Повертає один запис разом із `category_name`."""
    with http_errors():
        return repository.get_record(record_id)


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю замінити запис",
    operation_id="replace_record",
    responses={404: NOT_FOUND, 409: CONFLICT},
)
def replace_record(record_id: RecordId, payload: RecordReplace) -> dict:
    """Замінює всі змінювані поля; `id` залишається незмінним."""
    with http_errors():
        return repository.replace_record(record_id, payload.model_dump())


@router.delete(
    "/{record_id}",
    status_code=204,
    summary="Видалити запис",
    operation_id="delete_record",
    responses={404: NOT_FOUND},
)
def delete_record(record_id: RecordId) -> Response:
    """Видаляє запис за `id`."""
    with http_errors():
        repository.delete_record(record_id)
    return Response(status_code=204)
