"""Маршрути категорій."""

from typing import Annotated

from fastapi import APIRouter, Path, Response

from labs.lab03 import repository
from labs.lab03.config import MAX_INT
from labs.lab03.routers.errors import http_errors
from labs.lab03.schemas import CategoryCreate, CategoryRead, ErrorDetail

router = APIRouter(prefix="/categories", tags=["Категорії"])


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="Список категорій",
    operation_id="list_categories",
)
def list_categories() -> list[dict]:
    """Повертає всі категорії за зростанням `id`."""
    with http_errors():
        return repository.list_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=201,
    summary="Створити категорію",
    operation_id="create_category",
    responses={
        409: {"model": ErrorDetail, "description": "Категорія з такою назвою вже існує"}
    },
)
def create_category(payload: CategoryCreate) -> dict:
    """Створює категорію; `id` призначає база даних."""
    with http_errors():
        return repository.create_category(payload.name)


@router.delete(
    "/{category_id}",
    status_code=204,
    summary="Видалити порожню категорію",
    operation_id="delete_category",
    responses={
        404: {"model": ErrorDetail, "description": "Категорію не знайдено"},
        409: {"model": ErrorDetail, "description": "Категорія містить записи"},
    },
)
def delete_category(
    category_id: Annotated[
        int, Path(gt=0, le=MAX_INT, description="Ідентифікатор категорії (> 0)")
    ],
) -> Response:
    """Видаляє категорію, якщо до неї не прив’язано жодного запису."""
    with http_errors():
        repository.delete_category(category_id)
    return Response(status_code=204)
