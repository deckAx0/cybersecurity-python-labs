import logging
import sqlite3
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Response, status

from .. import repository
from ..schemas import CategoryCreate, CategoryRead, ErrorMessage

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/categories", tags=["categories"])

CategoryId = Annotated[
    int,
    Path(gt=0, description="Ідентифікатор категорії, додатне ціле число"),
]


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="Список категорій",
    description="Повертає всі категорії за зростанням id.",
)
def list_categories() -> list[dict]:
    return repository.list_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити категорію",
    responses={409: {"model": ErrorMessage, "description": "Назва вже існує"}},
)
def create_category(payload: CategoryCreate) -> dict:
    try:
        return repository.create_category(payload.name)
    except sqlite3.IntegrityError as error:
        logger.info("Конфлікт під час створення категорії: %s", error)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Категорія з назвою '{payload.name}' вже існує",
        ) from error


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    summary="Видалити порожню категорію",
    responses={
        404: {"model": ErrorMessage, "description": "Категорію не знайдено"},
        409: {"model": ErrorMessage, "description": "Категорія містить записи"},
    },
)
def delete_category(category_id: CategoryId) -> Response:
    try:
        repository.delete_category(category_id)
    except repository.NotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(error),
        ) from error
    except repository.ConflictError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(error),
        ) from error
    except sqlite3.IntegrityError as error:
        logger.info("Конфлікт під час видалення категорії: %s", error)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Категорія з id={category_id} містить записи",
        ) from error
    return Response(status_code=status.HTTP_204_NO_CONTENT)
