import logging
import sqlite3
from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, Response, status

from .. import config, repository
from ..schemas import ErrorMessage, RecordBulk, RecordCreate, RecordRead, RecordReplace

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/records", tags=["records"])

RecordId = Annotated[
    int,
    Path(gt=0, description="Ідентифікатор запису, додатне ціле число"),
]

NOT_FOUND = {
    404: {"model": ErrorMessage, "description": "Запис або категорію не знайдено"}
}
CONFLICT = {409: {"model": ErrorMessage, "description": "Дублікат code"}}


def _not_found(error: repository.NotFoundError) -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error))


def _conflict(error: sqlite3.IntegrityError) -> HTTPException:
    logger.info("Порушення обмеження records: %s", error)
    if error.sqlite_errorname == "SQLITE_CONSTRAINT_UNIQUE":
        detail = "Запис із таким code вже існує"
    else:
        detail = "Дані порушують обмеження бази, зміни скасовано"
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Список записів із фільтрами",
    description=(
        "Фільтри об'єднуються через AND, результат упорядковано за id. "
        f"Для знахідок понад поріг реагування задайте min_value={config.VALUE_THRESHOLD}."
    ),
)
def list_records(
    category_id: Annotated[
        int | None,
        Query(gt=0, description="Лише записи цієї категорії"),
    ] = None,
    record_status: Annotated[
        config.Status | None,
        Query(alias="status", description="Лише записи з цим статусом"),
    ] = None,
    min_value: Annotated[
        float | None,
        Query(
            ge=config.VALUE_MIN,
            le=config.VALUE_MAX,
            allow_inf_nan=False,
            description=f"Мінімальна оцінка ризику, {config.VALUE_UNIT}",
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=config.Q_MIN_LENGTH,
            max_length=config.Q_MAX_LENGTH,
            description="Буквальний підрядок у title з урахуванням регістру",
        ),
    ] = None,
    limit: Annotated[
        int,
        Query(
            ge=config.MIN_LIMIT,
            le=config.MAX_LIMIT,
            description="Максимальна кількість записів",
        ),
    ] = config.DEFAULT_LIMIT,
    offset: Annotated[
        int,
        Query(ge=config.MIN_OFFSET, description="Кількість пропущених записів"),
    ] = config.MIN_OFFSET,
) -> list[dict]:
    return repository.list_records(
        category_id=category_id,
        status=record_status,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.post(
    "",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити запис",
    responses={**NOT_FOUND, **CONFLICT},
)
def create_record(payload: RecordCreate) -> dict:
    try:
        return repository.create_record(payload.model_dump())
    except repository.NotFoundError as error:
        raise _not_found(error) from error
    except sqlite3.IntegrityError as error:
        raise _conflict(error) from error


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    summary="Пакетно створити записи",
    description=(
        f"Приймає масив із {config.MIN_BULK}–{config.MAX_BULK} записів і зберігає "
        "їх в одній транзакції: за будь-якої помилки не зберігається жоден елемент."
    ),
    responses={**NOT_FOUND, **CONFLICT},
)
def create_records_bulk(payload: Annotated[RecordBulk, Body()]) -> list[dict]:
    try:
        return repository.create_records_bulk([item.model_dump() for item in payload])
    except repository.NotFoundError as error:
        raise _not_found(error) from error
    except sqlite3.IntegrityError as error:
        raise _conflict(error) from error


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати запис",
    responses=NOT_FOUND,
)
def get_record(record_id: RecordId) -> dict:
    try:
        return repository.get_record(record_id)
    except repository.NotFoundError as error:
        raise _not_found(error) from error


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю замінити змінювані поля запису",
    responses={**NOT_FOUND, **CONFLICT},
)
def replace_record(record_id: RecordId, payload: RecordReplace) -> dict:
    try:
        return repository.replace_record(record_id, payload.model_dump())
    except repository.NotFoundError as error:
        raise _not_found(error) from error
    except sqlite3.IntegrityError as error:
        raise _conflict(error) from error


@router.delete(
    "/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    summary="Видалити запис",
    responses=NOT_FOUND,
)
def delete_record(record_id: RecordId) -> Response:
    try:
        repository.delete_record(record_id)
    except repository.NotFoundError as error:
        raise _not_found(error) from error
    return Response(status_code=status.HTTP_204_NO_CONTENT)
