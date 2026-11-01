import logging
import sqlite3
import sys
from pathlib import Path

from pydantic import ValidationError

from . import repository
from .database import initialize_database
from .schemas import SeedData

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"

logger = logging.getLogger(__name__)


def load_seed(path: Path = SEED_PATH) -> SeedData:
    data = SeedData.model_validate_json(path.read_text(encoding="utf-8"))
    category_ids = [category.id for category in data.categories]
    if len(set(category_ids)) != len(category_ids):
        raise ValueError("ідентифікатори категорій повторюються")
    names = [category.name for category in data.categories]
    if len(set(names)) != len(names):
        raise ValueError("назви категорій повторюються")
    codes = [record.code for record in data.records]
    if len(set(codes)) != len(codes):
        raise ValueError("коди записів повторюються")
    unknown = sorted({r.category_id for r in data.records} - set(category_ids))
    if unknown:
        raise ValueError(f"записи посилаються на відсутні категорії {unknown}")
    return data


def seed(path: Path = SEED_PATH) -> int:
    initialize_database()
    categories, records = repository.count_rows()
    if categories or records:
        print(
            f"База вже містить дані (категорій: {categories}, записів: {records}); "
            "повторне заповнення пропущено, дані не змінено."
        )
        return 0
    try:
        data = load_seed(path)
    except FileNotFoundError:
        print(f"Файл початкових даних не знайдено: {path.name}")
        return 1
    except (ValidationError, ValueError) as error:
        logger.debug("Некоректний seed.json", exc_info=error)
        print(f"Початкові дані некоректні, базу не змінено: {error}")
        return 1
    try:
        repository.insert_seed(
            [category.model_dump() for category in data.categories],
            [record.model_dump() for record in data.records],
        )
    except sqlite3.IntegrityError as error:
        logger.debug("Порушення обмежень під час заповнення", exc_info=error)
        print(f"Початкові дані порушують обмеження бази, зміни скасовано: {error}")
        return 1
    categories, records = repository.count_rows()
    print(f"Базу заповнено: категорій: {categories}, записів: {records}.")
    return 0


if __name__ == "__main__":
    sys.exit(seed())
