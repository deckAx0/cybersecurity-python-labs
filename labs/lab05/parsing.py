from pathlib import Path

import pandas as pd
from bs4 import BeautifulSoup, Tag

PAGE_FILES = ("page_1.html", "page_2.html")
CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "article.measurement"
RAW_COLUMNS = (
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
)


class InputDataError(Exception):
    pass


class PageStructureError(InputDataError):
    def __init__(self, source: str, problem: str) -> None:
        super().__init__(f"неправильна структура сторінки {source}: {problem}")
        self.source = source
        self.problem = problem


def attribute_text(element: Tag | None, name: str) -> str:
    if element is None:
        return ""
    value = element.get(name)
    if value is None:
        return ""
    if isinstance(value, list):
        value = " ".join(value)
    return value.strip()


def field_text(card: Tag, selector: str) -> str:
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def parse_card(card: Tag, source_file: str, card_index: int) -> dict[str, object]:
    return {
        "source_file": source_file,
        "card_index": card_index,
        "record_id": attribute_text(card, "data-id"),
        "observed_at": attribute_text(card.select_one("time"), "datetime"),
        "group": field_text(card, ".group"),
        "x": field_text(card, ".x"),
        "y": field_text(card, ".y"),
    }


def parse_page(html: str, source_file: str) -> list[dict[str, object]]:
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(
            source_file, f"не знайдено контейнер {CONTAINER_SELECTOR}"
        )
    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            source_file,
            f"у контейнері {CONTAINER_SELECTOR} немає карток {CARD_SELECTOR}",
        )
    return [parse_card(card, source_file, index) for index, card in enumerate(cards, 1)]


def read_page(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise InputDataError(f"файл не знайдено: {path}") from None
    except IsADirectoryError:
        raise InputDataError(f"шлях є каталогом, а не файлом: {path}") from None
    except UnicodeDecodeError as error:
        raise InputDataError(
            f"файл {path} не є коректним текстом UTF-8 (байт {error.start})"
        ) from None
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise InputDataError(f"не вдалося прочитати файл {path}: {reason}") from None


def load_raw_table(input_dir: Path) -> pd.DataFrame:
    input_dir = Path(input_dir)
    if not input_dir.is_dir():
        raise InputDataError(f"каталог вхідних даних не знайдено: {input_dir}")
    records: list[dict[str, object]] = []
    for name in PAGE_FILES:
        html = read_page(input_dir / name)
        try:
            records.extend(parse_page(html, name))
        except PageStructureError as error:
            raise PageStructureError(str(input_dir / name), error.problem) from None
    return pd.DataFrame(records, columns=list(RAW_COLUMNS))
