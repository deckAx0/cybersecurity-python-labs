import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_ID_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
MIN_VARIANT = 1
MAX_VARIANT = 15
RATE_LIMIT_STATUSES = frozenset({403, 429})

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2


class DataSourceError(Exception):
    pass


def parse_cve_id(value: str) -> str:
    if CVE_ID_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(
            f"некоректний ідентифікатор {value!r}, очікується формат CVE-РРРР-NNNN"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE з NVD і застосування правила варіанта.",
    )
    parser.add_argument(
        "--cve",
        required=True,
        type=parse_cve_id,
        help="ідентифікатор CVE, наприклад CVE-2021-44228",
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="локальна відповідь NVD у JSON; мережевий запит не виконується",
    )
    return parser


def is_valid_variant(variant: Any) -> bool:
    return (
        isinstance(variant, int)
        and not isinstance(variant, bool)
        and MIN_VARIANT <= variant <= MAX_VARIANT
    )


def load_response(path: Path) -> Any:
    """Прочитати відповідь NVD з UTF-8 JSON-файла."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def read_local(path: Path) -> Any:
    try:
        return load_response(path)
    except FileNotFoundError:
        raise DataSourceError(f"файл не знайдено: {path}") from None
    except IsADirectoryError:
        raise DataSourceError(f"шлях є директорією, а не файлом: {path}") from None
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise DataSourceError(f"не вдалося прочитати файл {path}: {reason}") from None
    except UnicodeDecodeError:
        raise DataSourceError(f"файл {path} не є текстом у кодуванні UTF-8") from None
    except json.JSONDecodeError as error:
        raise DataSourceError(
            f"файл {path} містить некоректний JSON "
            f"(рядок {error.lineno}, стовпець {error.colno})"
        ) from None


def http_error_message(error: requests.exceptions.HTTPError) -> str:
    response = error.response
    if response is None:
        return "NVD повернув HTTP-помилку"
    status = response.status_code
    message = f"NVD повернув HTTP-помилку {status}"
    if status in RATE_LIMIT_STATUSES:
        message += "; можливо, перевищено ліміт запитів, повторіть пізніше"
    return message


def request_remote(cve_id: str) -> Any:
    connect_timeout, read_timeout = api_client.REQUEST_TIMEOUT
    try:
        return api_client.fetch_response(cve_id)
    except requests.exceptions.Timeout:
        raise DataSourceError(
            f"NVD не відповів у межах таймауту ({connect_timeout} с на з'єднання, "
            f"{read_timeout} с на читання)"
        ) from None
    except requests.exceptions.SSLError:
        raise DataSourceError("не вдалося перевірити TLS-сертифікат NVD") from None
    except requests.exceptions.ConnectionError:
        raise DataSourceError(
            "не вдалося з'єднатися з NVD, перевірте мережу або повторіть пізніше"
        ) from None
    except requests.exceptions.HTTPError as error:
        raise DataSourceError(http_error_message(error)) from None
    except api_client.UnexpectedStatusError as error:
        raise DataSourceError(
            f"NVD повернув неочікуваний статус {error.status_code}, очікувався 200"
        ) from None
    except requests.exceptions.JSONDecodeError:
        raise DataSourceError("відповідь NVD не є коректним JSON") from None
    except requests.exceptions.RequestException as error:
        raise DataSourceError(
            f"помилка HTTP-запиту до NVD ({type(error).__name__})"
        ) from None


def obtain_payload(cve_id: str, input_path: Path | None) -> Any:
    if input_path is not None:
        return read_local(input_path)
    return request_remote(cve_id)


def main(argv: Sequence[str] | None = None) -> int:
    """Запуск CLI; повертає код завершення 0, 1 або 2."""
    variant = VARIANT_NUMBER
    if not is_valid_variant(variant):
        print(
            "Помилка: номер варіанта в shared/student.py має бути цілим числом "
            f"від {MIN_VARIANT} до {MAX_VARIANT}, отримано {variant!r}",
            file=sys.stderr,
        )
        return EXIT_USAGE
    args = build_parser().parse_args(argv)
    try:
        payload = obtain_payload(args.cve, args.input)
    except DataSourceError as error:
        print(f"Помилка отримання даних: {error}", file=sys.stderr)
        return EXIT_FAILURE
    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as error:
        print(f"Помилка перевірки даних: {error}", file=sys.stderr)
        return EXIT_FAILURE
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
