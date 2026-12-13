import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from labs.lab05 import analysis, parsing
from shared.student import VARIANT_NUMBER

OUTPUT_FILES = ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json")

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2


@dataclass(frozen=True)
class VariantSettings:
    domain: str
    unit: str
    x_label: str
    y_label: str
    threshold: int


VARIANT_SETTINGS = {
    13: VariantSettings(
        domain="Культурні події",
        unit="подія",
        x_label="Тривалість, хв",
        y_label="Ціна квитка, грн",
        threshold=400,
    ),
}


class OutputError(Exception):
    pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab05.main",
        description="Розбір двох HTML-сторінок варіанта та аналітичний звіт.",
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        type=Path,
        help="каталог із page_1.html і page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="новий або порожній каталог для результатів",
    )
    return parser


def ensure_output_dir_free(output_dir: Path) -> None:
    try:
        if not output_dir.exists():
            return
        if not output_dir.is_dir():
            raise OutputError(f"шлях існує і не є каталогом: {output_dir}")
        if any(output_dir.iterdir()):
            raise OutputError(
                f"каталог {output_dir} непорожній; щоб не перезаписати попередні "
                "результати, вкажіть новий або порожній каталог"
            )
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise OutputError(
            f"не вдалося перевірити каталог {output_dir}: {reason}"
        ) from None


def render_outputs(result: analysis.AnalysisResult) -> dict[str, str]:
    try:
        summary_json = json.dumps(
            result.summary, ensure_ascii=False, indent=2, allow_nan=False
        )
    except ValueError as error:
        raise analysis.CalculationError(
            f"summary.json містить NaN або нескінченність: {error}"
        ) from None
    return {
        "clean.csv": result.clean.to_csv(index=False, date_format="%Y-%m-%d"),
        "rejected.csv": result.rejected.to_csv(index=False),
        "group_summary.csv": result.group_summary.to_csv(index=False),
        "summary.json": summary_json + "\n",
    }


def write_outputs(output_dir: Path, contents: dict[str, str]) -> None:
    target = output_dir
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        for name in OUTPUT_FILES:
            target = output_dir / name
            with target.open("x", encoding="utf-8", newline="") as stream:
                stream.write(contents[name])
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise OutputError(
            f"не вдалося записати {target}: {reason}; результат у {output_dir} неповний"
        ) from None


def describe_success(
    settings: VariantSettings, result: analysis.AnalysisResult, output_dir: Path
) -> str:
    quality = result.summary["quality"]
    groups, best = analysis.leading_groups(result.group_summary)
    if groups:
        leaders = f"{', '.join(groups)} ({best})"
    else:
        leaders = "жоден запис не досяг порога"
    overall = result.summary["correlation"]["overall"]
    r_text = "null" if overall["r"] is None else f"{overall['r']:.4f}"
    variant_line = (
        f"Варіант {VARIANT_NUMBER}: {settings.domain} ({settings.unit}); "
        f"x — {settings.x_label}; y — {settings.y_label}; "
        f"відбір y >= {settings.threshold}"
    )
    quality_line = (
        f"Картки: {quality['raw_count']}, відхилено: {quality['rejected_count']}, "
        f"повторів: {quality['duplicate_count']}, чистих: {quality['clean_count']}, "
        f"пропусків y: {quality['missing_y_count']}"
    )
    correlation_line = (
        f"Кореляція Пірсона (усі дані): pairs={overall['pairs']}, "
        f"r={r_text}, status={overall['status']}"
    )
    return "\n".join(
        (
            variant_line,
            quality_line,
            f"Найбільше записів з y >= {settings.threshold}: {leaders}",
            correlation_line,
            f"Записано до {output_dir}: {', '.join(OUTPUT_FILES)}",
        )
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = VARIANT_SETTINGS.get(VARIANT_NUMBER)
    if settings is None:
        print(
            f"Помилка: для варіанта {VARIANT_NUMBER!r} із shared/student.py "
            "не задано налаштувань",
            file=sys.stderr,
        )
        return EXIT_USAGE
    try:
        ensure_output_dir_free(args.output_dir)
        raw = parsing.load_raw_table(args.input_dir)
        result = analysis.run_analysis(raw, VARIANT_NUMBER, settings.threshold)
        contents = render_outputs(result)
        write_outputs(args.output_dir, contents)
    except parsing.InputDataError as error:
        print(f"Помилка вхідних даних: {error}", file=sys.stderr)
        return EXIT_FAILURE
    except analysis.NoValidRowsError as error:
        print(f"Помилка даних: {error}", file=sys.stderr)
        return EXIT_FAILURE
    except analysis.AnalysisError as error:
        print(f"Помилка обчислення: {error}", file=sys.stderr)
        return EXIT_FAILURE
    except OutputError as error:
        print(f"Помилка запису результатів: {error}", file=sys.stderr)
        return EXIT_FAILURE
    print(describe_success(settings, result, args.output_dir))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
