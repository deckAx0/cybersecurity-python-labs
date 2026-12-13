import math
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

from labs.lab05.parsing import RAW_COLUMNS

VALID_GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_Y_MARKERS = ("", "—")
DATE_PATTERN = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
DATE_FORMAT = "%Y-%m-%d"
TEXT_COLUMNS = ("record_id", "observed_at", "group", "x", "y")
MIN_PAIRS = 3
GROUP_SUMMARY_COLUMNS = (
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
)

STATUS_OK = "ok"
STATUS_INSUFFICIENT = "insufficient_data"
STATUS_CONSTANT = "constant_input"


class AnalysisError(Exception):
    pass


class NoValidRowsError(AnalysisError):
    pass


class CalculationError(AnalysisError):
    pass


@dataclass(frozen=True)
class CleaningResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    quality: dict[str, int]


@dataclass(frozen=True)
class AnalysisResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    group_summary: pd.DataFrame
    summary: dict[str, Any]


def normalize_text(raw: pd.DataFrame) -> pd.DataFrame:
    table = raw.loc[:, list(RAW_COLUMNS)].copy()
    for column in TEXT_COLUMNS:
        table[column] = table[column].fillna("").astype(str).str.strip()
    return table


def to_number(text: pd.Series) -> pd.Series:
    prepared = text.str.strip().str.replace(",", ".", regex=False)
    return pd.to_numeric(prepared, errors="coerce").astype("float64")


def parse_dates(text: pd.Series) -> pd.Series:
    exact = text.where(text.str.fullmatch(DATE_PATTERN), None)
    return pd.to_datetime(exact, format=DATE_FORMAT, errors="coerce")


def quoted(text: pd.Series) -> pd.Series:
    return "'" + text + "'"


def rejection_reasons(
    table: pd.DataFrame, dates: pd.Series, x: pd.Series, y: pd.Series
) -> pd.Series:
    y_missing = table["y"].isin(MISSING_Y_MARKERS)
    checks = (
        (table["record_id"].eq(""), "record_id порожній"),
        (
            dates.isna(),
            "observed_at "
            + quoted(table["observed_at"])
            + " не є календарною датою YYYY-MM-DD",
        ),
        (
            ~table["group"].isin(VALID_GROUPS),
            "group " + quoted(table["group"]) + " не входить до group-1 – group-4",
        ),
        (table["x"].eq(""), "x відсутній"),
        (x.isna(), "x " + quoted(table["x"]) + " не є числом"),
        (~np.isfinite(x), "x " + quoted(table["x"]) + " не є скінченним числом"),
        (x.lt(0), "x " + quoted(table["x"]) + " є від'ємним числом"),
        (~y_missing & y.isna(), "y " + quoted(table["y"]) + " не є числом"),
        (
            y.notna() & ~np.isfinite(y),
            "y " + quoted(table["y"]) + " не є скінченним числом",
        ),
        (y.lt(0), "y " + quoted(table["y"]) + " є від'ємним числом"),
    )
    reason = pd.Series("", index=table.index, dtype=object)
    for failed, text in checks:
        reason = reason.mask(reason.eq("") & failed, text)
    return reason


def clean_records(raw: pd.DataFrame) -> CleaningResult:
    table = normalize_text(raw)
    dates = parse_dates(table["observed_at"])
    x = to_number(table["x"])
    y_missing = table["y"].isin(MISSING_Y_MARKERS)
    y = to_number(table["y"].where(~y_missing, ""))
    reason = rejection_reasons(table, dates, x, y)
    usable = reason.eq("")

    rejected = table.loc[~usable].assign(reason=reason[~usable])
    rejected = rejected.reset_index(drop=True)

    usable_rows = table.loc[usable].assign(
        observed_at=dates[usable], x=x[usable], y=y[usable]
    )
    clean = usable_rows.drop_duplicates(subset="record_id", keep="first")
    clean = clean.reset_index(drop=True)

    quality = {
        "raw_count": len(table),
        "rejected_count": len(rejected),
        "duplicate_count": len(usable_rows) - len(clean),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    accounted = (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    )
    if quality["raw_count"] != accounted:
        raise AnalysisError(
            f"порушено баланс записів: raw_count={quality['raw_count']}, "
            f"rejected + duplicate + clean = {accounted}"
        )
    return CleaningResult(clean=clean, rejected=rejected, quality=quality)


def summarize_groups(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    summary = (
        clean.assign(above=clean["y"].ge(threshold))
        .groupby("group", sort=True)
        .agg(
            rows=("y", "size"),
            known_y=("y", "count"),
            mean_y=("y", "mean"),
            median_y=("y", "median"),
            above_count=("above", "sum"),
        )
        .reset_index()
    )
    summary["missing_y"] = summary["rows"] - summary["known_y"]
    summary["above_count"] = summary["above_count"].astype("int64")
    summary = summary.sort_values("group", ignore_index=True)
    return summary.loc[:, list(GROUP_SUMMARY_COLUMNS)]


def leading_groups(group_summary: pd.DataFrame) -> tuple[list[str], int]:
    if group_summary.empty:
        return [], 0
    best = int(group_summary["above_count"].max())
    if best == 0:
        return [], 0
    winners = group_summary.loc[group_summary["above_count"].eq(best), "group"]
    return [str(group) for group in winners], best


def numpy_summary(y: pd.Series) -> dict[str, float | None]:
    values = y[y.notna()].to_numpy(dtype=np.float64)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    if not np.all(np.isfinite(values)):
        raise CalculationError("серед відомих y є NaN або нескінченність")
    with np.errstate(all="ignore"):
        mean = float(np.mean(values))
        std = float(np.std(values, ddof=0))
    if not (math.isfinite(mean) and math.isfinite(std)):
        raise CalculationError(
            f"середнє або стандартне відхилення y не є скінченним "
            f"(mean={mean}, std={std})"
        )
    return {"mean_y": mean, "std_y": std}


def pearson(x: pd.Series, y: pd.Series) -> dict[str, Any]:
    complete = x.notna() & y.notna()
    pairs = int(complete.sum())
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": STATUS_INSUFFICIENT}
    xs = x[complete].to_numpy(dtype=np.float64)
    ys = y[complete].to_numpy(dtype=np.float64)
    if np.all(xs == xs[0]) or np.all(ys == ys[0]):
        return {"pairs": pairs, "r": None, "status": STATUS_CONSTANT}
    with np.errstate(all="ignore"):
        r = float(stats.pearsonr(xs, ys).statistic)
    if not math.isfinite(r):
        raise CalculationError(
            f"коефіцієнт Пірсона для {pairs} пар не є скінченним (r={r})"
        )
    return {"pairs": pairs, "r": r, "status": STATUS_OK}


def correlation_report(clean: pd.DataFrame) -> dict[str, Any]:
    by_group = {
        str(group): pearson(part["x"], part["y"])
        for group, part in clean.groupby("group", sort=True)
    }
    return {"overall": pearson(clean["x"], clean["y"]), "by_group": by_group}


def run_analysis(raw: pd.DataFrame, variant: int, threshold: float) -> AnalysisResult:
    cleaned = clean_records(raw)
    if cleaned.clean.empty:
        raise NoValidRowsError(
            f"після очищення не залишилось придатних рядків "
            f"(відхилено {cleaned.quality['rejected_count']} з "
            f"{cleaned.quality['raw_count']})"
        )
    summary = {
        "variant": variant,
        "threshold": threshold,
        "quality": cleaned.quality,
        "numpy_summary": numpy_summary(cleaned.clean["y"]),
        "correlation": correlation_report(cleaned.clean),
    }
    return AnalysisResult(
        clean=cleaned.clean,
        rejected=cleaned.rejected,
        group_summary=summarize_groups(cleaned.clean, threshold),
        summary=summary,
    )
