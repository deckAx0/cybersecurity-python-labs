import csv
import json
import math
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from labs.lab05 import analysis, parsing
from labs.lab05 import main as cli

VARIANT_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_13"

CONTROL_SUMMARY = {
    "variant": 1,
    "threshold": 30,
    "quality": {
        "raw_count": 3,
        "rejected_count": 0,
        "duplicate_count": 0,
        "clean_count": 3,
        "missing_y_count": 1,
    },
    "numpy_summary": {"mean_y": 20.0, "std_y": 10.0},
    "correlation": {
        "overall": {"pairs": 2, "r": None, "status": "insufficient_data"},
        "by_group": {"group-1": {"pairs": 2, "r": None, "status": "insufficient_data"}},
    },
}


def card_html(
    record_id="T-001",
    date="2026-10-19",
    group="group-1",
    x="10",
    y="20,00",
):
    return (
        f'<article class="measurement featured" data-id="{record_id}">'
        f"<h2>Спостереження <span>1</span></h2>"
        f'<time datetime="{date}">Дата: {date}</time>'
        f'<span class="group"> {group} </span>'
        f'<span class="x"> {x} </span>'
        f'<span class="y"> {y} </span>'
        "</article>"
    )


def page_html(*cards, outside=""):
    return (
        "<!doctype html><html><body><h1>Тест</h1>"
        '<aside><span class="y">999999</span>Це не запис.</aside>'
        f"{outside}"
        f'<main id="measurements">{"".join(cards)}</main>'
        "</body></html>"
    )


def record(
    record_id="T-001",
    observed_at="2026-10-19",
    group="group-1",
    x="1",
    y="10",
    source_file="page_1.html",
    card_index=1,
):
    return {
        "source_file": source_file,
        "card_index": card_index,
        "record_id": record_id,
        "observed_at": observed_at,
        "group": group,
        "x": x,
        "y": y,
    }


def table(*records):
    return pd.DataFrame(list(records), columns=list(parsing.RAW_COLUMNS))


def control_table():
    return table(
        record("C-1", x="1", y="10", card_index=1),
        record("C-2", x="2", y="", card_index=2),
        record("C-3", x="3", y="30", card_index=3),
    )


def write_pages(directory, first, second):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "page_1.html").write_text(first, encoding="utf-8")
    (directory / "page_2.html").write_text(second, encoding="utf-8")
    return directory


def run_cli(capsys, input_dir, output_dir):
    code = cli.main(["--input-dir", str(input_dir), "--output-dir", str(output_dir)])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def read_csv_rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def test_parse_page_takes_card_inside_container_and_skips_outside():
    outside = card_html(record_id="OUT-1", y="1")
    html = page_html(card_html(record_id="IN-1", x=" 7 ", y=" 12,5 "), outside=outside)

    records = parsing.parse_page(html, "page_1.html")

    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "IN-1",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "7",
            "y": "12,5",
        }
    ]


def test_parse_page_numbers_cards_in_document_order():
    html = page_html(card_html(record_id="A"), card_html(record_id="B"))

    records = parsing.parse_page(html, "page_2.html")

    assert [(r["record_id"], r["card_index"]) for r in records] == [
        ("A", 1),
        ("B", 2),
    ]
    assert {r["source_file"] for r in records} == {"page_2.html"}


def test_parse_page_keeps_missing_fields_as_empty_strings():
    html = page_html('<article class="measurement"><span class="x">5</span></article>')

    (row,) = parsing.parse_page(html, "page_1.html")

    assert row["record_id"] == ""
    assert row["observed_at"] == ""
    assert row["group"] == ""
    assert row["x"] == "5"
    assert row["y"] == ""


def test_parse_page_without_container_is_structure_error():
    html = "<html><body>" + card_html() + "</body></html>"

    with pytest.raises(parsing.PageStructureError, match="main#measurements"):
        parsing.parse_page(html, "page_1.html")


def test_parse_page_without_cards_is_structure_error():
    html = page_html()

    with pytest.raises(parsing.PageStructureError, match="немає карток"):
        parsing.parse_page(html, "page_1.html")


def test_load_raw_table_reads_page_1_then_page_2(tmp_path):
    write_pages(
        tmp_path,
        page_html(card_html(record_id="P1-A"), card_html(record_id="P1-B")),
        page_html(card_html(record_id="P2-A")),
    )

    raw = parsing.load_raw_table(tmp_path)

    assert list(raw.columns) == list(parsing.RAW_COLUMNS)
    assert raw["record_id"].tolist() == ["P1-A", "P1-B", "P2-A"]
    assert raw["source_file"].tolist() == ["page_1.html", "page_1.html", "page_2.html"]
    assert raw["card_index"].tolist() == [1, 2, 1]


def test_decimal_comma_is_converted_to_number():
    result = analysis.clean_records(table(record(x="1,5", y=" 12,5 ")))

    assert result.clean.loc[0, "x"] == pytest.approx(1.5)
    assert result.clean.loc[0, "y"] == pytest.approx(12.5)
    assert pd.api.types.is_float_dtype(result.clean["x"])
    assert pd.api.types.is_float_dtype(result.clean["y"])
    assert pd.api.types.is_datetime64_any_dtype(result.clean["observed_at"])


@pytest.mark.parametrize(
    "missing", ["", "—", "  —  "], ids=["empty", "em-dash", "em-dash-spaces"]
)
def test_row_with_missing_y_is_kept(missing):
    result = analysis.clean_records(table(record(y=missing)))

    assert result.quality["clean_count"] == 1
    assert result.quality["rejected_count"] == 0
    assert result.quality["missing_y_count"] == 1
    assert math.isnan(result.clean.loc[0, "y"])


def test_row_with_text_in_y_is_rejected_with_reason():
    result = analysis.clean_records(
        table(record("OK", y="10"), record("BAD", y="abc", card_index=2))
    )

    assert result.clean["record_id"].tolist() == ["OK"]
    assert result.rejected["record_id"].tolist() == ["BAD"]
    assert result.rejected.loc[0, "y"] == "abc"
    assert "y" in result.rejected.loc[0, "reason"]


@pytest.mark.parametrize(
    ("changes", "reason_part"),
    [
        ({"record_id": "   "}, "record_id"),
        ({"observed_at": "2026-02-30"}, "observed_at"),
        ({"observed_at": "2026-1-05"}, "observed_at"),
        ({"observed_at": "19.10.2026"}, "observed_at"),
        ({"observed_at": ""}, "observed_at"),
        ({"group": "group-5"}, "group"),
        ({"group": ""}, "group"),
        ({"x": ""}, "x"),
        ({"x": "-1"}, "x"),
        ({"x": "nan"}, "x"),
        ({"x": "inf"}, "x"),
        ({"x": "1,2,3"}, "x"),
        ({"y": "-0,5"}, "y"),
        ({"y": "NaN"}, "y"),
        ({"y": "-inf"}, "y"),
    ],
    ids=[
        "blank-id",
        "feb-30",
        "unpadded-date",
        "dotted-date",
        "no-date",
        "unknown-group",
        "no-group",
        "no-x",
        "negative-x",
        "nan-x",
        "inf-x",
        "bad-number-x",
        "negative-y",
        "nan-y",
        "minus-inf-y",
    ],
)
def test_unusable_rows_are_rejected(changes, reason_part):
    result = analysis.clean_records(table(record(**changes)))

    assert result.quality["clean_count"] == 0
    assert result.quality["rejected_count"] == 1
    reason = result.rejected.loc[0, "reason"]
    assert reason.startswith(reason_part)


def test_zero_is_a_known_value():
    result = analysis.clean_records(table(record(x="0", y="0,00")))

    assert result.quality["missing_y_count"] == 0
    assert result.clean.loc[0, "x"] == 0
    assert result.clean.loc[0, "y"] == 0


def test_empty_rejected_table_keeps_headers():
    result = analysis.clean_records(table(record()))

    assert result.rejected.empty
    assert list(result.rejected.columns) == [*parsing.RAW_COLUMNS, "reason"]
    header = result.rejected.to_csv(index=False).splitlines()[0]
    assert header == "source_file,card_index,record_id,observed_at,group,x,y,reason"


def test_first_usable_occurrence_is_kept_and_duplicate_counted():
    raw = table(
        record("DUP", y="10", source_file="page_1.html", card_index=4),
        record("OTHER", y="20", source_file="page_1.html", card_index=5),
        record("DUP", y="99", source_file="page_2.html", card_index=1),
    )

    result = analysis.clean_records(raw)

    assert result.quality["duplicate_count"] == 1
    assert result.quality["clean_count"] == 2
    kept = result.clean.loc[result.clean["record_id"] == "DUP"].iloc[0]
    assert kept["y"] == 10
    assert kept["source_file"] == "page_1.html"
    assert kept["card_index"] == 4


def test_rejected_first_occurrence_does_not_hide_usable_repeat():
    raw = table(
        record("DUP", y="abc", source_file="page_1.html", card_index=1),
        record("DUP", y="15", source_file="page_2.html", card_index=1),
    )

    result = analysis.clean_records(raw)

    assert result.quality == {
        "raw_count": 2,
        "rejected_count": 1,
        "duplicate_count": 0,
        "clean_count": 1,
        "missing_y_count": 0,
    }
    assert result.clean.loc[0, "source_file"] == "page_2.html"


def test_control_example_group_summary():
    result = analysis.run_analysis(control_table(), variant=1, threshold=30)

    summary = result.group_summary
    assert list(summary.columns) == list(analysis.GROUP_SUMMARY_COLUMNS)
    assert len(summary) == 1
    row = summary.iloc[0]
    assert row["group"] == "group-1"
    assert row["rows"] == 3
    assert row["known_y"] == 2
    assert row["missing_y"] == 1
    assert row["mean_y"] == pytest.approx(20.0)
    assert row["median_y"] == pytest.approx(20.0)
    assert row["above_count"] == 1


def test_control_example_summary_matches_reference():
    result = analysis.run_analysis(control_table(), variant=1, threshold=30)

    assert result.summary == CONTROL_SUMMARY
    assert result.summary["numpy_summary"]["std_y"] == pytest.approx(10.0)


def test_threshold_boundary_is_included():
    raw = table(
        record("A", y="399,99", card_index=1),
        record("B", y="400", card_index=2),
        record("C", y="400,00", card_index=3),
        record("D", y="", card_index=4),
    )

    result = analysis.run_analysis(raw, variant=13, threshold=400)

    assert result.group_summary.loc[0, "above_count"] == 2


def test_group_without_known_y_has_empty_mean_and_zero_above():
    raw = table(
        record("A", group="group-2", y="500", card_index=1),
        record("B", group="group-1", y="—", card_index=2),
    )

    result = analysis.run_analysis(raw, variant=13, threshold=400)
    summary = result.group_summary

    assert summary["group"].tolist() == ["group-1", "group-2"]
    first = summary.iloc[0]
    assert math.isnan(first["mean_y"])
    assert math.isnan(first["median_y"])
    assert first["above_count"] == 0
    assert result.group_summary.to_csv(index=False).splitlines()[1] == (
        "group-1,1,0,1,,,0"
    )


def test_numpy_summary_matches_example():
    result = analysis.numpy_summary(pd.Series([2.0, 4.0, 6.0, 8.0]))

    assert result["mean_y"] == pytest.approx(5.0)
    assert result["std_y"] == pytest.approx(math.sqrt(5))


def test_numpy_summary_overflow_is_calculation_error():
    with pytest.raises(analysis.CalculationError):
        analysis.numpy_summary(pd.Series([1e308, 1e308]))


def test_paired_observations_give_negative_one():
    result = analysis.pearson(pd.Series([1.0, 2.0, 3.0]), pd.Series([3.0, 2.0, 1.0]))

    assert result["status"] == "ok"
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1.0)
    assert np.isclose(result["r"], -1.0)


def test_pearson_uses_only_complete_pairs_from_same_rows():
    x = pd.Series([1.0, 2.0, 3.0, 4.0])
    y = pd.Series([2.0, np.nan, 6.0, 8.0])

    result = analysis.pearson(x, y)

    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(1.0)


def test_pearson_constant_column_is_constant_input():
    result = analysis.pearson(pd.Series([5.0, 5.0, 5.0]), pd.Series([1.0, 2.0, 3.0]))

    assert result == {"pairs": 3, "r": None, "status": "constant_input"}


def test_pearson_checks_pair_count_before_constancy():
    result = analysis.pearson(pd.Series([5.0, 5.0]), pd.Series([1.0, 2.0]))

    assert result == {"pairs": 2, "r": None, "status": "insufficient_data"}


def test_all_missing_y_gives_null_statistics():
    raw = table(
        record("A", y="", card_index=1),
        record("B", x="2", y="—", card_index=2),
        record("C", x="3", y="", card_index=3),
    )

    result = analysis.run_analysis(raw, variant=13, threshold=400)

    assert result.summary["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert result.summary["correlation"]["overall"] == {
        "pairs": 0,
        "r": None,
        "status": "insufficient_data",
    }


def test_no_usable_rows_is_error():
    with pytest.raises(analysis.NoValidRowsError):
        analysis.run_analysis(table(record(record_id="")), variant=13, threshold=400)


def test_leading_groups_reports_ties_and_zero():
    summary = pd.DataFrame(
        {"group": ["group-1", "group-2", "group-3"], "above_count": [2, 0, 2]}
    )

    assert analysis.leading_groups(summary) == (["group-1", "group-3"], 2)
    assert analysis.leading_groups(summary.assign(above_count=0)) == ([], 0)


def test_main_on_variant_data_matches_control_counts(capsys, tmp_path):
    output_dir = tmp_path / "run_01"

    code, out, err = run_cli(capsys, VARIANT_DIR, output_dir)

    assert code == 0
    assert err == ""
    assert sorted(p.name for p in output_dir.iterdir()) == sorted(cli.OUTPUT_FILES)
    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["variant"] == 13
    assert summary["threshold"] == 400
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["by_group"]["group-4"]["status"] == "constant_input"
    groups = read_csv_rows(output_dir / "group_summary.csv")
    assert [row["rows"] for row in groups] == ["9", "9", "8", "8"]
    assert [row["known_y"] for row in groups] == ["8", "8", "8", "8"]
    assert "Записано до" in out


def test_main_writes_csv_without_index_and_with_empty_missing_y(capsys, tmp_path):
    input_dir = write_pages(
        tmp_path / "in",
        page_html(card_html(record_id="A", y="10,5"), card_html(record_id="B", y="—")),
        page_html(card_html(record_id="C", y="помилка")),
    )
    output_dir = tmp_path / "out"

    code, _, _ = run_cli(capsys, input_dir, output_dir)

    assert code == 0
    clean = read_csv_rows(output_dir / "clean.csv")
    assert list(clean[0]) == list(parsing.RAW_COLUMNS)
    assert [row["y"] for row in clean] == ["10.5", ""]
    assert clean[0]["observed_at"] == "2026-10-19"
    rejected = read_csv_rows(output_dir / "rejected.csv")
    assert rejected[0]["record_id"] == "C"
    assert rejected[0]["reason"] != ""


def test_main_refuses_non_empty_output_dir(capsys, tmp_path):
    output_dir = tmp_path / "out"
    output_dir.mkdir()
    previous = output_dir / "summary.json"
    previous.write_text("старий результат", encoding="utf-8")

    code, out, err = run_cli(capsys, VARIANT_DIR, output_dir)

    assert code == 1
    assert out == ""
    assert "непорожній" in err
    assert previous.read_text(encoding="utf-8") == "старий результат"
    assert [p.name for p in output_dir.iterdir()] == ["summary.json"]


def test_main_reports_missing_page(capsys, tmp_path):
    input_dir = tmp_path / "in"
    input_dir.mkdir()
    (input_dir / "page_1.html").write_text(page_html(card_html()), encoding="utf-8")
    output_dir = tmp_path / "out"

    code, out, err = run_cli(capsys, input_dir, output_dir)

    assert code == 1
    assert out == ""
    assert "page_2.html" in err
    assert "Traceback" not in err
    assert not output_dir.exists()


def test_main_reports_invalid_utf8(capsys, tmp_path):
    input_dir = write_pages(tmp_path / "in", page_html(card_html()), "")
    (input_dir / "page_2.html").write_bytes(b"<main>\xff\xfe</main>")
    output_dir = tmp_path / "out"

    code, _, err = run_cli(capsys, input_dir, output_dir)

    assert code == 1
    assert "UTF-8" in err
    assert not output_dir.exists()


def test_main_reports_page_structure_error(capsys, tmp_path):
    input_dir = write_pages(
        tmp_path / "in", page_html(card_html()), "<html><body></body></html>"
    )
    output_dir = tmp_path / "out"

    code, _, err = run_cli(capsys, input_dir, output_dir)

    assert code == 1
    assert "структура сторінки" in err
    assert "page_2.html" in err
    assert not output_dir.exists()


def test_main_without_usable_rows_writes_nothing(capsys, tmp_path):
    input_dir = write_pages(
        tmp_path / "in",
        page_html(card_html(record_id="")),
        page_html(card_html(x="-5")),
    )
    output_dir = tmp_path / "out"

    code, out, err = run_cli(capsys, input_dir, output_dir)

    assert code == 1
    assert out == ""
    assert "придатних рядків" in err
    assert not output_dir.exists()


def test_main_reports_incomplete_result_when_write_fails(capsys, tmp_path):
    blocker = tmp_path / "file.txt"
    blocker.write_text("не каталог", encoding="utf-8")

    code, out, err = run_cli(capsys, VARIANT_DIR, blocker / "out")

    assert code == 1
    assert out == ""
    assert "неповний" in err


def test_main_rejects_unknown_variant(capsys, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", 99)

    code, _, err = run_cli(capsys, VARIANT_DIR, tmp_path / "out")

    assert code == 2
    assert "99" in err
    assert not (tmp_path / "out").exists()
