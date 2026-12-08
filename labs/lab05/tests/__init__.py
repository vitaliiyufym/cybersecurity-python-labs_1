"""Вигажані Тести"""

import pandas as pd
import pytest

from labs.lab05.analysis import analyze, clean_data, pearson_result
from labs.lab05.parsing import parse_page


def card(record_id, group="group-1", x="1", y="10"):
    """Повертає HTML однієї картки."""
    return (
        f'<article class="measurement" data-id="{record_id}">'
        '<time datetime="2026-10-19">Дата</time>'
        f'<span class="group">{group}</span>'
        f'<span class="x">{x}</span>'
        f'<span class="y">{y}</span>'
        "</article>"
    )


def make_raw(rows):
    """Створює первинну таблицю з коротких описів рядків."""
    records = []
    for index, (record_id, x, y) in enumerate(rows, start=1):
        records.append(
            {
                "source_file": "page_1.html",
                "card_index": index,
                "record_id": record_id,
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": x,
                "y": y,
            }
        )
    return pd.DataFrame(records)


def test_parse_skips_element_outside_container():
    html = (
        '<aside><span class="y">999999</span></aside>'
        f'<main id="measurements">{card("T-1", y=" 12,5 ")}</main>'
    )
    records = parse_page(html, "page_1.html")

    assert len(records) == 1
    assert records[0]["record_id"] == "T-1"
    assert records[0]["y"] == "12,5"
    assert records[0]["card_index"] == 1


def test_cleaning_decimal_comma_missing_and_bad_y():
    raw = make_raw([("A", "1", "12,5"), ("B", "2", "—"), ("C", "3", "abc")])
    clean, rejected, quality = clean_data(raw)

    assert clean.loc[0, "y"] == pytest.approx(12.5)
    assert list(clean["record_id"]) == ["A", "B"]
    assert pd.isna(clean.loc[1, "y"])
    assert list(rejected["record_id"]) == ["C"]
    assert rejected.loc[rejected.index[0], "reason"] != ""
    assert quality["missing_y_count"] == 1


def test_duplicate_keeps_first_record():
    raw = make_raw([("A", "1", "10"), ("B", "2", "20"), ("A", "5", "50")])
    clean, _, quality = clean_data(raw)

    assert list(clean["record_id"]) == ["A", "B"]
    assert clean.loc[0, "y"] == pytest.approx(10.0)
    assert quality["duplicate_count"] == 1
    assert quality["rejected_count"] == 0


def test_control_example():
    raw = make_raw([("A", "1", "10"), ("B", "2", ""), ("C", "3", "30")])
    _, _, groups, summary = analyze(raw, variant=11, threshold=30)
    row = groups.iloc[0]

    assert row["group"] == "group-1"
    assert row["rows"] == 3
    assert row["known_y"] == 2
    assert row["missing_y"] == 1
    assert row["mean_y"] == pytest.approx(20.0)
    assert row["median_y"] == pytest.approx(20.0)
    assert row["above_count"] == 1
    assert summary["numpy_summary"]["mean_y"] == pytest.approx(20.0)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(10.0)
    assert summary["correlation"]["overall"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }


def test_negative_correlation():
    data = pd.DataFrame({"x": [1.0, 2.0, 3.0], "y": [3.0, 2.0, 1.0]})
    result = pearson_result(data)

    assert result["status"] == "ok"
    assert result["r"] == pytest.approx(-1.0)
