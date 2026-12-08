"""запуск лабораторної роботи"""

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import AnalysisError, analyze
from labs.lab05.parsing import PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

# Налаштування  мого варіанта сільське господарство, y — урожай, т
VARIANTS = {11: {"threshold": 50}}
PAGE_FILES = ("page_1.html", "page_2.html")


def parse_args(argv=None):  # лише читає
    """Читає аргументи командного рядка."""
    parser = argparse.ArgumentParser(description="Аналіз HTML-сторінок варіанта")
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    return parser.parse_args(argv)


def read_records(input_dir):
    """Читає обидві сторінки і повертає первинну таблицю"""
    records = []
    for name in PAGE_FILES:
        path = input_dir / name
        try:
            html = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise FileNotFoundError(f"файл не знайдено: {path}") from None
        except UnicodeDecodeError:
            raise ValueError(f"файл не у кодуванні UTF-8: {path}") from None
        records.extend(parse_page(html, name))
    return pd.DataFrame(records)


def check_output_dir(output_dir):
    """Не дозволяє перезаписати попередні результати."""
    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(f"каталог результатів не порожній: {output_dir}")


def write_results(output_dir, clean, rejected, groups, summary):
    """Записує чотири вихідні файли."""  # чисту таблицю, відхилені рядки, групове зведення і словник для JSON.
    output_dir.mkdir(parents=True, exist_ok=True)
    clean.to_csv(
        output_dir / "clean.csv", index=False, encoding="utf-8", date_format="%Y-%m-%d"
    )
    rejected.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
    groups.to_csv(output_dir / "group_summary.csv", index=False, encoding="utf-8")
    with open(output_dir / "summary.json", "w", encoding="utf-8") as file:
        json.dump(summary, file, ensure_ascii=False, indent=2, allow_nan=False)


def main(argv=None):
    """Послідовність виконання. Повертає код завершення."""
    args = parse_args(argv)

    if VARIANT_NUMBER not in VARIANTS:
        print(f"Помилка: немає налаштувань для варіанта {VARIANT_NUMBER}")
        return 1
    threshold = VARIANTS[VARIANT_NUMBER]["threshold"]

    # Спершу читаємо й аналізуємо все, нічого не записуючи
    try:
        check_output_dir(args.output_dir)
        raw = read_records(args.input_dir)
        clean, rejected, groups, summary = analyze(raw, VARIANT_NUMBER, threshold)
    except (FileNotFoundError, FileExistsError, ValueError) as error:
        print(f"Помилка: {error}")
        return 1
    except PageStructureError as error:
        print(f"Помилка структури сторінки: {error}")
        return 1
    except AnalysisError as error:
        print(f"Помилка обчислення: {error}")
        return 1

    # Лише після успішного аналізу записуємо результати
    try:
        write_results(args.output_dir, clean, rejected, groups, summary)
    except OSError as error:
        print(f"Помилка запису, результат неповний: {error}")
        return 1

    print(f"Готово: результати збережено в {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
