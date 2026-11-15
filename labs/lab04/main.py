"""CLI: перегляд запису CVE у NVD та формування JSON-звіту."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def _cve_arg(value: str) -> str:
    if not CVE_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("очікується формат CVE-YYYY-NNNN")
    return value


def load_response(path: str | Path) -> Any:
    """Читає UTF-8 JSON-файл із відповіддю NVD."""
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def _valid_variant(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 15


def main(argv: list[str] | None = None) -> int:
    """Точка входу; повертає код завершення (0, 1 або 2)."""
    parser = argparse.ArgumentParser(prog="labs.lab04.main")
    parser.add_argument("--cve", required=True, type=_cve_arg)
    parser.add_argument("--input", help="локальна відповідь NVD (без мережі)")
    args = parser.parse_args(argv)

    if not _valid_variant(VARIANT_NUMBER):
        print("Помилка: номер варіанта має бути цілим від 1 до 15.", file=sys.stderr)
        return 2

    try:
        if args.input:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)
    except api_client.FetchError as exc:
        print(f"Помилка отримання даних: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("Помилка: не вдалося прочитати вхідний файл.", file=sys.stderr)
        return 1
    except ValueError:
        print("Помилка: вхідний файл не є коректним UTF-8 JSON.", file=sys.stderr)
        return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        print(f"Помилка перевірки даних: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
