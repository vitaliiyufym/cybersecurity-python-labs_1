"""Перевірка відповіді NVD і правило аналізу за варіантом."""

import math
from typing import Any


class DataError(ValueError):
    """Порушення контракту відповіді NVD."""


ALLOWED = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}

# variant -> (threshold, field, expected)
RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}


def _optional_str(container: dict, key: str, what: str) -> str | None:
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise DataError(f"{what}: поле {key} має бути непорожнім рядком")
    return value


def _check_score(score: Any) -> None:
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
        or not 0 <= score <= 10
    ):
        raise DataError("baseScore має бути скінченним числом від 0 до 10")


def _english_description(cve: dict) -> str | None:
    if "descriptions" not in cve:
        return None
    items = cve["descriptions"]
    if not isinstance(items, list):
        raise DataError("descriptions має бути списком")
    result = None
    for item in items:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("lang"), str)
            or not isinstance(item.get("value"), str)
        ):
            raise DataError("елемент descriptions має містити рядки lang і value")
        if result is None and item["lang"] == "en" and item["value"].strip():
            result = item["value"]
    return result


def _select_cvss(cve: dict) -> dict | None:
    """Повертає вибрану оцінку CVSS v3.1 або None, якщо оцінки немає."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise DataError("metrics має бути словником")
    if "cvssMetricV31" not in metrics:
        return None
    entries = metrics["cvssMetricV31"]
    if not isinstance(entries, list):
        raise DataError("cvssMetricV31 має бути списком")
    if not entries:
        return None
    if not all(isinstance(entry, dict) for entry in entries):
        raise DataError("елементи cvssMetricV31 мають бути словниками")
    chosen = next((e for e in entries if e.get("type") == "Primary"), entries[0])

    data = chosen.get("cvssData")
    if not isinstance(data, dict):
        raise DataError("cvssData має бути словником")
    if "baseScore" not in data:
        raise DataError("відсутній baseScore")
    _check_score(data["baseScore"])
    version = _optional_str(data, "version", "cvssData")
    if version is not None and version != "3.1":
        raise DataError("версія CVSS має бути 3.1")
    return {
        "score": data["baseScore"],
        "source": _optional_str(chosen, "source", "оцінка"),
        "version": version,
        "vector": _optional_str(data, "vectorString", "cvssData"),
        "fields": {k: data[k] for k in ALLOWED if k in data},
    }


def extract_record(payload: Any, cve_id: str) -> dict | None:
    """Перевіряє відповідь NVD.

    Повертає None, якщо запису немає, інакше словник:
    {"vuln_status": str | None, "description": str | None,
     "cvss": None | {"score": float, "source": str | None,
                     "version": str | None, "vector": str | None,
                     "fields": {назва метрики: значення}}}
    Для Rejected і відсутнього статусу "cvss" дорівнює None.
    Порушення контракту -> ValueError.
    """
    if not isinstance(payload, dict):
        raise DataError("відповідь має бути словником")
    items = payload.get("vulnerabilities")
    if not isinstance(items, list):
        raise DataError("vulnerabilities має бути списком")
    if len(items) > 1:
        raise DataError("очікується не більше одного запису")
    if not items:
        return None
    item = items[0]
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        raise DataError("cve має бути словником")
    if cve.get("id") != cve_id:
        raise DataError("cve.id не збігається із запитаним")

    status = _optional_str(cve, "vulnStatus", "cve")
    record = {
        "vuln_status": status,
        "description": _english_description(cve),
        "cvss": None,
    }
    if status is not None and status != "Rejected":
        record["cvss"] = _select_cvss(cve)
    return record


def build_report(record: dict | None, cve_id: str, variant: int) -> dict:
    """Застосовує правило варіанта й повертає словник звіту."""
    if isinstance(variant, bool) or variant not in RULES:
        raise DataError("номер варіанта має бути цілим від 1 до 15")
    threshold, field, expected = RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]
    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    cvss = record["cvss"]
    report["decision"] = "insufficient_data"
    if record["vuln_status"] is None or cvss is None:
        return report

    report["cvss_version"] = cvss["version"]
    report["score"] = cvss["score"]
    report["score_source"] = cvss["source"]
    report["vector"] = cvss["vector"]
    if field not in cvss["fields"]:
        return report
    observed = cvss["fields"][field]
    if not isinstance(observed, str) or observed not in ALLOWED[field]:
        raise DataError(f"недопустиме значення поля {field}")
    report["observed"] = observed
    matches = cvss["score"] >= threshold and observed == expected
    report["decision"] = "review" if matches else "other"
    return report
