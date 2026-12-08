"""очистка даних, групові зведення та обчислення"""

import math
import re
from datetime import date

import numpy as np
import pandas as pd
from scipy import stats

# 4 групи щоб ідеш далі
VALID_GROUPS = {"group-1", "group-2", "group-3", "group-4"}
MISSING_Y = {"", "—"}


class AnalysisError(Exception):
    """Дані не дозволяють отримати точно результат"""


def to_number(text):
    """Перетворює текст на скінченне невід'ємне число або повертає None"""
    text = (
        str(text).strip().replace(",", ".")
    )  # забираємо собі пробіли, і з коми на крапочку
    try:
        value = float(text)
    except ValueError:
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return value


def is_valid_date(text):
    """Перевіряє, що текст є реальною датою YYYY-MM-DD"""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return False
    try:  # а чи дата взагалі існує
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


# чистка
def rejection_reason(row):
    """Повертає причину відхилення рядка або порожній рядок, якщо він придатний."""
    if not row["record_id"].strip():
        return "порожній record_id"
    if not is_valid_date(row["observed_at"]):
        return f"неправильна дата: '{row['observed_at']}'"
    if row["group"] not in VALID_GROUPS:
        return f"невідома група: '{row['group']}'"
    if to_number(row["x"]) is None:
        return f"x не є невід'ємним числом: '{row['x']}'"
    y = row["y"].strip()
    if y not in MISSING_Y and to_number(y) is None:
        return f"y не є невід'ємним числом: '{row['y']}'"
    return ""


def clean_data(raw):
    """Очищає первинну таблицю, і повертає 3 чисту таблицю, відхилених рядків, словник показників якості"""
    reasons = pd.Series(
        [rejection_reason(row) for row in raw.to_dict("records")],
        index=raw.index,
        dtype="object",
    )
    is_bad = reasons != ""

    # непридатні рядки разом із причиною
    rejected = raw[is_bad].copy()
    rejected["reason"] = reasons[is_bad]

    # придатні рядки без повторів за record_id
    valid = raw[~is_bad]
    clean = valid.drop_duplicates(subset="record_id", keep="first").copy()

    # перетворення типів: x і y на числа, observed_at на дату
    for column in ("x", "y"):
        text = clean[column].str.strip().str.replace(",", ".", regex=False)
        clean[column] = pd.to_numeric(text, errors="coerce")  # перетворює на
    clean["observed_at"] = pd.to_datetime(clean["observed_at"], format="%Y-%m-%d")
    clean = clean.reset_index(drop=True)

    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": len(valid) - len(clean),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    # перевірка
    total = (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    )
    if total != quality["raw_count"]:
        raise AnalysisError("кількості рядків після очищення не сходяться")
    if quality["clean_count"] == 0:
        raise AnalysisError("після очищення не лишилося жодного придатного рядка")

    return clean, rejected, quality


def group_summary(clean, threshold):  # в список потрапляють ті у кого більше 50 тон
    """Будує зведення по групах кількості, середнє, медіана, записи з y >= T"""
    summary = clean.groupby("group").agg(
        rows=("y", "size"),
        known_y=("y", "count"),
        mean_y=("y", "mean"),
        median_y=("y", "median"),
    )
    summary["missing_y"] = summary["rows"] - summary["known_y"]

    # Пропущений y дає False у порівнянні, тому не потрапляє до відбору
    is_above = clean["y"] >= threshold
    summary["above_count"] = is_above.groupby(clean["group"]).sum().astype(int)

    columns = ["rows", "known_y", "missing_y", "mean_y", "median_y", "above_count"]
    return summary[columns].sort_index().reset_index()


def numpy_summary(clean):
    """Обчислює середнє та стандартне відхилення  всіх відомих y"""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}

    mean_y = np.mean(values)
    std_y = np.std(values, ddof=0)
    if not (np.isfinite(mean_y) and np.isfinite(std_y)):
        raise AnalysisError("середнє або стандартне відхилення не є скінченним числом")
    return {"mean_y": float(mean_y), "std_y": float(std_y)}


# кореляцфя
def pearson_result(data):
    """Рахує кореляцію Пірссона якщо 1 то залежить якщо 0 нема і -1 між x і y для повних пар однієї таблиці."""
    pairs = data[data["x"].notna() & data["y"].notna()]
    count = len(pairs)

    if count < 3:
        return {"pairs": count, "r": None, "status": "insufficient_data"}
    if pairs["x"].nunique() < 2 or pairs["y"].nunique() < 2:
        return {"pairs": count, "r": None, "status": "constant_input"}

    r = stats.pearsonr(pairs["x"], pairs["y"]).statistic
    if not np.isfinite(r):
        raise AnalysisError("коефіцієнт кореляції не є скінченним числом")
    return {"pairs": count, "r": float(r), "status": "ok"}


def correlation_summary(clean):
    """Кореляція для всього набору та окремо для кожної групи"""
    by_group = {}
    for group, part in clean.groupby("group"):
        by_group[group] = pearson_result(part)
    return {"overall": pearson_result(clean), "by_group": by_group}


def analyze(raw, variant, threshold):
    """Виконує весь аналіз і повертає таблиці та словник для summary.json."""
    clean, rejected, quality = clean_data(raw)
    groups = group_summary(clean, threshold)
    summary = {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary(clean),
        "correlation": correlation_summary(clean),
    }
    return clean, rejected, groups, summary
