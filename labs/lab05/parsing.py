"""Збирає дані з HTML-сторінок у первинні записи, щоб їх можна було рахувати.

На сторінці дані є лише текстом: група, площа ділянки і зібраний урожай.
"""

from bs4 import BeautifulSoup

# Беремо картки тільки з контейнера main, решту сторінки ігноруємо
CARD_SELECTOR = "main#measurements article.measurement"


class PageStructureError(Exception):
    """Сторінка не має  контейнера або карток"""


def _field_text(card, selector):
    """Повертає текст елемента всередині картки або порожній рядок"""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def parse_page(html, source_file):
    """Перетворює HTML однієї сторінки на список початкових записів."""
    soup = BeautifulSoup(html, "html.parser")

    if soup.select_one("main#measurements") is None:
        raise PageStructureError(f"{source_file}: немає контейнера main#measu...")

    cards = soup.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(f"{source_file}: у контейнері немає карток")

    records = []
    for index, card in enumerate(cards, start=1):
        time_tag = card.select_one("time")
        observed_at = time_tag.get("datetime", "") if time_tag else ""

        # Кінцевий словник: один рядок майбутньої таблиці
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": (card.get("data-id") or "").strip(),
                "observed_at": observed_at.strip(),
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records
