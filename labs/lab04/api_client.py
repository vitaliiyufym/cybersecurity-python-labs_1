"""Клієнт NVD CVE API 2.0: заголовки та один GET-запит."""

import os
from typing import Any

import requests

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = (3.05, 10)


class FetchError(Exception):
    """Помилка отримання даних; повідомлення безпечне для виведення."""


def build_headers() -> dict[str, str]:
    """Повертає заголовки запиту; apiKey додається лише для непорожнього ключа."""
    headers = {"Accept": "application/json"}
    key = os.getenv("NVD_API_KEY", "").strip()
    if key:
        headers["apiKey"] = key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконує один GET-запит до NVD і повертає декодований JSON."""
    try:
        response = requests.get(
            API_URL,
            params={"cveId": cve_id},
            headers=build_headers(),
            timeout=TIMEOUT,
            allow_redirects=False,
        )
        response.raise_for_status()
    except requests.exceptions.Timeout:
        raise FetchError("Час очікування відповіді NVD вичерпано.") from None
    except requests.exceptions.ConnectionError:
        raise FetchError("Не вдалося встановити з'єднання з NVD.") from None
    except requests.exceptions.HTTPError as exc:
        code = exc.response.status_code if exc.response is not None else "невідомий"
        raise FetchError(f"NVD повернув HTTP-помилку, статус: {code}.") from None
    except requests.exceptions.RequestException:
        raise FetchError("Помилка виконання запиту до NVD.") from None

    if response.status_code != 200:
        raise FetchError(f"Неочікуваний статус HTTP: {response.status_code}.")
    try:
        return response.json()
    except requests.exceptions.JSONDecodeError:
        raise FetchError("Відповідь NVD не є коректним JSON.") from None
