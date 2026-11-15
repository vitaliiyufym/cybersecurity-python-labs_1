# ЛР №4: NVD API та тестування

Номер варіанта: **11** (`shared/student.py`: `VARIANT_NUMBER = 11`).
Правило: `baseScore >= 6.0` **і** `userInteraction == REQUIRED` у тій самій вибраній оцінці CVSS v3.1 → `review`.

## Встановлення
    pip install -r requirements.txt

## Запуск
Локально (без мережі):

    python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json

Один ручний запит до NVD (необов'язковий ключ — змінна `NVD_API_KEY`, передається в заголовку `apiKey`):

    python -m labs.lab04.main --cve CVE-2021-44228

Коди завершення: 0 — звіт сформовано; 1 — помилка отримання/читання/перевірки даних; 2 — неправильні аргументи чи варіант.

## Формат звіту
JSON з ключами: cve_id, variant, description, vuln_status, cvss_version, score,
score_source, vector, rule{threshold, field, expected}, observed, decision
(`not_found`, `rejected`, `insufficient_data`, `review`, `other`). Відсутні значення — `null`.

## Перевірки
    python -m pytest labs/lab04/tests -q
    ruff check labs/lab04
    ruff format --check labs/lab04
