import copy
import json
from pathlib import Path

import pytest

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def payload():
    """Нова глибока копія синтетичної відповіді для кожного тесту."""
    with open(SAMPLE, encoding="utf-8") as file:
        return copy.deepcopy(json.load(file))
