import copy
import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
CVE_ID = "CVE-2099-10001"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_payload():
    """Нова глибока копія синтетичної відповіді для кожного тесту."""
    with SAMPLE_PATH.open(encoding="utf-8") as file:
        return copy.deepcopy(json.load(file))


@pytest.fixture
def make_payload(sample_payload):
    """Фабрика відповідей: змінює вибрану оцінку та поля cve."""

    def factory(score=None, field_values=None, cve_changes=None, metrics=None):
        cve = sample_payload["vulnerabilities"][0]["cve"]
        cvss_data = cve["metrics"]["cvssMetricV31"][0]["cvssData"]
        if score is not None:
            cvss_data["baseScore"] = score
        for key, value in (field_values or {}).items():
            cvss_data[key] = value
        for key, value in (cve_changes or {}).items():
            if value is KeyError:
                del cve[key]
            else:
                cve[key] = value
        if metrics is not None:
            cve["metrics"] = metrics
        return sample_payload

    return factory
