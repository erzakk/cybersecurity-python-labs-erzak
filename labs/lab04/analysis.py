"""Перевірка відповіді NVD і правило варіанта (без I/O та мережі)."""

import copy
import math
from typing import Any


class InvalidDataError(ValueError):
    """Порушення контракту даних (підклас ValueError, як вимагає методичка)."""


# Допустимі значення полів cvssData (розділ 2.2 методички).
ALLOWED_VALUES: dict[str, tuple[str, ...]] = {
    "attackVector": ("NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"),
    "attackComplexity": ("LOW", "HIGH"),
    "privilegesRequired": ("NONE", "LOW", "HIGH"),
    "userInteraction": ("NONE", "REQUIRED"),
    "scope": ("UNCHANGED", "CHANGED"),
    "confidentialityImpact": ("NONE", "LOW", "HIGH"),
    "integrityImpact": ("NONE", "LOW", "HIGH"),
    "availabilityImpact": ("NONE", "LOW", "HIGH"),
}

# Правила варіантів: (поріг T, поле, очікуване значення).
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


def _optional_text(container: dict, key: str, label: str) -> str | None:
    """Повертає непорожній рядок за ключем, None, якщо ключа немає."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise InvalidDataError(f"Поле {label} має бути непорожнім рядком")
    return value


def _pick_description(cve: dict) -> str | None:
    """Перевіряє descriptions і вибирає перший непорожній англійський опис."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise InvalidDataError("Поле descriptions має бути списком")
    chosen = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise InvalidDataError("Елемент descriptions має бути об'єктом")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise InvalidDataError(
                "Поля lang і value в descriptions мають бути рядками"
            )
        if chosen is None and lang == "en" and value.strip():
            chosen = value
    return chosen


def _select_metric(cve: dict) -> dict | None:
    """Вибирає оцінку CVSS v3.1 (першу Primary або просто першу)."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise InvalidDataError("Поле metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    if not isinstance(items, list):
        raise InvalidDataError("Поле cvssMetricV31 має бути списком")
    if not items:
        return None
    if not all(isinstance(item, dict) for item in items):
        raise InvalidDataError("Елементи cvssMetricV31 мають бути об'єктами")
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def _build_cvss(metric: dict) -> dict[str, Any]:
    """Перевіряє вибрану оцінку й повертає її внутрішній вигляд."""
    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise InvalidDataError("Поле cvssData має бути об'єктом")
    score = cvss_data.get("baseScore")
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
        or not 0 <= score <= 10
    ):
        raise InvalidDataError("baseScore має бути скінченним числом від 0 до 10")
    version = _optional_text(cvss_data, "version", "cvssData.version")
    if version is not None and version != "3.1":
        raise InvalidDataError("cvssData.version має дорівнювати '3.1'")
    return {
        "score": score,
        "source": _optional_text(metric, "source", "source"),
        "version": version,
        "vector": _optional_text(cvss_data, "vectorString", "cvssData.vectorString"),
        "data": copy.deepcopy(cvss_data),
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    None означає, що запис не знайдено (порожній vulnerabilities).
    Внутрішній запис — словник із ключами:
      cve_id (str), description (str | None), vuln_status (str | None),
      cvss (None або словник: score, source, version, vector, data).
    cvss дорівнює None, якщо статус Rejected або відсутній (оцінки не
    аналізуються) чи оцінки v3.1 немає; data — копія вибраного cvssData.
    Некоректна структура піднімає ValueError. payload не змінюється.
    """
    if not isinstance(payload, dict):
        raise InvalidDataError("Відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise InvalidDataError("Поле vulnerabilities має бути списком")
    if len(vulnerabilities) > 1:
        raise InvalidDataError("Для точного cveId очікується не більше одного запису")
    if not vulnerabilities:
        return None
    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise InvalidDataError("Елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise InvalidDataError("Ідентифікатор у відповіді не збігається із запитаним")

    status = _optional_text(cve, "vulnStatus", "vulnStatus")
    description = _pick_description(cve)
    cvss = None
    if status is not None and status != "Rejected":
        metric = _select_metric(cve)
        if metric is not None:
            cvss = _build_cvss(metric)
    return {
        "cve_id": cve_id,
        "description": description,
        "vuln_status": status,
        "cvss": cvss,
    }


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта й повертає словник звіту."""
    if isinstance(variant, bool) or not isinstance(variant, int):
        raise InvalidDataError("Номер варіанта має бути цілим числом")
    if variant not in RULES:
        raise InvalidDataError("Номер варіанта має бути від 1 до 15")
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
    if record["vuln_status"] is None or cvss is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = cvss["version"]
    report["score"] = cvss["score"]
    report["score_source"] = cvss["source"]
    report["vector"] = cvss["vector"]
    data = cvss["data"]
    if field not in data:
        report["decision"] = "insufficient_data"
        return report
    observed = data[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise InvalidDataError(f"Недопустиме значення поля {field}")
    report["observed"] = observed
    if cvss["score"] >= threshold and observed == expected:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
