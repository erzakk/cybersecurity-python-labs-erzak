import copy
import json

import pytest

from labs.lab04.analysis import build_report, extract_record
from labs.lab04.tests.conftest import CVE_ID, SAMPLE_PATH


def report_for(payload, variant=6):
    return build_report(extract_record(payload, CVE_ID), CVE_ID, variant)


def metric(source, type_, score, integrity="HIGH"):
    return {
        "source": source,
        "type": type_,
        "cvssData": {
            "version": "3.1",
            "baseScore": score,
            "integrityImpact": integrity,
        },
    }


# --- правило варіанта 6: score >= 7.0 і integrityImpact == HIGH ---


@pytest.mark.parametrize(
    "score, integrity, expected",
    [
        (6.9, "HIGH", "other"),
        (7.0, "HIGH", "review"),
        (7.1, "HIGH", "review"),
        (9.8, "LOW", "other"),
        (9.8, "NONE", "other"),
        (0, "HIGH", "other"),
        (10, "HIGH", "review"),
    ],
)
def test_variant6_decision(make_payload, score, integrity, expected):
    payload = make_payload(score=score, field_values={"integrityImpact": integrity})
    assert report_for(payload)["decision"] == expected


def test_sample_report_variant6(sample_payload):
    assert report_for(sample_payload) == {
        "cve_id": "CVE-2099-10001",
        "variant": 6,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
        "observed": "HIGH",
        "decision": "review",
    }


@pytest.mark.parametrize(
    "variant, expected",
    [(v, "review") for v in range(1, 8)] + [(v, "other") for v in range(8, 16)],
)
def test_sample_file_all_variants(sample_payload, variant, expected):
    assert report_for(sample_payload, variant)["decision"] == expected


# --- стани без оцінки ---


def test_not_found():
    payload = {"totalResults": 0, "vulnerabilities": []}
    record = extract_record(payload, CVE_ID)
    assert record is None
    assert build_report(record, CVE_ID, 6) == {
        "cve_id": CVE_ID,
        "variant": 6,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_score(make_payload):
    payload = make_payload(cve_changes={"vulnStatus": "Rejected"})
    report = report_for(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None and report["observed"] is None
    assert report["vector"] is None and report["cvss_version"] is None


def test_rejected_does_not_validate_metrics(make_payload):
    payload = make_payload(
        cve_changes={"vulnStatus": "Rejected"}, metrics={"cvssMetricV31": None}
    )
    assert report_for(payload)["decision"] == "rejected"


def test_missing_status_is_insufficient(make_payload):
    payload = make_payload(cve_changes={"vulnStatus": KeyError})
    report = report_for(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None and report["observed"] is None


@pytest.mark.parametrize(
    "metrics",
    [{}, {"cvssMetricV30": []}, {"cvssMetricV31": []}],
)
def test_missing_scores_is_insufficient(make_payload, metrics):
    report = report_for(make_payload(metrics=metrics))
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None


def test_missing_metrics_key_is_insufficient(make_payload):
    payload = make_payload(cve_changes={"metrics": KeyError})
    assert report_for(payload)["decision"] == "insufficient_data"


def test_missing_variant_field_is_insufficient(sample_payload):
    del sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["integrityImpact"]
    report = report_for(sample_payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


# --- помилки даних ---


@pytest.mark.parametrize("value", [None, "MEDIUM", "high", 1, ["HIGH"], True])
def test_bad_variant_field_raises(make_payload, value):
    payload = make_payload(field_values={"integrityImpact": value})
    record = extract_record(payload, CVE_ID)
    with pytest.raises(ValueError):
        build_report(record, CVE_ID, 6)


@pytest.mark.parametrize(
    "score",
    ["9.8", True, False, None, float("nan"), float("inf"), -0.1, 10.1, [9.8]],
)
def test_bad_score_raises(make_payload, score):
    payload = make_payload()
    cvss = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    cvss["cvssData"]["baseScore"] = score
    with pytest.raises(ValueError):
        extract_record(payload, CVE_ID)


def test_missing_score_raises(sample_payload):
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    del cvss["cvssData"]["baseScore"]
    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE_ID)


@pytest.mark.parametrize("payload", [[], "text", None, {}, {"vulnerabilities": None}])
def test_bad_payload_raises(payload):
    with pytest.raises(ValueError):
        extract_record(payload, CVE_ID)


def test_two_items_raises(sample_payload):
    items = sample_payload["vulnerabilities"]
    items.append(copy.deepcopy(items[0]))
    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE_ID)


def test_wrong_cve_id_raises(sample_payload):
    with pytest.raises(ValueError):
        extract_record(sample_payload, "CVE-2099-99999")


@pytest.mark.parametrize("item", ["x", {"cve": None}, {}])
def test_bad_item_raises(item):
    with pytest.raises(ValueError):
        extract_record({"vulnerabilities": [item]}, CVE_ID)


@pytest.mark.parametrize("status", ["", "  ", None, 5])
def test_bad_status_raises(make_payload, status):
    with pytest.raises(ValueError):
        extract_record(make_payload(cve_changes={"vulnStatus": status}), CVE_ID)


@pytest.mark.parametrize(
    "metrics",
    [
        None,
        [],
        {"cvssMetricV31": None},
        {"cvssMetricV31": {}},
        {"cvssMetricV31": ["x"]},
        {"cvssMetricV31": [{"cvssData": None}]},
        {"cvssMetricV31": [{"cvssData": []}]},
    ],
)
def test_bad_metrics_structure_raises(make_payload, metrics):
    payload = make_payload(cve_changes={"metrics": metrics})
    with pytest.raises(ValueError):
        extract_record(payload, CVE_ID)


@pytest.mark.parametrize(
    "key, value",
    [
        ("version", "2.0"),
        ("version", ""),
        ("version", 3.1),
        ("vectorString", ""),
        ("vectorString", None),
    ],
)
def test_bad_optional_cvss_fields_raise(make_payload, key, value):
    payload = make_payload(field_values={key: value})
    with pytest.raises(ValueError):
        extract_record(payload, CVE_ID)


@pytest.mark.parametrize("source", ["", None, 7])
def test_bad_source_raises(sample_payload, source):
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    cvss["source"] = source
    with pytest.raises(ValueError):
        extract_record(sample_payload, CVE_ID)


@pytest.mark.parametrize(
    "descriptions",
    ["text", {}, ["x"], [{"lang": "en"}], [{"lang": 1, "value": "a"}]],
)
def test_bad_descriptions_raise(make_payload, descriptions):
    payload = make_payload(cve_changes={"descriptions": descriptions})
    with pytest.raises(ValueError):
        extract_record(payload, CVE_ID)


def test_optional_fields_may_be_missing(sample_payload):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    del cve["descriptions"]
    cvss = cve["metrics"]["cvssMetricV31"][0]
    del cvss["source"]
    del cvss["cvssData"]["version"]
    del cvss["cvssData"]["vectorString"]
    report = report_for(sample_payload)
    assert report["description"] is None
    assert report["score_source"] is None
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["decision"] == "review"


# --- вибір оцінки та опису ---


def test_primary_beats_earlier_secondary(make_payload):
    items = [
        metric("secondary@example.invalid", "Secondary", 9.0, "LOW"),
        metric("nvd@nist.gov", "Primary", 7.0, "HIGH"),
    ]
    report = report_for(make_payload(metrics={"cvssMetricV31": items}))
    assert report["score"] == 7.0
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] == "HIGH"
    assert report["decision"] == "review"


def test_first_item_used_without_primary(make_payload):
    items = [
        metric("first@example.invalid", "Secondary", 6.0, "HIGH"),
        metric("second@example.invalid", "Secondary", 9.0, "HIGH"),
    ]
    report = report_for(make_payload(metrics={"cvssMetricV31": items}))
    assert report["score_source"] == "first@example.invalid"
    assert report["score"] == 6.0
    assert report["decision"] == "other"


def test_score_and_field_come_from_same_metric(make_payload):
    items = [
        metric("a@example.invalid", "Secondary", 9.9, "HIGH"),
        metric("nvd@nist.gov", "Primary", 5.0, "HIGH"),
    ]
    report = report_for(make_payload(metrics={"cvssMetricV31": items}))
    assert report["decision"] == "other"


def test_first_non_empty_english_description(make_payload):
    descriptions = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "  "},
        {"lang": "en", "value": "First English"},
        {"lang": "en", "value": "Second English"},
    ]
    report = report_for(make_payload(cve_changes={"descriptions": descriptions}))
    assert report["description"] == "First English"


def test_no_english_description(make_payload):
    descriptions = [{"lang": "es", "value": "Descripción"}]
    report = report_for(make_payload(cve_changes={"descriptions": descriptions}))
    assert report["description"] is None


# --- контракт функцій ---


def test_payload_not_mutated(sample_payload):
    before = copy.deepcopy(sample_payload)
    report_for(sample_payload)
    assert sample_payload == before


def test_record_is_independent_of_payload(sample_payload):
    record = extract_record(sample_payload, CVE_ID)
    record["cvss"]["data"]["integrityImpact"] = "NONE"
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    assert cvss["cvssData"]["integrityImpact"] == "HIGH"


@pytest.mark.parametrize("variant", [0, 16, -1, True, 6.0, "6", None])
def test_bad_variant_raises(variant):
    with pytest.raises(ValueError):
        build_report(None, CVE_ID, variant)


def test_sample_file_is_valid_json():
    with SAMPLE_PATH.open(encoding="utf-8") as file:
        assert json.load(file)["totalResults"] == 1
