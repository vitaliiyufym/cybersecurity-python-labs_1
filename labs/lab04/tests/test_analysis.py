import copy
import math

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE = "CVE-2099-10001"


def cve_of(p):
    return p["vulnerabilities"][0]["cve"]


def entry_of(p):
    return cve_of(p)["metrics"]["cvssMetricV31"][0]


def run(p, variant=11):
    return build_report(extract_record(p, CVE), CVE, variant)


def test_sample_gives_other(payload):
    report = run(payload)
    assert report["decision"] == "other"
    assert report["observed"] == "NONE"
    assert report["score"] == 9.8
    assert report["score_source"] == "nvd@nist.gov"
    assert report["cvss_version"] == "3.1"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["rule"] == {
        "threshold": 6.0,
        "field": "userInteraction",
        "expected": "REQUIRED",
    }


@pytest.mark.parametrize(
    "score, ui, expected",
    [
        (5.9, "REQUIRED", "other"),
        (6.0, "REQUIRED", "review"),
        (6.1, "REQUIRED", "review"),
        (9.8, "NONE", "other"),
    ],
)
def test_threshold_and_feature(payload, score, ui, expected):
    data = entry_of(payload)["cvssData"]
    data["baseScore"] = score
    data["userInteraction"] = ui
    assert run(payload)["decision"] == expected


def test_not_found():
    report = build_report(extract_record({"vulnerabilities": []}, CVE), CVE, 11)
    assert report["decision"] == "not_found"
    assert report["cve_id"] == CVE and report["variant"] == 11
    assert report["rule"]["field"] == "userInteraction"
    for key in ("description", "vuln_status", "score", "vector", "observed"):
        assert report[key] is None


def test_rejected_ignores_high_score(payload):
    cve_of(payload)["vulnStatus"] = "Rejected"
    report = run(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["score"] is None and report["observed"] is None
    assert report["description"] is not None


def test_missing_status_is_insufficient(payload):
    del cve_of(payload)["vulnStatus"]
    report = run(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None and report["score"] is None


def test_missing_metrics_variants(payload):
    original = copy.deepcopy(payload)
    del cve_of(payload)["metrics"]
    assert run(payload)["decision"] == "insufficient_data"
    cve_of(payload)["metrics"] = {}
    assert run(payload)["decision"] == "insufficient_data"
    cve_of(payload)["metrics"] = {"cvssMetricV31": []}
    assert run(payload)["decision"] == "insufficient_data"
    assert run(original)["decision"] == "other"


def test_missing_required_field_is_insufficient(payload):
    del entry_of(payload)["cvssData"]["userInteraction"]
    report = run(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8 and report["observed"] is None


@pytest.mark.parametrize("bad", [None, "MAYBE", "required", 1, ["REQUIRED"]])
def test_invalid_field_value_raises(payload, bad):
    entry_of(payload)["cvssData"]["userInteraction"] = bad
    with pytest.raises(ValueError):
        run(payload)


@pytest.mark.parametrize(
    "bad", ["9.8", True, None, math.nan, math.inf, -0.1, 10.1, [9.8]]
)
def test_invalid_score_raises(payload, bad):
    entry_of(payload)["cvssData"]["baseScore"] = bad
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


def test_missing_score_raises(payload):
    del entry_of(payload)["cvssData"]["baseScore"]
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


def _entry(source, type_, score, ui):
    return {
        "source": source,
        "type": type_,
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/X",
            "userInteraction": ui,
            "baseScore": score,
        },
    }


def test_primary_beats_earlier_secondary(payload):
    cve_of(payload)["metrics"]["cvssMetricV31"] = [
        _entry("sec", "Secondary", 1.0, "NONE"),
        _entry("prim", "Primary", 7.0, "REQUIRED"),
    ]
    report = run(payload)
    assert report["score"] == 7.0
    assert report["score_source"] == "prim"
    assert report["decision"] == "review"


def test_first_entry_when_no_primary(payload):
    cve_of(payload)["metrics"]["cvssMetricV31"] = [
        _entry("a", "Secondary", 6.5, "REQUIRED"),
        _entry("b", "Secondary", 1.0, "NONE"),
    ]
    report = run(payload)
    assert report["score_source"] == "a"
    assert report["decision"] == "review"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p["vulnerabilities"].append(copy.deepcopy(p["vulnerabilities"][0])),
        lambda p: p.update(vulnerabilities=None),
        lambda p: cve_of(p).update(id="CVE-2099-99999"),
        lambda p: cve_of(p).update(vulnStatus=""),
        lambda p: cve_of(p).update(metrics=None),
        lambda p: cve_of(p)["metrics"].update(cvssMetricV31=None),
        lambda p: cve_of(p)["metrics"].update(cvssMetricV31=["x"]),
        lambda p: entry_of(p).update(cvssData=None),
        lambda p: entry_of(p)["cvssData"].update(version="3.0"),
        lambda p: entry_of(p)["cvssData"].update(vectorString=""),
        lambda p: cve_of(p).update(descriptions=[{"lang": "en"}]),
    ],
)
def test_contract_violations_raise(payload, mutate):
    mutate(payload)
    with pytest.raises(ValueError):
        extract_record(payload, CVE)


@pytest.mark.parametrize("bad", [None, [], "x"])
def test_non_dict_payload_raises(bad):
    with pytest.raises(ValueError):
        extract_record(bad, CVE)


def test_does_not_mutate_payload(payload):
    snapshot = copy.deepcopy(payload)
    run(payload)
    assert payload == snapshot


@pytest.mark.parametrize("bad", [0, 16, True, "11", None])
def test_invalid_variant_raises(payload, bad):
    with pytest.raises(ValueError):
        build_report(extract_record(payload, CVE), CVE, bad)
