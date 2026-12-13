import copy
import math

import pytest

from labs.lab04 import analysis
from labs.lab04.tests.factories import (
    CVE_ID,
    DESCRIPTION,
    MISSING,
    SOURCE,
    VECTOR,
    make_cvss_data,
    make_metric,
    make_payload,
)

VARIANT = 13
RULE = {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"}


def decide(payload, cve_id=CVE_ID, variant=VARIANT):
    record = analysis.extract_record(payload, cve_id)
    return analysis.build_report(record, cve_id, variant)


@pytest.mark.parametrize(
    ("score", "integrity", "expected"),
    [
        (5.9, "LOW", "other"),
        (6.0, "LOW", "review"),
        (6.1, "LOW", "review"),
        (6, "LOW", "review"),
        (0.0, "LOW", "other"),
        (10.0, "LOW", "review"),
        (9.8, "HIGH", "other"),
        (9.8, "NONE", "other"),
        (5.9, "HIGH", "other"),
    ],
    ids=[
        "below-threshold",
        "at-threshold",
        "above-threshold",
        "integer-threshold",
        "min-score",
        "max-score",
        "high-score-integrity-high",
        "high-score-integrity-none",
        "below-threshold-integrity-high",
    ],
)
def test_decision_for_score_and_integrity(score, integrity, expected):
    report = decide(make_payload(make_metric(score, integrity)))

    assert report["decision"] == expected
    assert report["score"] == score
    assert report["observed"] == integrity


def test_review_report_contains_every_field():
    report = decide(make_payload(make_metric(6.0, "LOW")))

    assert report == {
        "cve_id": CVE_ID,
        "variant": 13,
        "description": DESCRIPTION,
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 6.0,
        "score_source": SOURCE,
        "vector": VECTOR,
        "rule": RULE,
        "observed": "LOW",
        "decision": "review",
    }


def test_sample_payload_is_other_for_variant_13(sample_payload):
    report = decide(sample_payload)

    assert report == {
        "cve_id": "CVE-2099-10001",
        "variant": 13,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": RULE,
        "observed": "HIGH",
        "decision": "other",
    }


@pytest.mark.parametrize(
    ("variant", "expected"),
    [(number, "review") for number in range(1, 8)]
    + [(number, "other") for number in range(8, 16)],
)
def test_sample_payload_decision_for_every_variant(sample_payload, variant, expected):
    assert decide(sample_payload, variant=variant)["decision"] == expected


def test_empty_search_result_is_not_found():
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}

    assert analysis.extract_record(payload, CVE_ID) is None
    assert decide(payload) == {
        "cve_id": CVE_ID,
        "variant": 13,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": RULE,
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_record_ignores_matching_high_score():
    report = decide(make_payload(make_metric(9.8, "LOW"), vuln_status="Rejected"))

    assert report == {
        "cve_id": CVE_ID,
        "variant": 13,
        "description": DESCRIPTION,
        "vuln_status": "Rejected",
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": RULE,
        "observed": None,
        "decision": "rejected",
    }


def test_rejected_record_does_not_analyze_broken_metrics():
    payload = make_payload(vuln_status="Rejected", metrics_block=None)

    assert decide(payload)["decision"] == "rejected"


def test_missing_status_is_insufficient_data_without_scores():
    report = decide(make_payload(make_metric(9.8, "LOW"), vuln_status=MISSING))

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == DESCRIPTION
    assert report["score"] is None
    assert report["observed"] is None


@pytest.mark.parametrize(
    "metrics_block",
    [MISSING, {}, {"cvssMetricV31": []}, {"cvssMetricV2": [{"baseSeverity": "HIGH"}]}],
    ids=["no-metrics", "no-cvss-v31", "empty-cvss-v31", "only-other-version"],
)
def test_absent_cvss_v31_is_insufficient_data(metrics_block):
    report = decide(make_payload(metrics_block=metrics_block))

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None
    assert report["score_source"] is None
    assert report["observed"] is None


def test_missing_variant_field_is_insufficient_data_with_score():
    report = decide(make_payload(make_metric(9.1, MISSING)))

    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.1
    assert report["score_source"] == SOURCE
    assert report["cvss_version"] == "3.1"
    assert report["observed"] is None


@pytest.mark.parametrize(
    "integrity",
    [None, "MEDIUM", "low", "", 1, ["LOW"]],
    ids=["null", "unknown", "lowercase", "empty", "number", "list"],
)
def test_invalid_variant_field_raises_in_build_report(integrity):
    record = analysis.extract_record(make_payload(make_metric(7.0, integrity)), CVE_ID)

    with pytest.raises(ValueError, match="integrityImpact"):
        analysis.build_report(record, CVE_ID, VARIANT)


def test_other_variant_ignores_invalid_integrity_field():
    payload = make_payload(make_metric(9.8, "MEDIUM", scope="CHANGED"))

    assert decide(payload, variant=8)["decision"] == "review"


@pytest.mark.parametrize(
    "score",
    ["9.8", True, False, None, math.nan, math.inf, -math.inf, -0.1, 10.1, 11, MISSING],
    ids=[
        "string",
        "true",
        "false",
        "null",
        "nan",
        "inf",
        "minus-inf",
        "below-zero",
        "above-ten",
        "integer-above-ten",
        "missing",
    ],
)
def test_invalid_base_score_raises(score):
    with pytest.raises(ValueError, match="baseScore"):
        decide(make_payload(make_metric(score, "LOW")))


def test_first_primary_has_priority_over_earlier_secondary():
    payload = make_payload(
        make_metric(9.0, "LOW", metric_type="Secondary", source="vendor@example.test"),
        make_metric(5.0, "LOW", metric_type="Primary", source="nvd@nist.gov"),
        make_metric(8.0, "LOW", metric_type="Primary", source="second@example.test"),
    )

    report = decide(payload)

    assert report["score"] == 5.0
    assert report["score_source"] == "nvd@nist.gov"
    assert report["decision"] == "other"


def test_first_metric_is_used_without_primary():
    payload = make_payload(
        make_metric(7.0, "LOW", metric_type="Secondary", source="first@example.test"),
        make_metric(4.0, "HIGH", metric_type="Secondary", source="second@example.test"),
        make_metric(9.0, "LOW", metric_type=MISSING, source="third@example.test"),
    )

    report = decide(payload)

    assert report["score"] == 7.0
    assert report["score_source"] == "first@example.test"
    assert report["decision"] == "review"


def test_score_and_field_come_from_the_same_metric():
    payload = make_payload(
        make_metric(9.0, "HIGH", metric_type="Primary", source="nvd@nist.gov"),
        make_metric(9.0, "LOW", metric_type="Secondary", source="vendor@example.test"),
    )

    report = decide(payload)

    assert report["observed"] == "HIGH"
    assert report["decision"] == "other"


def test_optional_metric_fields_may_be_absent():
    payload = make_payload(
        make_metric(6.5, "LOW", source=MISSING, version=MISSING, vectorString=MISSING)
    )

    report = decide(payload)

    assert report["score_source"] is None
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["decision"] == "review"


@pytest.mark.parametrize(
    "metric",
    [
        make_metric(cvss_data=MISSING),
        make_metric(cvss_data=None),
        make_metric(cvss_data=[make_cvss_data()]),
        make_metric(version="3.0"),
        make_metric(version=3.1),
        make_metric(version=""),
        make_metric(vectorString=""),
        make_metric(vectorString=None),
        make_metric(source=""),
        make_metric(source=None),
    ],
    ids=[
        "no-cvss-data",
        "null-cvss-data",
        "list-cvss-data",
        "version-3.0",
        "version-number",
        "version-empty",
        "vector-empty",
        "vector-null",
        "source-empty",
        "source-null",
    ],
)
def test_invalid_selected_metric_raises(metric):
    with pytest.raises(ValueError):
        decide(make_payload(metric))


@pytest.mark.parametrize(
    "metrics_block",
    [
        None,
        [],
        {"cvssMetricV31": None},
        {"cvssMetricV31": {}},
        {"cvssMetricV31": ["Primary"]},
        {"cvssMetricV31": [make_metric(), 5]},
    ],
    ids=[
        "null-metrics",
        "list-metrics",
        "null-cvss-v31",
        "dict-cvss-v31",
        "string-element",
        "non-dict-second-element",
    ],
)
def test_invalid_metrics_structure_raises(metrics_block):
    with pytest.raises(ValueError):
        decide(make_payload(metrics_block=metrics_block))


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        "vulnerabilities",
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": {}},
        {"vulnerabilities": [{}]},
        {"vulnerabilities": [{"cve": None}]},
        {"vulnerabilities": ["CVE-2099-10001"]},
        {"vulnerabilities": [{"cve": {"id": CVE_ID}}, {"cve": {"id": CVE_ID}}]},
        make_payload(make_metric(), cve_id="CVE-2099-10002"),
        make_payload(make_metric(), cve_id="cve-2099-10001"),
        make_payload(make_metric(), cve_id=MISSING),
    ],
    ids=[
        "null",
        "list",
        "string",
        "no-vulnerabilities",
        "null-vulnerabilities",
        "dict-vulnerabilities",
        "no-cve",
        "null-cve",
        "string-element",
        "two-elements",
        "other-id",
        "lowercase-id",
        "no-id",
    ],
)
def test_invalid_response_structure_raises(payload):
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE_ID)


@pytest.mark.parametrize(
    "vuln_status",
    ["", "   ", None, 5],
    ids=["empty", "spaces", "null", "number"],
)
def test_invalid_status_raises(vuln_status):
    with pytest.raises(ValueError, match="vulnStatus"):
        decide(make_payload(make_metric(), vuln_status=vuln_status))


def test_first_non_empty_english_description_is_selected():
    descriptions = [
        {"lang": "es", "value": "Vulnerabilidad sintética."},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "First English description."},
        {"lang": "en", "value": "Second English description."},
    ]

    report = decide(make_payload(make_metric(), descriptions=descriptions))

    assert report["description"] == "First English description."


@pytest.mark.parametrize(
    "descriptions",
    [MISSING, [], [{"lang": "es", "value": "Solo en español."}]],
    ids=["absent", "empty", "no-english"],
)
def test_description_is_null_without_english_text(descriptions):
    report = decide(make_payload(make_metric(), descriptions=descriptions))

    assert report["description"] is None
    assert report["decision"] == "review"


@pytest.mark.parametrize(
    "descriptions",
    [
        None,
        "text",
        ["text"],
        [{"lang": "en"}],
        [{"lang": "en", "value": 5}],
        [{"value": "No language."}],
    ],
    ids=["null", "string", "string-element", "no-value", "number-value", "no-lang"],
)
def test_invalid_descriptions_raise(descriptions):
    with pytest.raises(ValueError, match="descriptions"):
        decide(make_payload(make_metric(), descriptions=descriptions))


def test_analysis_does_not_modify_payload(sample_payload):
    original = copy.deepcopy(sample_payload)

    decide(sample_payload)

    assert sample_payload == original


@pytest.mark.parametrize("variant", [0, 16, -1, True, "13", 13.0, None])
def test_build_report_rejects_unknown_variant(variant):
    with pytest.raises(ValueError):
        analysis.build_report(None, CVE_ID, variant)


def test_build_report_rejects_record_of_other_cve():
    record = analysis.extract_record(make_payload(make_metric()), CVE_ID)

    with pytest.raises(ValueError):
        analysis.build_report(record, "CVE-2099-10002", VARIANT)
