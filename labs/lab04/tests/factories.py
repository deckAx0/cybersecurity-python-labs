from typing import Any

CVE_ID = "CVE-2099-10001"
DESCRIPTION = "Synthetic test record."
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"
SOURCE = "nvd@nist.gov"

MISSING: Any = object()
DEFAULT: Any = object()


def _drop_missing(values: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value is not MISSING}


def make_cvss_data(
    score: Any = 7.5, integrity: Any = "LOW", **fields: Any
) -> dict[str, Any]:
    data = {
        "version": "3.1",
        "vectorString": VECTOR,
        "attackVector": "NETWORK",
        "attackComplexity": "LOW",
        "privilegesRequired": "NONE",
        "userInteraction": "NONE",
        "scope": "UNCHANGED",
        "confidentialityImpact": "NONE",
        "integrityImpact": integrity,
        "availabilityImpact": "NONE",
        "baseScore": score,
        "baseSeverity": "HIGH",
    }
    data.update(fields)
    return _drop_missing(data)


def make_metric(
    score: Any = 7.5,
    integrity: Any = "LOW",
    *,
    metric_type: Any = "Primary",
    source: Any = SOURCE,
    cvss_data: Any = DEFAULT,
    **fields: Any,
) -> dict[str, Any]:
    if cvss_data is DEFAULT:
        cvss_data = make_cvss_data(score, integrity, **fields)
    return _drop_missing({"source": source, "type": metric_type, "cvssData": cvss_data})


def make_payload(
    *metrics: dict[str, Any],
    cve_id: Any = CVE_ID,
    vuln_status: Any = "Analyzed",
    descriptions: Any = DEFAULT,
    metrics_block: Any = DEFAULT,
) -> dict[str, Any]:
    if descriptions is DEFAULT:
        descriptions = [{"lang": "en", "value": DESCRIPTION}]
    if metrics_block is DEFAULT:
        metrics_block = {"cvssMetricV31": list(metrics)}
    cve = _drop_missing(
        {
            "id": cve_id,
            "sourceIdentifier": "training@example.invalid",
            "vulnStatus": vuln_status,
            "descriptions": descriptions,
            "metrics": metrics_block,
            "references": [],
        }
    )
    return {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "format": "NVD_CVE",
        "version": "2.0",
        "vulnerabilities": [{"cve": cve}],
    }
