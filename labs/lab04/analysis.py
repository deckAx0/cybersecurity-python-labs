import copy
import math
import reprlib
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

REJECTED_STATUS = "Rejected"
PRIMARY_TYPE = "Primary"
DESCRIPTION_LANG = "en"
CVSS_VERSION = "3.1"
MIN_SCORE = 0.0
MAX_SCORE = 10.0

NOT_FOUND = "not_found"
REJECTED = "rejected"
INSUFFICIENT_DATA = "insufficient_data"
REVIEW = "review"
OTHER = "other"

ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}


class NvdDataError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    threshold: float
    field: str
    expected: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "threshold": self.threshold,
            "field": self.field,
            "expected": self.expected,
        }


VARIANT_RULES: dict[int, Rule] = {
    1: Rule(7.0, "attackVector", "NETWORK"),
    2: Rule(8.0, "attackComplexity", "LOW"),
    3: Rule(7.0, "privilegesRequired", "NONE"),
    4: Rule(8.0, "userInteraction", "NONE"),
    5: Rule(7.0, "confidentialityImpact", "HIGH"),
    6: Rule(7.0, "integrityImpact", "HIGH"),
    7: Rule(7.0, "availabilityImpact", "HIGH"),
    8: Rule(9.0, "scope", "CHANGED"),
    9: Rule(5.0, "attackVector", "LOCAL"),
    10: Rule(6.0, "privilegesRequired", "LOW"),
    11: Rule(6.0, "userInteraction", "REQUIRED"),
    12: Rule(6.0, "confidentialityImpact", "LOW"),
    13: Rule(6.0, "integrityImpact", "LOW"),
    14: Rule(6.0, "availabilityImpact", "LOW"),
    15: Rule(8.0, "attackComplexity", "HIGH"),
}


@dataclass(frozen=True)
class CvssScore:
    score: int | float
    source: str | None
    version: str | None
    vector: str | None
    data: Mapping[str, Any]


@dataclass(frozen=True)
class CveRecord:
    cve_id: str
    vuln_status: str | None
    description: str | None
    cvss: CvssScore | None


def _show(value: Any) -> str:
    return reprlib.repr(value)


def _require_dict(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise NvdDataError(f"{where} має бути об'єктом, отримано {_show(value)}")
    return value


def _require_list(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise NvdDataError(f"{where} має бути списком, отримано {_show(value)}")
    return value


def _optional_text(container: Mapping[str, Any], key: str, where: str) -> str | None:
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise NvdDataError(
            f"{where}.{key} має бути непорожнім рядком, отримано {_show(value)}"
        )
    return value


def _english_description(cve: Mapping[str, Any]) -> str | None:
    if "descriptions" not in cve:
        return None
    descriptions = _require_list(cve["descriptions"], "cve.descriptions")
    chosen = None
    for index, entry in enumerate(descriptions):
        where = f"cve.descriptions[{index}]"
        entry = _require_dict(entry, where)
        lang, value = entry.get("lang"), entry.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise NvdDataError(f"{where} має містити рядкові поля lang і value")
        if chosen is None and lang == DESCRIPTION_LANG and value.strip():
            chosen = value
    return chosen


def _parse_score(data: Mapping[str, Any], where: str) -> int | float:
    if "baseScore" not in data:
        raise NvdDataError(f"{where}.baseScore відсутнє")
    score = data["baseScore"]
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise NvdDataError(
            f"{where}.baseScore має бути числом, отримано {_show(score)}"
        )
    if isinstance(score, float) and not math.isfinite(score):
        raise NvdDataError(f"{where}.baseScore має бути скінченним, отримано {score}")
    if not MIN_SCORE <= score <= MAX_SCORE:
        raise NvdDataError(
            f"{where}.baseScore має бути від {MIN_SCORE:g} до {MAX_SCORE:g}, "
            f"отримано {score}"
        )
    return score


def _parse_metric(entry: Mapping[str, Any], where: str) -> CvssScore:
    if "cvssData" not in entry:
        raise NvdDataError(f"{where}.cvssData відсутнє")
    data = _require_dict(entry["cvssData"], f"{where}.cvssData")
    score = _parse_score(data, f"{where}.cvssData")
    version = _optional_text(data, "version", f"{where}.cvssData")
    if version is not None and version != CVSS_VERSION:
        raise NvdDataError(
            f"{where}.cvssData.version має дорівнювати {CVSS_VERSION!r}, "
            f"отримано {_show(version)}"
        )
    return CvssScore(
        score=score,
        source=_optional_text(entry, "source", where),
        version=version,
        vector=_optional_text(data, "vectorString", f"{where}.cvssData"),
        data=MappingProxyType(copy.deepcopy(data)),
    )


def _select_cvss(cve: Mapping[str, Any]) -> CvssScore | None:
    if "metrics" not in cve:
        return None
    metrics = _require_dict(cve["metrics"], "cve.metrics")
    if "cvssMetricV31" not in metrics:
        return None
    where = "cve.metrics.cvssMetricV31"
    entries = _require_list(metrics["cvssMetricV31"], where)
    if not entries:
        return None
    for index, entry in enumerate(entries):
        _require_dict(entry, f"{where}[{index}]")
    index = next(
        (i for i, entry in enumerate(entries) if entry.get("type") == PRIMARY_TYPE),
        0,
    )
    return _parse_metric(entries[index], f"{where}[{index}]")


def extract_record(payload: Any, cve_id: str) -> CveRecord | None:
    """Перевірити відповідь NVD і повернути CveRecord або None, якщо запису немає.

    CveRecord: cve_id, vuln_status (str | None), description (перший непорожній
    англійський опис або None) і cvss. cvss — CvssScore вибраної оцінки v3.1
    (score, source, version, vector, data — незмінна копія cvssData) або None,
    якщо оцінки немає або статус Rejected чи відсутній.
    """
    payload = _require_dict(payload, "відповідь")
    if "vulnerabilities" not in payload:
        raise NvdDataError("у відповіді відсутнє поле vulnerabilities")
    vulnerabilities = _require_list(payload["vulnerabilities"], "vulnerabilities")
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise NvdDataError(
            f"vulnerabilities має містити не більше одного елемента, "
            f"отримано {len(vulnerabilities)}"
        )
    item = _require_dict(vulnerabilities[0], "vulnerabilities[0]")
    cve = _require_dict(item.get("cve"), "vulnerabilities[0].cve")
    record_id = cve.get("id")
    if not isinstance(record_id, str) or record_id != cve_id:
        raise NvdDataError(
            f"cve.id {_show(record_id)} не збігається із запитаним {cve_id}"
        )
    status = _optional_text(cve, "vulnStatus", "cve")
    description = _english_description(cve)
    if status is None or status == REJECTED_STATUS:
        cvss = None
    else:
        cvss = _select_cvss(cve)
    return CveRecord(
        cve_id=record_id,
        vuln_status=status,
        description=description,
        cvss=cvss,
    )


def rule_for_variant(variant: Any) -> Rule:
    """Правило відбору для номера варіанта 1–15."""
    rule = VARIANT_RULES.get(variant) if type(variant) is int else None
    if rule is None:
        raise ValueError(f"невідомий номер варіанта {variant!r}")
    return rule


def _observed_value(data: Mapping[str, Any], field: str) -> str | None:
    if field not in data:
        return None
    value = data[field]
    allowed = ALLOWED_VALUES[field]
    if not isinstance(value, str) or value not in allowed:
        raise NvdDataError(
            f"cvssData.{field} має бути одним із {sorted(allowed)}, "
            f"отримано {_show(value)}"
        )
    return value


def build_report(record: CveRecord | None, cve_id: str, variant: int) -> dict[str, Any]:
    """Застосувати правило варіанта до запису й повернути словник звіту."""
    rule = rule_for_variant(variant)
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule.as_dict(),
        "observed": None,
        "decision": NOT_FOUND,
    }
    if record is None:
        return report
    if record.cve_id != cve_id:
        raise NvdDataError(f"запис {record.cve_id} не відповідає запиту {cve_id}")
    report["description"] = record.description
    report["vuln_status"] = record.vuln_status
    if record.vuln_status == REJECTED_STATUS:
        report["decision"] = REJECTED
        return report
    if record.vuln_status is None or record.cvss is None:
        report["decision"] = INSUFFICIENT_DATA
        return report
    cvss = record.cvss
    report["cvss_version"] = cvss.version
    report["score"] = cvss.score
    report["score_source"] = cvss.source
    report["vector"] = cvss.vector
    observed = _observed_value(cvss.data, rule.field)
    if observed is None:
        report["decision"] = INSUFFICIENT_DATA
        return report
    report["observed"] = observed
    if cvss.score >= rule.threshold and observed == rule.expected:
        report["decision"] = REVIEW
    else:
        report["decision"] = OTHER
    return report
