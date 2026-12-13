import copy
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client
from labs.lab04 import main as cli

REPO_ROOT = Path(__file__).resolve().parents[3]
CVE_ID = "CVE-2099-10001"
FAKE_KEY = "00000000-test-key-not-real"

EXPECTED_SAMPLE_REPORT = {
    "cve_id": "CVE-2099-10001",
    "variant": 13,
    "description": "Synthetic vulnerability for offline API testing.",
    "vuln_status": "Analyzed",
    "cvss_version": "3.1",
    "score": 9.8,
    "score_source": "nvd@nist.gov",
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "rule": {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    "observed": "HIGH",
    "decision": "other",
}


@pytest.fixture
def no_fetch(monkeypatch):
    calls = []

    def forbidden_fetch(cve_id):
        calls.append(cve_id)
        raise AssertionError("локальний режим не повинен звертатися до мережі")

    monkeypatch.setattr(cli.api_client, "fetch_response", forbidden_fetch)
    return calls


def run_cli(capsys, *argv):
    code = cli.main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def write_json(path, payload):
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


def test_local_sample_prints_single_report(capsys, sample_path, no_fetch):
    code, out, err = run_cli(capsys, "--cve", CVE_ID, "--input", str(sample_path))

    assert code == 0
    assert json.loads(out) == EXPECTED_SAMPLE_REPORT
    assert err == ""
    assert no_fetch == []


def test_local_sample_for_variant_1_is_review(
    monkeypatch, capsys, sample_path, no_fetch
):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", 1)

    code, out, _ = run_cli(capsys, "--cve", CVE_ID, "--input", str(sample_path))

    report = json.loads(out)
    assert code == 0
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "attackVector",
        "expected": "NETWORK",
    }
    assert report["observed"] == "NETWORK"
    assert report["decision"] == "review"


@pytest.mark.parametrize(
    ("score", "expected"),
    [(5.9, "other"), (6.0, "review"), (6.1, "review")],
    ids=["below", "at", "above"],
)
def test_local_threshold_copy_of_sample(
    tmp_path, capsys, sample_payload, no_fetch, score, expected
):
    payload = copy.deepcopy(sample_payload)
    cvss_data = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]
    cvss_data["integrityImpact"] = "LOW"
    cvss_data["baseScore"] = score
    path = write_json(tmp_path / "threshold.json", payload)

    code, out, _ = run_cli(capsys, "--cve", CVE_ID, "--input", str(path))

    assert code == 0
    assert json.loads(out)["decision"] == expected


def test_output_keeps_non_ascii_text(tmp_path, capsys, sample_payload, no_fetch):
    payload = copy.deepcopy(sample_payload)
    payload["vulnerabilities"][0]["cve"]["descriptions"][0]["value"] = "Опис запису"
    path = write_json(tmp_path / "unicode.json", payload)

    code, out, _ = run_cli(capsys, "--cve", CVE_ID, "--input", str(path))

    assert code == 0
    assert '"description": "Опис запису"' in out


def test_local_empty_result_is_not_found(tmp_path, capsys, no_fetch):
    path = write_json(
        tmp_path / "empty.json",
        {"startIndex": 0, "totalResults": 0, "vulnerabilities": []},
    )

    code, out, err = run_cli(capsys, "--cve", "CVE-2021-1234567", "--input", str(path))

    report = json.loads(out)
    assert code == 0
    assert report["cve_id"] == "CVE-2021-1234567"
    assert report["decision"] == "not_found"
    assert report["score"] is None
    assert err == ""


def test_invalid_json_file_fails(tmp_path, capsys, no_fetch):
    path = tmp_path / "broken.json"
    path.write_text('{"vulnerabilities": [', encoding="utf-8")

    code, out, err = run_cli(capsys, "--cve", CVE_ID, "--input", str(path))

    assert code == 1
    assert out == ""
    assert "некоректний JSON" in err
    assert "Traceback" not in err


def test_missing_file_fails(tmp_path, capsys, no_fetch):
    path = tmp_path / "missing.json"

    code, out, err = run_cli(capsys, "--cve", CVE_ID, "--input", str(path))

    assert code == 1
    assert out == ""
    assert "файл не знайдено" in err


def test_directory_instead_of_file_fails(tmp_path, capsys, no_fetch):
    code, out, err = run_cli(capsys, "--cve", CVE_ID, "--input", str(tmp_path))

    assert code == 1
    assert out == ""
    assert "директорією" in err


def test_non_utf8_file_fails(tmp_path, capsys, no_fetch):
    path = tmp_path / "cp1251.json"
    path.write_bytes('{"опис": 1}'.encode("cp1251"))

    code, out, err = run_cli(capsys, "--cve", CVE_ID, "--input", str(path))

    assert code == 1
    assert out == ""
    assert "UTF-8" in err


def test_structure_error_fails(capsys, sample_path, no_fetch):
    code, out, err = run_cli(
        capsys, "--cve", "CVE-2099-10002", "--input", str(sample_path)
    )

    assert code == 1
    assert out == ""
    assert "не збігається" in err


def test_invalid_variant_field_fails(tmp_path, capsys, sample_payload, no_fetch):
    payload = copy.deepcopy(sample_payload)
    payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"][
        "integrityImpact"
    ] = None
    path = write_json(tmp_path / "null-field.json", payload)

    code, out, err = run_cli(capsys, "--cve", CVE_ID, "--input", str(path))

    assert code == 1
    assert out == ""
    assert "integrityImpact" in err


def test_network_mode_uses_client(monkeypatch, capsys, sample_payload):
    fake_fetch = Mock(return_value=sample_payload)
    monkeypatch.setattr(cli.api_client, "fetch_response", fake_fetch)

    code, out, err = run_cli(capsys, "--cve", CVE_ID)

    assert code == 0
    assert json.loads(out) == EXPECTED_SAMPLE_REPORT
    assert err == ""
    fake_fetch.assert_called_once_with(CVE_ID)


def test_network_mode_through_real_client(monkeypatch, capsys, sample_payload):
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = sample_payload
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    code, out, _ = run_cli(capsys, "--cve", CVE_ID)

    assert code == 0
    assert json.loads(out)["decision"] == "other"
    assert fake_get.call_args.kwargs["params"] == {"cveId": CVE_ID}
    assert fake_get.call_args.kwargs["timeout"] == (3.05, 10)


@pytest.mark.parametrize(
    ("error", "fragment"),
    [
        (requests.exceptions.ConnectTimeout("pool details"), "таймауту"),
        (requests.exceptions.ReadTimeout("pool details"), "таймауту"),
        (requests.exceptions.SSLError("pool details"), "TLS"),
        (requests.exceptions.ConnectionError("pool details"), "з'єднатися"),
        (api_client.UnexpectedStatusError(301), "301"),
        (requests.exceptions.JSONDecodeError("Invalid JSON", "{", 1), "JSON"),
        (requests.exceptions.TooManyRedirects("pool details"), "TooManyRedirects"),
    ],
    ids=[
        "connect-timeout",
        "read-timeout",
        "tls",
        "connection",
        "redirect",
        "invalid-json",
        "other-request-error",
    ],
)
def test_network_errors_fail_with_message(monkeypatch, capsys, error, fragment):
    monkeypatch.setattr(cli.api_client, "fetch_response", Mock(side_effect=error))

    code, out, err = run_cli(capsys, "--cve", CVE_ID)

    assert code == 1
    assert out == ""
    assert fragment in err
    assert "pool details" not in err
    assert "Traceback" not in err


@pytest.mark.parametrize("status_code", [404, 429, 500])
def test_http_error_reports_only_status(monkeypatch, capsys, status_code):
    monkeypatch.setenv("NVD_API_KEY", FAKE_KEY)
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.text = f"error body {FAKE_KEY}"
    response.raise_for_status.side_effect = requests.HTTPError(
        f"{status_code} Error for url with {FAKE_KEY}", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    code, out, err = run_cli(capsys, "--cve", CVE_ID)

    assert code == 1
    assert out == ""
    assert f"HTTP-помилку {status_code}" in err
    assert FAKE_KEY not in err
    assert "error body" not in err


def test_connection_error_does_not_leak_key(monkeypatch, capsys):
    monkeypatch.setenv("NVD_API_KEY", FAKE_KEY)
    error = requests.exceptions.ConnectionError(f"headers={{'apiKey': '{FAKE_KEY}'}}")
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=error))

    code, _, err = run_cli(capsys, "--cve", CVE_ID)

    assert code == 1
    assert FAKE_KEY not in err
    assert "apiKey" not in err


@pytest.mark.parametrize(
    "cve_id",
    [
        "cve-2021-44228",
        "CVE-2021-123",
        "CVE-21-44228",
        "CVE-2021-4422a",
        " CVE-2021-44228",
        "CVE-2021-44228 ",
        "CVE-2021-44228\n",
        "CVE-٢٠٢١-44228",
        "",
    ],
    ids=[
        "lowercase",
        "short-number",
        "short-year",
        "letter",
        "leading-space",
        "trailing-space",
        "newline",
        "arabic-digits",
        "empty",
    ],
)
def test_invalid_cve_argument_exits_with_2(capsys, sample_path, no_fetch, cve_id):
    with pytest.raises(SystemExit) as caught:
        cli.main(["--cve", cve_id, "--input", str(sample_path)])

    assert caught.value.code == 2
    assert "--cve" in capsys.readouterr().err


def test_missing_cve_argument_exits_with_2(capsys, no_fetch):
    with pytest.raises(SystemExit) as caught:
        cli.main([])

    assert caught.value.code == 2
    assert "--cve" in capsys.readouterr().err


@pytest.mark.parametrize("variant", [0, 16, -1, True, False, "13", 13.0, None])
def test_invalid_variant_number_exits_with_2(
    monkeypatch, capsys, sample_path, no_fetch, variant
):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", variant)

    code, out, err = run_cli(capsys, "--cve", CVE_ID, "--input", str(sample_path))

    assert code == 2
    assert out == ""
    assert "номер варіанта" in err


def test_module_entry_point_returns_exit_code(sample_path, tmp_path):
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    command = [sys.executable, "-m", "labs.lab04.main", "--cve", CVE_ID, "--input"]

    ok = subprocess.run(
        [*command, str(sample_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    failed = subprocess.run(
        [*command, str(broken)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )

    assert ok.returncode == 0
    assert json.loads(ok.stdout) == EXPECTED_SAMPLE_REPORT
    assert failed.returncode == 1
    assert failed.stdout == ""
    assert "некоректний JSON" in failed.stderr
