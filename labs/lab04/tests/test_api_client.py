from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ID = "CVE-2099-10001"
FAKE_KEY = "00000000-test-key-not-real"


def make_response(status_code=200, payload=None):
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload
    return response


def install_get(monkeypatch, response=None, error=None):
    fake_get = Mock(return_value=response, side_effect=error)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    return fake_get


def test_build_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("value", ["", "   ", "\t\n"], ids=["empty", "spaces", "tab"])
def test_build_headers_ignores_blank_key(monkeypatch, value):
    monkeypatch.setenv("NVD_API_KEY", value)

    assert api_client.build_headers() == {"Accept": "application/json"}


def test_build_headers_with_key_strips_spaces(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", f"  {FAKE_KEY}  ")

    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": FAKE_KEY,
    }


def test_build_headers_reads_key_on_every_call(monkeypatch):
    assert "apiKey" not in api_client.build_headers()

    monkeypatch.setenv("NVD_API_KEY", FAKE_KEY)

    assert api_client.build_headers()["apiKey"] == FAKE_KEY


def test_fetch_uses_expected_request(monkeypatch):
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = make_response(200, payload)
    fake_get = install_get(monkeypatch, response)

    assert api_client.fetch_response(CVE_ID) == payload
    fake_get.assert_called_once_with(
        NVD_URL,
        params={"cveId": CVE_ID},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_sends_key_only_in_header(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", FAKE_KEY)
    fake_get = install_get(monkeypatch, make_response(200, {"vulnerabilities": []}))

    api_client.fetch_response(CVE_ID)

    args, kwargs = fake_get.call_args
    assert args == (NVD_URL,)
    assert kwargs["headers"] == {"Accept": "application/json", "apiKey": FAKE_KEY}
    assert kwargs["params"] == {"cveId": CVE_ID}
    assert FAKE_KEY not in args[0]


@pytest.mark.parametrize("status_code", [403, 404, 429, 500, 503])
def test_fetch_raises_http_error(monkeypatch, status_code):
    response = make_response(status_code)
    response.raise_for_status.side_effect = requests.HTTPError(
        f"{status_code} Error", response=response
    )
    install_get(monkeypatch, response)

    with pytest.raises(requests.HTTPError) as caught:
        api_client.fetch_response(CVE_ID)

    assert caught.value.response.status_code == status_code
    response.json.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [
        requests.exceptions.ConnectionError("connection refused"),
        requests.exceptions.ConnectTimeout("connect timeout"),
        requests.exceptions.ReadTimeout("read timeout"),
    ],
    ids=["connection-error", "connect-timeout", "read-timeout"],
)
def test_fetch_propagates_network_errors(monkeypatch, error):
    fake_get = install_get(monkeypatch, error=error)

    with pytest.raises(type(error)):
        api_client.fetch_response(CVE_ID)

    assert fake_get.call_args.kwargs["timeout"] == (3.05, 10)
    assert fake_get.call_args.kwargs["params"] == {"cveId": CVE_ID}


@pytest.mark.parametrize("status_code", [204, 301, 302, 307])
def test_fetch_rejects_non_200_success_status(monkeypatch, status_code):
    response = make_response(status_code)
    install_get(monkeypatch, response)

    with pytest.raises(api_client.UnexpectedStatusError) as caught:
        api_client.fetch_response(CVE_ID)

    assert caught.value.status_code == status_code
    response.json.assert_not_called()


def test_fetch_propagates_invalid_json(monkeypatch):
    response = make_response(200)
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    install_get(monkeypatch, response)

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE_ID)


def test_real_requests_are_blocked_by_fixture():
    with pytest.raises(AttributeError):
        requests.get(NVD_URL, params={"cveId": CVE_ID}, timeout=(3.05, 10))
