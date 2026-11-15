from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def make_response(status=200):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return response


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("value", ["", "   "])
def test_blank_key_means_no_key(monkeypatch, value):
    monkeypatch.setenv("NVD_API_KEY", value)
    assert "apiKey" not in api_client.build_headers()


def test_headers_with_fake_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-key  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-key",
    }


def test_fetch_uses_expected_request(monkeypatch):
    data = {"totalResults": 0, "vulnerabilities": []}
    response = make_response()
    response.json.return_value = data
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    assert api_client.fetch_response("CVE-2099-10001") == data
    fake_get.assert_called_once_with(
        URL,
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_sends_api_key_in_header(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-key")
    response = make_response()
    response.json.return_value = {}
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    api_client.fetch_response("CVE-2099-10001")
    kwargs = fake_get.call_args.kwargs
    assert kwargs["headers"]["apiKey"] == "fake-key"
    assert "fake-key" not in str(kwargs["params"])


@pytest.mark.parametrize(
    "exc",
    [
        requests.exceptions.ConnectTimeout("secret"),
        requests.exceptions.ReadTimeout("secret"),
        requests.exceptions.ConnectionError("secret"),
        requests.exceptions.RequestException("secret"),
    ],
)
def test_network_errors_become_fetch_error(monkeypatch, exc):
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=exc))
    with pytest.raises(api_client.FetchError) as info:
        api_client.fetch_response("CVE-2099-10001")
    assert "secret" not in str(info.value)


def test_http_error_reports_status_only(monkeypatch):
    response = make_response(500)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "secret body", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.FetchError, match="500") as info:
        api_client.fetch_response("CVE-2099-10001")
    assert "secret" not in str(info.value)


def test_unexpected_status_without_exception(monkeypatch):
    response = make_response(302)
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.FetchError, match="302"):
        api_client.fetch_response("CVE-2099-10001")


def test_invalid_json(monkeypatch):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.FetchError, match="JSON"):
        api_client.fetch_response("CVE-2099-10001")
