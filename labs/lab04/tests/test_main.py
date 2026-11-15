import json

import pytest

from labs.lab04 import main as cli

CVE = "CVE-2099-10001"
SAMPLE_ARGS = ["--cve", CVE, "--input"]


@pytest.fixture(autouse=True)
def variant_11(monkeypatch):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", 11)


@pytest.fixture
def no_network(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("мережевий виклик у локальному режимі")

    monkeypatch.setattr(cli.api_client, "fetch_response", boom)


def write(tmp_path, payload):
    path = tmp_path / "resp.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def test_local_run_prints_report(tmp_path, payload, capsys, no_network):
    assert cli.main([*SAMPLE_ARGS, write(tmp_path, payload)]) == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert captured.err == ""
    assert report["variant"] == 11
    assert report["decision"] == "other"
    assert report["observed"] == "NONE"


def test_review_for_variant_11(tmp_path, payload, capsys, no_network):
    data = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    data["cvssData"]["userInteraction"] = "REQUIRED"
    assert cli.main([*SAMPLE_ARGS, write(tmp_path, payload)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


def test_not_found_exit_zero(tmp_path, capsys, no_network):
    path = write(tmp_path, {"vulnerabilities": []})
    assert cli.main([*SAMPLE_ARGS, path]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_missing_file(tmp_path, capsys, no_network):
    assert cli.main([*SAMPLE_ARGS, str(tmp_path / "none.json")]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "Помилка" in captured.err


def test_invalid_json_file(tmp_path, capsys, no_network):
    path = tmp_path / "bad.json"
    path.write_text("{bad", encoding="utf-8")
    assert cli.main([*SAMPLE_ARGS, str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "JSON" in captured.err
    assert "Traceback" not in captured.err


def test_data_validation_error(tmp_path, payload, capsys, no_network):
    payload["vulnerabilities"][0]["cve"]["id"] = "CVE-2099-99999"
    assert cli.main([*SAMPLE_ARGS, write(tmp_path, payload)]) == 1
    assert "перевірки" in capsys.readouterr().err


@pytest.mark.parametrize("cve", ["cve-2099-10001", "CVE-2099-123", "CVE-99-1234", "x"])
def test_invalid_cve_exits_2(cve):
    with pytest.raises(SystemExit) as info:
        cli.main(["--cve", cve])
    assert info.value.code == 2


def test_cve_is_required():
    with pytest.raises(SystemExit) as info:
        cli.main([])
    assert info.value.code == 2


@pytest.mark.parametrize("bad", [0, 16, True, "11"])
def test_invalid_variant_returns_2(monkeypatch, tmp_path, payload, capsys, bad):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", bad)
    assert cli.main([*SAMPLE_ARGS, write(tmp_path, payload)]) == 2
    assert capsys.readouterr().out == ""


def test_network_mode_uses_fetch(monkeypatch, payload, capsys):
    calls = []

    def fake_fetch(cve_id):
        calls.append(cve_id)
        return payload

    monkeypatch.setattr(cli.api_client, "fetch_response", fake_fetch)
    assert cli.main(["--cve", CVE]) == 0
    assert calls == [CVE]
    assert json.loads(capsys.readouterr().out)["decision"] == "other"


def test_fetch_error_exit_1(monkeypatch, capsys):
    def fail(cve_id):
        raise cli.api_client.FetchError("NVD повернув HTTP-помилку, статус: 500.")

    monkeypatch.setattr(cli.api_client, "fetch_response", fail)
    assert cli.main(["--cve", CVE]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "500" in captured.err
