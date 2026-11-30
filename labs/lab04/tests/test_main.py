import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client
from labs.lab04 import main as cli
from labs.lab04.tests.conftest import CVE_ID, SAMPLE_PATH


def run(capsys, *argv):
    code = cli.main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.fixture
def no_network(monkeypatch):
    def fail(cve_id):
        raise AssertionError("мережевий запит у локальному режимі")

    monkeypatch.setattr(api_client, "fetch_response", fail)


# --- локальний режим ---


def test_local_run_builds_report(capsys, no_network):
    code, out, err = run(capsys, "--cve", CVE_ID, "--input", str(SAMPLE_PATH))
    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["variant"] == 6
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "integrityImpact",
        "expected": "HIGH",
    }
    assert report["observed"] == "HIGH"
    assert report["decision"] == "review"


def test_stdout_is_single_json_with_unicode(capsys, tmp_path, sample_payload):
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["descriptions"][0]["value"] = "Тестова вразливість"
    path = tmp_path / "resp.json"
    path.write_text(json.dumps(sample_payload), encoding="utf-8")
    code, out, _ = run(capsys, "--cve", CVE_ID, "--input", str(path))
    assert code == 0
    assert "Тестова вразливість" in out
    assert json.loads(out)["description"] == "Тестова вразливість"


def test_local_not_found_exit_zero(capsys, tmp_path):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    code, out, err = run(capsys, "--cve", CVE_ID, "--input", str(path))
    assert code == 0 and err == ""
    assert json.loads(out)["decision"] == "not_found"


def test_missing_file(capsys, tmp_path):
    code, out, err = run(capsys, "--cve", CVE_ID, "--input", str(tmp_path / "no.json"))
    assert code == 1
    assert out == ""
    assert "файл" in err and "Traceback" not in err


def test_invalid_json_file(capsys, tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    code, out, err = run(capsys, "--cve", CVE_ID, "--input", str(path))
    assert code == 1 and out == ""
    assert "JSON" in err


def test_invalid_utf8_file(capsys, tmp_path):
    path = tmp_path / "bin.json"
    path.write_bytes(b"\xff\xfe\x00")
    code, out, err = run(capsys, "--cve", CVE_ID, "--input", str(path))
    assert code == 1 and out == ""
    assert "UTF-8" in err


def test_directory_as_input(capsys, tmp_path):
    code, out, err = run(capsys, "--cve", CVE_ID, "--input", str(tmp_path))
    assert code == 1 and out == "" and err


def test_cve_mismatch_in_file(capsys):
    code, out, err = run(capsys, "--cve", "CVE-2099-99999", "--input", str(SAMPLE_PATH))
    assert code == 1 and out == ""
    assert "Помилка перевірки даних" in err


def test_structure_error_in_file(capsys, tmp_path):
    path = tmp_path / "wrong.json"
    path.write_text('{"vulnerabilities": "x"}', encoding="utf-8")
    code, out, err = run(capsys, "--cve", CVE_ID, "--input", str(path))
    assert code == 1 and out == ""
    assert "vulnerabilities" in err


# --- аргументи та варіант ---


@pytest.mark.parametrize(
    "cve",
    [
        "cve-2099-10001",
        "CVE-2099-123",
        "CVE-99-10001",
        "CVE-2099-10001\n",
        " CVE-2099-10001",
        "CVE-2099-10001x",
        "CVE-٢٠٩٩-10001",
    ],
)
def test_invalid_cve_exits_2(capsys, cve):
    with pytest.raises(SystemExit) as info:
        cli.main(["--cve", cve])
    assert info.value.code == 2
    assert capsys.readouterr().out == ""


def test_missing_cve_exits_2(capsys):
    with pytest.raises(SystemExit) as info:
        cli.main([])
    assert info.value.code == 2


def test_long_cve_number_is_valid(capsys, tmp_path):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    code, out, _ = run(capsys, "--cve", "CVE-2099-1234567", "--input", str(path))
    assert code == 0
    assert json.loads(out)["cve_id"] == "CVE-2099-1234567"


@pytest.mark.parametrize("variant", [0, 16, -3, True, 6.0, "6", None])
def test_bad_variant_returns_2(monkeypatch, capsys, variant):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", variant)
    code, out, err = run(capsys, "--cve", CVE_ID, "--input", str(SAMPLE_PATH))
    assert code == 2
    assert out == "" and err


def test_other_variant_changes_rule(monkeypatch, capsys):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", 8)
    code, out, _ = run(capsys, "--cve", CVE_ID, "--input", str(SAMPLE_PATH))
    assert code == 0
    report = json.loads(out)
    assert report["variant"] == 8
    assert report["decision"] == "other"


def test_main_reads_sys_argv(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv", ["main", "--cve", CVE_ID, "--input", str(SAMPLE_PATH)]
    )
    assert cli.main() == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


# --- мережевий режим (підміна функції клієнта) ---


def test_network_mode_calls_client(monkeypatch, capsys, sample_payload):
    fake = Mock(return_value=sample_payload)
    monkeypatch.setattr(api_client, "fetch_response", fake)
    code, out, err = run(capsys, "--cve", CVE_ID)
    assert code == 0 and err == ""
    fake.assert_called_once_with(CVE_ID)
    assert json.loads(out)["decision"] == "review"


def test_network_not_found_exit_zero(monkeypatch, capsys):
    monkeypatch.setattr(
        api_client, "fetch_response", Mock(return_value={"vulnerabilities": []})
    )
    code, out, _ = run(capsys, "--cve", CVE_ID)
    assert code == 0
    assert json.loads(out)["decision"] == "not_found"


def make_http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError("secret apiKey=SECRET", response=response)


@pytest.mark.parametrize(
    "error, expected_text",
    [
        (requests.exceptions.ConnectTimeout("apiKey=SECRET"), "час очікування"),
        (requests.exceptions.ReadTimeout("apiKey=SECRET"), "час очікування"),
        (requests.exceptions.ConnectionError("apiKey=SECRET"), "з'єднатися"),
        (make_http_error(404), "404"),
        (make_http_error(503), "503"),
        (api_client.UnexpectedStatusError(302), "302"),
        (requests.exceptions.JSONDecodeError("apiKey=SECRET", "{", 1), "JSON"),
        (requests.exceptions.RequestException("apiKey=SECRET"), "запит"),
    ],
)
def test_client_errors_exit_1_without_leaks(monkeypatch, capsys, error, expected_text):
    monkeypatch.setattr(api_client, "fetch_response", Mock(side_effect=error))
    code, out, err = run(capsys, "--cve", CVE_ID)
    assert code == 1
    assert out == ""
    assert expected_text in err
    assert "SECRET" not in err
    assert "Traceback" not in err


def test_http_404_is_not_not_found(monkeypatch, capsys):
    monkeypatch.setattr(
        api_client, "fetch_response", Mock(side_effect=make_http_error(404))
    )
    code, out, err = run(capsys, "--cve", CVE_ID)
    assert code == 1
    assert "not_found" not in out and "404" in err


def test_unexpected_programming_error_is_not_hidden(monkeypatch, capsys):
    monkeypatch.setattr(api_client, "fetch_response", Mock(side_effect=KeyError("x")))
    with pytest.raises(KeyError):
        cli.main(["--cve", CVE_ID])


def test_end_to_end_with_mocked_requests(monkeypatch, capsys, sample_payload):
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = sample_payload
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")
    code, out, err = run(capsys, "--cve", CVE_ID)
    assert code == 0
    assert "fake-key-123" not in out + err
    assert fake_get.call_args.kwargs["params"] == {"cveId": CVE_ID}
