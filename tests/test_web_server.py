from __future__ import annotations

import json
import threading
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

from pesentinel.web.server import create_server

_POLICY = Path(__file__).resolve().parents[1] / "data" / "policy.yaml"


@pytest.fixture
def base_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    monkeypatch.chdir(tmp_path)
    httpd = create_server("127.0.0.1", 0, _POLICY, offline=True)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def _get(url: str) -> tuple[int, str]:
    with urllib.request.urlopen(url) as resp:  # noqa: S310
        return resp.status, resp.read().decode()


def test_landing_and_health(base_url: str) -> None:
    status, body = _get(base_url + "/")
    assert status == 200 and "Drop a Windows executable" in body
    status, body = _get(base_url + "/api/health")
    assert json.loads(body)["status"] == "ok"


def test_demo_scan_redirects_to_report(base_url: str) -> None:
    status, body = _get(base_url + "/demo/injector_dropper.exe")
    assert status == 200
    assert "MALICIOUS" in body


def test_api_scan_raw_upload(base_url: str) -> None:
    req = urllib.request.Request(
        base_url + "/api/scan",
        data=b"plain text, not a PE",
        headers={"Content-Type": "application/octet-stream", "X-Filename": "t.txt"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:  # noqa: S310
        data = json.loads(resp.read())
    assert data["sample_path"] == "t.txt"
    assert data["final_verdict"] == "benign"
    status, _ = _get(base_url + data["report_url"])
    assert status == 200


def test_multipart_upload(base_url: str) -> None:
    boundary = "XyZ"
    body = (
        (
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
            f'filename="m.bin"\r\nContent-Type: application/octet-stream\r\n\r\n'
        ).encode()
        + b"hello"
        + f"\r\n--{boundary}--\r\n".encode()
    )
    req = urllib.request.Request(
        base_url + "/api/scan",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:  # noqa: S310
        assert json.loads(resp.read())["sample_path"] == "m.bin"


def test_unknown_report_404(base_url: str) -> None:
    with pytest.raises(urllib.error.HTTPError) as exc:
        _get(base_url + "/report/nope")
    assert exc.value.code == 404
