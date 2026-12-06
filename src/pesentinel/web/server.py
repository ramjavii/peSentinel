"""peSentinel web dashboard.

A small, dependency-free web UI built on the standard library's
``http.server``: upload a file (or pick a demo sample), get the same
visual report the ``--html`` flag produces. Uploaded samples are
written to a private temporary directory, scanned statically (never
executed) and deleted right after the scan.
"""

from __future__ import annotations

import email.parser
import email.policy
import json
import secrets
import tempfile
import threading
from collections import OrderedDict
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from pesentinel.core.html_report import _CSS, _LOGO, render_html
from pesentinel.core.pipeline import Pipeline
from pesentinel.core.verdict import AggregatedVerdict
from pesentinel.demo.pe_builder import build_pe
from pesentinel.demo.samples import DEMO_SAMPLES

MAX_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_STORED_REPORTS = 50

_COLORS = {
    "benign": "#22c55e",
    "suspicious": "#f59e0b",
    "malicious": "#ef4444",
    "unknown": "#64748b",
}

_PAGE_CSS = """
.drop{display:block;border:2px dashed #334166;border-radius:16px;padding:42px 20px;text-align:center;
background:#0f1730;transition:.15s;cursor:pointer}
.drop.over{border-color:#38bdf8;background:#10203a}
.drop h3{margin:6px 0 4px;font-size:20px}
.btn{display:inline-block;background:linear-gradient(135deg,#38bdf8,#6366f1);color:#0b1020;
border:0;border-radius:10px;padding:10px 18px;font-weight:700;cursor:pointer;text-decoration:none}
.btn.ghost{background:#18223b;color:#e2e8f0;border:1px solid #26314d;font-weight:600}
.demo-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:12px}
.demo-card{background:#18223b;border:1px solid #26314d;border-radius:12px;padding:14px;color:#e2e8f0;
text-decoration:none;display:block}.demo-card:hover{border-color:#38bdf8}
.feat{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:12px}
.feat div{background:#18223b;border:1px solid #26314d;border-radius:12px;padding:12px 14px;font-size:13.5px}
.feat b{display:block;margin-bottom:2px}
.toolbar{display:flex;gap:10px;margin-bottom:18px;flex-wrap:wrap}
"""

_DEMO_BLURBS = {
    "hello_console.exe": "A plain console program. Should come out clean.",
    "packed_loader.exe": "UPX-style packed stub with high-entropy sections.",
    "injector_dropper.exe": "Process-injection imports, C2 URL, Run-key persistence.",
    "ransom_marker.exe": "Shadow-copy deletion, encoded PowerShell, ransom text.",
}


class ScanService:
    """Owns the protection kernel and the in-memory report store."""

    def __init__(self, policy_path: Path, offline: bool) -> None:
        from pesentinel.cli import build_kernel_and_signals

        self._kernel, signals, self.policy = build_kernel_and_signals(
            policy_path, offline
        )
        self._pipeline = Pipeline(self._kernel, signals, self.policy)
        self._lock = threading.Lock()
        self.reports: OrderedDict[str, AggregatedVerdict] = OrderedDict()
        self._tmp = Path(tempfile.mkdtemp(prefix="pesentinel-"))

    def scan_bytes(self, filename: str, data: bytes) -> str:
        safe_name = Path(filename or "upload.bin").name[:120] or "upload.bin"
        work = self._tmp / secrets.token_hex(8)
        work.mkdir()
        path = work / safe_name
        try:
            path.write_bytes(data)
            with self._lock:  # the kernel's active-domain stack is shared
                verdict = self._pipeline.run(path)
        finally:
            path.unlink(missing_ok=True)
            work.rmdir()
        verdict.sample_path = safe_name
        report_id = secrets.token_urlsafe(9)
        self.reports[report_id] = verdict
        while len(self.reports) > MAX_STORED_REPORTS:
            self.reports.popitem(last=False)
        return report_id


def _landing_page(service: ScanService) -> str:
    demos = "".join(
        f'<a class="demo-card" href="/demo/{escape(name)}"><b class="mono">'
        f"{escape(name)}</b><div class='muted small' style='margin-top:4px'>"
        f"{escape(_DEMO_BLURBS.get(name, ''))}</div></a>"
        for name in DEMO_SAMPLES
    )
    recent_rows = "".join(
        f"<tr><td><a class='row-link mono' href='/report/{escape(rid)}'>"
        f"{escape(v.sample_path)}</a></td><td><span class='badge' style='color:"
        f"{_COLORS.get(v.final_verdict.value)}'>{escape(v.final_verdict.value.upper())}"
        f"</span></td><td class='mono'>{v.confidence:.2f}</td>"
        f"<td class='muted small'>{escape(v.scanned_at)}</td></tr>"
        for rid, v in reversed(service.reports.items())
    )
    recent = (
        f"<table><tr><th>File</th><th>Verdict</th><th>Conf.</th><th>When</th></tr>"
        f"{recent_rows}</table>"
        if recent_rows
        else '<p class="muted small">Nothing scanned yet.</p>'
    )
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>peSentinel dashboard</title><style>{_CSS}{_PAGE_CSS}</style></head>
<body><div class="wrap">
<header class="top">{_LOGO}<div><h1>peSentinel</h1>
<div class="sub">Windows-PE malware analyzer · OS protection &amp; security core</div></div></header>
<div class="card">
  <form id="f" action="/scan" method="post" enctype="multipart/form-data">
    <label class="drop" id="drop">
      <div>{_LOGO.replace('width="38" height="38"', 'width="56" height="56"')}</div>
      <h3>Drop a Windows executable here</h3>
      <div class="muted small">or click to choose a file · max {MAX_UPLOAD_BYTES // 1024 // 1024} MB
        · analysed statically, never executed, deleted after the scan</div>
      <input id="file" type="file" name="file" hidden required>
    </label>
  </form>
</div>
<div class="card" style="margin-top:16px"><h2>Try a harmless demo sample</h2>
  <div class="demo-grid">{demos}</div></div>
<div class="grid g2" style="margin-top:16px">
  <div class="card"><h2>Recent scans</h2>{recent}</div>
  <div class="card"><h2>What runs on every file</h2><div class="feat">
    <div><b>Hash reputation</b>MalwareBazaar / VirusTotal lookup</div>
    <div><b>PE heuristics</b>Section entropy, packers, risky imports</div>
    <div><b>YARA</b>Family and behaviour signatures</div>
    <div><b>Strings / IOCs</b>URLs, IPs, Run keys, commands</div>
    <div><b>Windows model</b>UAC level and hardening flags</div>
    <div><b>MITRE ATT&amp;CK</b>Evidence mapped to techniques</div>
  </div></div>
</div>
<footer>Each signal runs inside its own least-privilege protection domain ·
<a href="/api/health">API health</a></footer>
</div>
<script>
const d=document.getElementById('drop'),i=document.getElementById('file'),f=document.getElementById('f');
i.addEventListener('change',()=>{{if(i.files.length)f.submit()}});
['dragenter','dragover'].forEach(e=>d.addEventListener(e,ev=>{{ev.preventDefault();d.classList.add('over')}}));
['dragleave','drop'].forEach(e=>d.addEventListener(e,ev=>{{ev.preventDefault();d.classList.remove('over')}}));
d.addEventListener('drop',ev=>{{i.files=ev.dataTransfer.files;if(i.files.length)f.submit()}});
</script></body></html>"""


def _toolbar(report_id: str) -> str:
    return (
        '<div class="toolbar"><a class="btn" href="/">&#8592; Scan another file</a>'
        f'<a class="btn ghost" href="/api/report/{escape(report_id)}.json">'
        "Download JSON</a></div>"
    )


def _parse_upload(content_type: str, body: bytes) -> tuple[str, bytes]:
    """Return (filename, bytes) from a multipart/form-data body."""
    msg = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
        f"Content-Type: {content_type}\r\n\r\n".encode() + body
    )
    if not msg.is_multipart():
        raise ValueError("expected multipart/form-data")
    for part in msg.iter_parts():
        if part.get_param("name", header="content-disposition") == "file":
            payload = part.get_payload(decode=True)
            if not isinstance(payload, bytes):
                break
            return part.get_filename() or "upload.bin", payload
    raise ValueError("no file field in upload")


def make_handler(service: ScanService) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "peSentinel"

        def log_message(self, fmt: str, *args: Any) -> None:  # quieter logs
            pass

        def _send(
            self,
            status: int,
            body: str | bytes,
            ctype: str = "text/html; charset=utf-8",
        ) -> None:
            data = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; "
                "script-src 'unsafe-inline'; img-src data:; form-action 'self'",
            )
            self.end_headers()
            self.wfile.write(data)

        def _redirect(self, location: str) -> None:
            self.send_response(HTTPStatus.SEE_OTHER)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _error(self, status: int, message: str) -> None:
            if self.path.startswith("/api/"):
                self._send(status, json.dumps({"error": message}), "application/json")
            else:
                self._send(
                    status,
                    f"<!DOCTYPE html><style>{_CSS}</style><div class='wrap'>"
                    f"<div class='card'><h2>Error {status}</h2><p>{escape(message)}</p>"
                    "<a class='row-link' href='/'>&#8592; back</a></div></div>",
                )

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send(HTTPStatus.OK, _landing_page(service))
            elif path == "/api/health":
                self._send(
                    HTTPStatus.OK,
                    json.dumps({"status": "ok", "reports": len(service.reports)}),
                    "application/json",
                )
            elif path.startswith("/demo/"):
                name = path.removeprefix("/demo/")
                factory = DEMO_SAMPLES.get(name)
                if factory is None:
                    self._error(HTTPStatus.NOT_FOUND, "unknown demo sample")
                    return
                rid = service.scan_bytes(name, build_pe(factory()))
                self._redirect(f"/report/{rid}")
            elif path.startswith("/api/report/") and path.endswith(".json"):
                rid = path.removeprefix("/api/report/").removesuffix(".json")
                v = service.reports.get(rid)
                if v is None:
                    self._error(HTTPStatus.NOT_FOUND, "report not found")
                    return
                self._send(
                    HTTPStatus.OK, json.dumps(v.to_dict(), indent=2), "application/json"
                )
            elif path.startswith("/report/"):
                rid = path.removeprefix("/report/")
                v = service.reports.get(rid)
                if v is None:
                    self._error(
                        HTTPStatus.NOT_FOUND, "report not found (it may have expired)"
                    )
                    return
                page = render_html(
                    [v],
                    service.policy.scoring,
                    title=f"peSentinel · {v.sample_path}",
                    extra_head=f"<style>{_PAGE_CSS}</style>",
                    extra_top=_toolbar(rid),
                )
                self._send(HTTPStatus.OK, page)
            else:
                self._error(HTTPStatus.NOT_FOUND, "not found")

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path not in ("/scan", "/api/scan"):
                self._error(HTTPStatus.NOT_FOUND, "not found")
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                self._error(HTTPStatus.BAD_REQUEST, "empty upload")
                return
            if length > MAX_UPLOAD_BYTES + 4096:
                self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "file too large")
                return
            body = self.rfile.read(length)
            ctype = self.headers.get("Content-Type", "")
            try:
                if ctype.startswith("multipart/form-data"):
                    filename, data = _parse_upload(ctype, body)
                else:
                    filename = self.headers.get("X-Filename", "upload.bin")
                    data = body
                rid = service.scan_bytes(filename, data)
            except ValueError as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            except Exception as exc:  # never leak a traceback to the client
                self._error(HTTPStatus.INTERNAL_SERVER_ERROR, f"scan failed: {exc}")
                return
            if path == "/api/scan":
                payload = service.reports[rid].to_dict()
                payload["report_id"] = rid
                payload["report_url"] = f"/report/{rid}"
                self._send(
                    HTTPStatus.OK, json.dumps(payload, indent=2), "application/json"
                )
            else:
                self._redirect(f"/report/{rid}")

    return Handler


def create_server(
    host: str, port: int, policy_path: Path, offline: bool = False
) -> ThreadingHTTPServer:
    service = ScanService(policy_path, offline)
    return ThreadingHTTPServer((host, port), make_handler(service))


def run_server(host: str, port: int, policy_path: Path, offline: bool = False) -> None:
    from rich.console import Console

    httpd = create_server(host, port, policy_path, offline)
    Console().print(
        f"[bold cyan]peSentinel dashboard[/bold cyan] running on "
        f"[link]http://{host}:{port}[/link]  (Ctrl+C to stop)"
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
