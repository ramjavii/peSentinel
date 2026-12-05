"""Build the static GitHub Pages demo site.

Creates the harmless demo samples, scans them offline with the full
pipeline, and writes:

    site/index.html              project landing page
    site/reports/<sample>.html   one visual report per sample
    site/reports/all.html        batch report with the summary donut
    site/reports/<sample>.json   machine-readable reports

Usage:  python scripts/build_site.py [--out site]
"""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
from html import escape
from pathlib import Path

from pesentinel.cli import build_kernel_and_signals
from pesentinel.core.html_report import _CSS, _LOGO, render_html
from pesentinel.core.pipeline import Pipeline
from pesentinel.core.verdict import AggregatedVerdict
from pesentinel.demo.samples import build_demo_samples

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "data" / "policy.yaml"
ASSETS = ROOT / "docs" / "assets"
REPO_URL = "https://github.com/ramjavii/peSentinel"

_COLORS = {"benign": "#22c55e", "suspicious": "#f59e0b", "malicious": "#ef4444"}

_SITE_CSS = """
.hero-big{padding:56px 0 30px;text-align:center}
.hero-big h1{font-size:46px;margin:14px 0 8px;letter-spacing:-.5px;
background:linear-gradient(135deg,#e2e8f0,#38bdf8 60%,#818cf8);-webkit-background-clip:text;
background-clip:text;color:transparent}
.hero-big p{color:#94a3b8;font-size:18px;max-width:720px;margin:0 auto 22px}
.btn{display:inline-block;background:linear-gradient(135deg,#38bdf8,#6366f1);color:#0b1020;
border-radius:10px;padding:11px 20px;font-weight:700;text-decoration:none;margin:4px}
.btn.ghost{background:#18223b;color:#e2e8f0;border:1px solid #26314d}
.shot{width:100%;border-radius:14px;border:1px solid #26314d;box-shadow:0 20px 60px #0008}
.feat{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:14px}
.feat .card h3{margin:0 0 6px;font-size:16px}.feat .card p{margin:0;color:#94a3b8;font-size:14px}
.samples{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:14px}
.sample-card{display:block;text-decoration:none;color:#e2e8f0}
.sample-card:hover{border-color:#38bdf8}
h2.section{font-size:24px;margin:46px 0 16px;text-transform:none;letter-spacing:0;color:#e2e8f0}
pre{background:#0f1730;border:1px solid #26314d;border-radius:12px;padding:16px;overflow:auto}
.chapters td:first-child{white-space:nowrap;color:#38bdf8;font-weight:600}
"""

_FEATURES = [
    ("Hash reputation", "SHA-256 lookup in MalwareBazaar or VirusTotal."),
    (
        "PE heuristics",
        "Section entropy, packer detection, risky Win32 imports, imphash.",
    ),
    ("YARA signatures", "Family rules plus behaviour rules with severities."),
    (
        "Strings &amp; IOCs",
        "URLs, IPs, Run keys, ransom notes and suspicious command lines.",
    ),
    (
        "Windows security model",
        "UAC execution level and ASLR/DEP hardening from the manifest.",
    ),
    ("MITRE ATT&amp;CK", "Every finding mapped to the technique it suggests."),
    (
        "Protection core (Ch.14)",
        "Access matrix, capabilities, domains, stack inspection, RBAC.",
    ),
    (
        "Security core (Ch.15)",
        "Policy, audit log, OTP auth, egress firewall, Tripwire, TCSEC C2.",
    ),
]

_CHAPTERS = [
    (
        "Ch.14 §14.10",
        "Protection domains, access matrix, capability lists and RBAC; every signal runs in its own least-privilege domain",
    ),
    (
        "Ch.14 §14.9",
        "Stack inspection (doPrivileged) and declarative @requires_capability",
    ),
    (
        "Ch.14 Ex 14.7-14.10",
        "Runtime revocation, orphaned objects, unforgeable capabilities",
    ),
    (
        "Ch.15 §5.4",
        "Challenge-response and two-factor one-time-password authentication",
    ),
    ("Ch.15 §6.1", "policy.yaml is the living security policy"),
    (
        "Ch.15 §6.3",
        "Signature + anomaly detection and Bayes base-rate analysis on every alarm",
    ),
    ("Ch.15 §6.4-6.5", "Tripwire integrity baseline and append-only audit log"),
    ("Ch.15 §7-8", "Egress firewall allowlist and TCSEC C2 self-classification"),
]


def _scan_all(work: Path) -> list[tuple[str, AggregatedVerdict]]:
    kernel, signals, pol = build_kernel_and_signals(POLICY, offline=True)
    pipeline = Pipeline(kernel, signals, pol)
    out = []
    for p in build_demo_samples(work):
        v = pipeline.run(p)
        v.sample_path = p.name
        out.append((p.name, v))
    return out


def _sample_cards(results: list[tuple[str, AggregatedVerdict]]) -> str:
    cards = []
    for name, v in results:
        verdict = v.final_verdict.value
        color = _COLORS.get(verdict, "#64748b")
        cards.append(
            f'<a class="card sample-card" href="reports/{escape(name)}.html">'
            f'<div class="mono"><b>{escape(name)}</b></div>'
            f'<div style="color:{color};font-weight:800;font-size:22px;margin:6px 0">'
            f"{verdict.upper()}</div>"
            f'<div class="muted small">threat score {v.confidence * 100:.0f}% · '
            f"{len(v.techniques)} ATT&amp;CK techniques</div></a>"
        )
    return "".join(cards)


def _landing(results: list[tuple[str, AggregatedVerdict]], has_shots: bool) -> str:
    feats = "".join(
        f'<div class="card"><h3>{t}</h3><p>{d}</p></div>' for t, d in _FEATURES
    )
    chapters = "".join(f"<tr><td>{a}</td><td>{b}</td></tr>" for a, b in _CHAPTERS)
    shot = (
        '<img class="shot" src="assets/report.png" alt="peSentinel HTML report">'
        if has_shots
        else ""
    )
    term = (
        '<h2 class="section">In the terminal</h2>'
        '<img class="shot" src="assets/terminal-scan.png" alt="peSentinel CLI output">'
        if has_shots
        else ""
    )
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>peSentinel · Windows-PE malware analyzer</title>
<meta name="description" content="Static Windows-PE malware analyzer built on an OS protection and security core.">
<style>{_CSS}{_SITE_CSS}</style></head><body><div class="wrap">
<div class="hero-big">{_LOGO.replace('width="38" height="38"', 'width="72" height="72"')}
<h1>peSentinel</h1>
<p>A Windows-PE malware analyzer whose detection engine runs on a miniature
operating-system protection and security core. Hash reputation, PE heuristics,
YARA, IOC extraction and MITRE ATT&amp;CK mapping, in one command.</p>
<a class="btn" href="reports/all.html">See a live report</a>
<a class="btn ghost" href="{REPO_URL}">View on GitHub</a></div>
{shot}
<h2 class="section">Try the demo reports</h2>
<p class="muted">These four samples are synthetic, harmless executables generated by
<code>pesentinel demo</code>. Each one is a valid PE whose only code is a single
<code>ret</code>, built to exercise a different set of detections.</p>
<div class="samples">{_sample_cards(results)}</div>
<h2 class="section">What it checks</h2><div class="feat">{feats}</div>
{term}
<h2 class="section">Get started</h2>
<pre class="mono">pip install -e .
pesentinel demo --out demo_samples                       # harmless test files
pesentinel batch --folder demo_samples --offline --html report.html
pesentinel serve --offline                               # web dashboard on :8000
docker run --rm -p 8000:8000 $(docker build -q .)        # or with Docker</pre>
<h2 class="section">Operating-systems concepts inside</h2>
<div class="card"><table class="chapters">{chapters}</table></div>
<footer>peSentinel · MIT licensed · static analysis only, samples are never executed ·
<a href="{REPO_URL}">source</a></footer></div></body></html>"""


def build(out: Path) -> None:
    if out.exists():
        shutil.rmtree(out)
    (out / "reports").mkdir(parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        results = _scan_all(Path(tmp))
    _, _, pol = build_kernel_and_signals(POLICY, offline=True)
    for name, v in results:
        (out / "reports" / f"{name}.html").write_text(
            render_html([v], pol.scoring, title=f"peSentinel · {name}"),
            encoding="utf-8",
        )
        (out / "reports" / f"{name}.json").write_text(json.dumps(v.to_dict(), indent=2))
    (out / "reports" / "all.html").write_text(
        render_html([v for _, v in results], pol.scoring, title="peSentinel · demo"),
        encoding="utf-8",
    )
    has_shots = (ASSETS / "report.png").is_file()
    if has_shots:
        shutil.copytree(ASSETS, out / "assets")
    (out / "index.html").write_text(_landing(results, has_shots), encoding="utf-8")
    (out / ".nojekyll").write_text("")
    print(f"site written to {out}/ ({len(results)} sample reports)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=ROOT / "site")
    build(ap.parse_args().out)
