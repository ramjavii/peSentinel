"""Self-contained HTML reports with inline SVG charts.

No JavaScript libraries and no network requests: the output is one
HTML file that can be opened offline, attached to an email or served
by the dashboard. Every value that comes from a sample is escaped,
because strings inside malware are attacker-controlled.
"""

from __future__ import annotations

import math
from html import escape
from typing import Any

from pesentinel.core.verdict import AggregatedVerdict, SignalResult
from pesentinel.security.policy import ScoringConfig

_COLORS = {
    "benign": "#22c55e",
    "suspicious": "#f59e0b",
    "malicious": "#ef4444",
    "unknown": "#64748b",
}
_SIGNAL_LABEL = {
    "hash_reputation": "Hash reputation",
    "pe_heuristics": "PE heuristics",
    "windows_model": "Windows security model",
    "yara_signatures": "YARA signatures",
    "strings_ioc": "Strings / IOCs",
}
# Protection domain each signal runs in (data/policy.yaml, Ch.14 §3)
_SIGNAL_DOMAIN = {
    "hash_reputation": "hash_signal",
    "pe_heuristics": "heuristic_signal",
    "windows_model": "heuristic_signal",
    "yara_signatures": "yara_signal",
    "strings_ioc": "ioc_signal",
}
_WEIGHT_KEY = {
    "hash_reputation": "hash_reputation",
    "yara_signatures": "yara",
    "pe_heuristics": "heuristics",
    "strings_ioc": "iocs",
}
_VALUE = {"benign": 0.0, "unknown": 0.0, "suspicious": 0.5, "malicious": 1.0}

_CSS = """
:root{--bg:#0b1020;--panel:#121a2e;--panel2:#18223b;--text:#e2e8f0;--muted:#94a3b8;
--line:#26314d;--accent:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
a{color:var(--accent)}code,.mono{font-family:JetBrains Mono,ui-monospace,Menlo,Consolas,monospace;font-size:13px}
.wrap{max-width:1180px;margin:0 auto;padding:28px 22px 60px}
header.top{display:flex;align-items:center;gap:14px;margin-bottom:22px}
header.top h1{font-size:20px;margin:0;letter-spacing:.3px}
header.top .sub{color:var(--muted);font-size:13px}
.grid{display:grid;gap:16px}.g2{grid-template-columns:1fr 1fr}.g3{grid-template-columns:1.1fr 1fr 1fr}
@media(max-width:900px){.g2,.g3{grid-template-columns:1fr}}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px}
.card h2{font-size:13px;text-transform:uppercase;letter-spacing:1.2px;color:var(--muted);margin:0 0 12px}
.hero{display:flex;gap:24px;align-items:center;flex-wrap:wrap}
.badge{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:700;font-size:13px;letter-spacing:.6px}
.verdict-big{font-size:34px;font-weight:800;letter-spacing:1px;margin:2px 0}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.8px}
tr:last-child td{border-bottom:none}.kv td:first-child{color:var(--muted);width:120px;white-space:nowrap}
.pill{display:inline-block;background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:2px 8px;margin:2px 4px 2px 0;font-size:12.5px}
.pill.hot{border-color:#7f1d1d;background:#2a1215;color:#fca5a5}
.muted{color:var(--muted)}.small{font-size:12.5px}
.tech-id{font-weight:700;color:#fca5a5}.tactic{color:var(--accent);font-size:12.5px}
.note{border-left:3px solid var(--accent);padding:10px 14px;background:var(--panel2);border-radius:8px;color:var(--muted);font-size:13.5px}
.row-link{color:var(--text);text-decoration:none}.row-link:hover{color:var(--accent)}
.sample{margin-top:40px;padding-top:12px;border-top:1px dashed var(--line)}.sample:first-of-type{border-top:none;margin-top:0;padding-top:0}
footer{margin-top:36px;color:var(--muted);font-size:12.5px;text-align:center}
"""

_LOGO = (
    '<svg width="38" height="38" viewBox="0 0 64 64" aria-hidden="true">'
    '<defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">'
    '<stop offset="0" stop-color="#38bdf8"/><stop offset="1" stop-color="#6366f1"/>'
    "</linearGradient></defs>"
    '<path d="M32 4 56 13v17c0 15-10 26-24 30C18 56 8 45 8 30V13z" fill="url(#lg)"/>'
    '<path d="M20 31l8 8 16-17" stroke="#0b1020" stroke-width="6" fill="none" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def _badge(verdict: str) -> str:
    color = _COLORS.get(verdict, "#64748b")
    return (
        f'<span class="badge" style="background:{color}22;color:{color};'
        f'border:1px solid {color}66">{_e(verdict.upper())}</span>'
    )


# --------------------------------------------------------------------- charts


def gauge_svg(value: float, color: str, label: str = "threat score") -> str:
    """Semicircular gauge for a value in [0, 1]."""
    value = max(0.0, min(value, 1.0))
    r, cx, cy = 70, 90, 88
    angle = math.pi * (1 - value)
    x, y = cx + r * math.cos(angle), cy - r * math.sin(angle)
    large = 0
    track = f"M{cx - r},{cy} A{r},{r} 0 0 1 {cx + r},{cy}"
    arc = f"M{cx - r},{cy} A{r},{r} 0 {large} 1 {x:.1f},{y:.1f}"
    return (
        f'<svg viewBox="0 0 180 110" width="200" role="img" aria-label="{_e(label)}">'
        f'<path d="{track}" stroke="#26314d" stroke-width="14" fill="none" '
        'stroke-linecap="round"/>'
        f'<path d="{arc}" stroke="{color}" stroke-width="14" fill="none" '
        'stroke-linecap="round"/>'
        f'<text x="{cx}" y="{cy - 10}" text-anchor="middle" fill="#e2e8f0" '
        f'font-size="30" font-weight="800">{value * 100:.0f}%</text>'
        f'<text x="{cx}" y="{cy + 14}" text-anchor="middle" fill="#94a3b8" '
        f'font-size="11" letter-spacing="1.5">{_e(label.upper())}</text></svg>'
    )


def hbar_svg(rows: list[tuple[str, float, str, str]], max_value: float = 1.0) -> str:
    """Horizontal bars: (label, value, color, right-hand text)."""
    if not rows:
        return '<p class="muted small">No data.</p>'
    row_h, label_w, bar_w, w = 34, 180, 280, 640
    h = row_h * len(rows) + 6
    out = [f'<svg viewBox="0 0 {w} {h}" width="100%" role="img">']
    for i, (label, value, color, text) in enumerate(rows):
        y = i * row_h + 4
        frac = 0.0 if max_value <= 0 else max(0.0, min(value / max_value, 1.0))
        out.append(
            f'<text x="0" y="{y + 16}" fill="#cbd5e1" font-size="13">{_e(label)}</text>'
            f'<rect x="{label_w}" y="{y + 4}" width="{bar_w}" height="14" rx="7" '
            'fill="#1e2943"/>'
            f'<rect x="{label_w}" y="{y + 4}" width="{bar_w * frac:.1f}" height="14" '
            f'rx="7" fill="{color}"/>'
            f'<text x="{label_w + bar_w + 12}" y="{y + 16}" fill="#94a3b8" '
            f'font-size="12.5">{_e(text)}</text>'
        )
    out.append("</svg>")
    return "".join(out)


def entropy_svg(sections: list[dict[str, Any]], threshold: float = 7.0) -> str:
    """Vertical bar chart of section entropy with the packing threshold."""
    if not sections:
        return '<p class="muted small">Not a PE file, so there are no sections.</p>'
    w, h, top, bottom, left = 520, 230, 14, 40, 34
    plot_h = h - top - bottom
    n = len(sections)
    slot = (w - left - 10) / n
    bar = min(54.0, slot * 0.6)
    out = [f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="entropy">']
    for tick in (0, 2, 4, 6, 8):
        y = top + plot_h * (1 - tick / 8)
        out.append(
            f'<line x1="{left}" x2="{w - 6}" y1="{y:.1f}" y2="{y:.1f}" '
            'stroke="#26314d" stroke-width="1"/>'
            f'<text x="{left - 8}" y="{y + 4:.1f}" fill="#64748b" font-size="11" '
            f'text-anchor="end">{tick}</text>'
        )
    ty = top + plot_h * (1 - threshold / 8)
    out.append(
        f'<line x1="{left}" x2="{w - 6}" y1="{ty:.1f}" y2="{ty:.1f}" stroke="#ef4444" '
        'stroke-dasharray="5 4" stroke-width="1.5"/>'
        f'<text x="{w - 8}" y="{ty - 5:.1f}" fill="#f87171" font-size="11" '
        f'text-anchor="end">packed &#8805; {threshold:g}</text>'
    )
    for i, s in enumerate(sections):
        ent = float(s.get("entropy", 0.0))
        color = "#ef4444" if ent >= threshold else "#f59e0b" if ent >= 6 else "#38bdf8"
        bh = plot_h * ent / 8
        x = left + slot * i + (slot - bar) / 2
        out.append(
            f'<rect x="{x:.1f}" y="{top + plot_h - bh:.1f}" width="{bar:.1f}" '
            f'height="{bh:.1f}" rx="4" fill="{color}"><title>{_e(s.get("name"))}: '
            f"{ent:.2f}</title></rect>"
            f'<text x="{x + bar / 2:.1f}" y="{top + plot_h - bh - 5:.1f}" '
            f'fill="#cbd5e1" font-size="11" text-anchor="middle">{ent:.1f}</text>'
            f'<text x="{x + bar / 2:.1f}" y="{h - 18}" fill="#94a3b8" font-size="11.5" '
            f'text-anchor="middle">{_e(str(s.get("name", ""))[:8])}</text>'
        )
    out.append("</svg>")
    return "".join(out)


def histogram_svg(buckets: list[int]) -> str:
    """Byte-value distribution (16 buckets of 16 byte values each)."""
    if not buckets or not any(buckets):
        return '<p class="muted small">Empty file.</p>'
    w, h, bottom = 520, 150, 24
    peak = max(buckets)
    slot = w / len(buckets)
    out = [f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="bytes">']
    for i, c in enumerate(buckets):
        bh = (h - bottom - 6) * (math.log1p(c) / math.log1p(peak))
        out.append(
            f'<rect x="{i * slot + 2:.1f}" y="{h - bottom - bh:.1f}" '
            f'width="{slot - 4:.1f}" height="{bh:.1f}" rx="3" fill="#6366f1">'
            f"<title>0x{i * 16:02X}-0x{i * 16 + 15:02X}: {c} bytes</title></rect>"
        )
    for i in (0, 4, 8, 12):
        out.append(
            f'<text x="{i * slot + 2:.1f}" y="{h - 6}" fill="#64748b" '
            f'font-size="11">0x{i * 16:02X}</text>'
        )
    out.append("</svg>")
    return "".join(out)


def donut_svg(counts: dict[str, int]) -> str:
    total = sum(counts.values())
    if total == 0:
        return ""
    r, cx, cy, sw = 60, 80, 80, 22
    circ = 2 * math.pi * r
    offset = 0.0
    out = [
        '<svg viewBox="0 0 160 160" width="170" role="img" aria-label="verdicts">',
        f'<circle cx="{cx}" cy="{cy}" r="{r}" stroke="#1e2943" stroke-width="{sw}" '
        'fill="none"/>',
    ]
    for name in ("malicious", "suspicious", "benign", "unknown"):
        c = counts.get(name, 0)
        if not c:
            continue
        length = circ * c / total
        out.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r}" stroke="{_COLORS[name]}" '
            f'stroke-width="{sw}" fill="none" stroke-dasharray="{length:.2f} '
            f'{circ - length:.2f}" stroke-dashoffset="{-offset:.2f}" '
            f'transform="rotate(-90 {cx} {cy})"/>'
        )
        offset += length
    out.append(
        f'<text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#e2e8f0" '
        f'font-size="28" font-weight="800">{total}</text>'
        f'<text x="{cx}" y="{cy + 22}" text-anchor="middle" fill="#94a3b8" '
        'font-size="10" letter-spacing="1.5">FILES</text></svg>'
    )
    return "".join(out)


# -------------------------------------------------------------------- sections


def _signal_rows(results: list[SignalResult], scoring: ScoringConfig) -> str:
    rows = []
    for r in results:
        key = _WEIGHT_KEY.get(r.signal_name)
        weight = getattr(scoring, key, 0.0) if key else 0.0
        contrib = weight * _VALUE.get(r.verdict.value, 0.0) * r.confidence
        rows.append(
            "<tr>"
            f"<td><b>{_e(_SIGNAL_LABEL.get(r.signal_name, r.signal_name))}</b><br>"
            f'<span class="muted small mono">{_e(r.signal_name)} · domain '
            f"{_e(_SIGNAL_DOMAIN.get(r.signal_name, '?'))}</span></td>"
            f"<td>{_badge(r.verdict.value)}</td>"
            f"<td class='mono'>{r.confidence:.2f}</td>"
            f"<td class='mono'>{weight:.2f}</td>"
            f"<td class='mono'>{contrib:.3f}</td>"
            f"<td>{_e(r.reason)}</td></tr>"
        )
    return (
        "<table><tr><th>Signal</th><th>Verdict</th><th>Conf.</th><th>Weight</th>"
        f"<th>Score</th><th>Reason</th></tr>{''.join(rows)}</table>"
    )


def _contribution_chart(results: list[SignalResult], scoring: ScoringConfig) -> str:
    rows = []
    for r in results:
        key = _WEIGHT_KEY.get(r.signal_name)
        weight = getattr(scoring, key, 0.0) if key else 0.0
        contrib = weight * _VALUE.get(r.verdict.value, 0.0) * r.confidence
        rows.append(
            (
                _SIGNAL_LABEL.get(r.signal_name, r.signal_name),
                r.confidence,
                _COLORS.get(r.verdict.value, "#64748b"),
                f"{r.verdict.value} · +{contrib:.2f}",
            )
        )
    return hbar_svg(rows)


def _imports_block(details: dict[str, Any]) -> str:
    imports: dict[str, list[str]] = details.get("imports") or {}
    if not imports:
        return '<p class="muted small">No import table.</p>'
    hot = set(details.get("suspicious_imports") or [])
    parts = []
    for dll, funcs in imports.items():
        pills = "".join(
            f'<span class="pill{" hot" if f in hot else ""}">{_e(f)}</span>'
            for f in funcs[:60]
        )
        parts.append(
            f'<div style="margin-bottom:10px"><b class="mono">{_e(dll)}</b><br>{pills}</div>'
        )
    return "".join(parts)


def _ioc_block(details: dict[str, Any]) -> str:
    rows = []
    for key, label in (
        ("urls", "URLs"),
        ("ips", "IP addresses"),
        ("registry_keys", "Registry keys"),
        ("emails", "E-mail addresses"),
        ("crypto_wallets", "Crypto wallets"),
    ):
        for item in details.get(key) or []:
            rows.append(
                f"<tr><td class='muted'>{label}</td><td class='mono'>{_e(item)}</td></tr>"
            )
    for c in details.get("commands") or []:
        rows.append(
            "<tr><td class='muted'>Command</td>"
            f"<td><span class='mono'>{_e(c.get('command'))}</span><br>"
            f"<span class='small' style='color:#fca5a5'>{_e(c.get('meaning'))}</span></td></tr>"
        )
    if not rows:
        total = details.get("strings_total", 0)
        return (
            f'<p class="muted small">No indicators among {total} extracted strings.</p>'
        )
    return f"<table>{''.join(rows)}</table>"


def _techniques_block(techniques: list[dict[str, str]]) -> str:
    if not techniques:
        return '<p class="muted small">No ATT&amp;CK techniques inferred.</p>'
    rows = "".join(
        "<tr>"
        f"<td><a class='tech-id' href='https://attack.mitre.org/techniques/"
        f"{_e(t['id'].replace('.', '/'))}/' target='_blank' rel='noopener'>{_e(t['id'])}</a></td>"
        f"<td><b>{_e(t['name'])}</b><br><span class='tactic'>{_e(t['tactic'])}</span></td>"
        f"<td class='small muted'>{_e(t['evidence'])}</td></tr>"
        for t in techniques
    )
    return (
        f"<table><tr><th>ID</th><th>Technique</th><th>Evidence</th></tr>{rows}</table>"
    )


def _yara_block(details: dict[str, Any]) -> str:
    matches = details.get("matches") or []
    if not matches:
        return '<p class="muted small">No rules matched.</p>'
    rows = "".join(
        f"<tr><td class='mono'><b>{_e(m.get('rule'))}</b></td>"
        f"<td>{_e(m.get('severity') or 'high')}</td>"
        f"<td class='small'>{_e(m.get('description'))}</td></tr>"
        for m in matches
    )
    return f"<table><tr><th>Rule</th><th>Severity</th><th>Description</th></tr>{rows}</table>"


def _file_table(v: AggregatedVerdict) -> str:
    info = v.file_info
    heur = v.signal("pe_heuristics")
    hd = heur.details if heur else {}
    win = v.signal("windows_model")
    wd = win.details if win else {}
    rows: list[tuple[str, str]] = [("Name", info.get("name") or v.sample_path)]
    if info:
        rows += [
            ("Size", _human_size(int(info.get("size", 0)))),
            ("Type", info.get("type", "")),
            ("Entropy", f"{info.get('entropy', 0):.2f} / 8"),
        ]
    if hd.get("architecture"):
        rows.append(("PE", f"{hd['architecture']} · {hd.get('subsystem')} subsystem"))
    if hd.get("compile_time"):
        rows.append(("Compiled", hd["compile_time"]))
    if hd.get("packer_detected") and hd["packer_detected"] != "none":
        rows.append(("Packer", hd["packer_detected"]))
    if wd:
        rows.append(("UAC level", wd.get("uac_level", "none")))
        if wd.get("dll_characteristics"):
            rows.append(("Hardening", wd["dll_characteristics"]))
    rows += [("SHA-256", v.sha256 or "n/a")]
    for k, label in (("sha1", "SHA-1"), ("md5", "MD5")):
        if info.get(k):
            rows.append((label, info[k]))
    if hd.get("imphash"):
        rows.append(("Imphash", hd["imphash"]))
    body = "".join(
        f"<tr><td>{_e(k)}</td><td class='mono' style='word-break:break-all'>{_e(val)}</td></tr>"
        for k, val in rows
    )
    return f'<table class="kv">{body}</table>'


def render_sample_html(
    v: AggregatedVerdict, scoring: ScoringConfig | None = None, anchor: str = ""
) -> str:
    """HTML fragment (no <html> wrapper) describing one scanned sample."""
    scoring = scoring or ScoringConfig()
    verdict = v.final_verdict.value
    color = _COLORS.get(verdict, "#64748b")
    heur = v.signal("pe_heuristics")
    hd = heur.details if heur else {}
    ioc = v.signal("strings_ioc")
    yr = v.signal("yara_signatures")
    bayes = ""
    if v.bayes_pia is not None:
        bayes = (
            '<div class="note" style="margin-top:14px"><b>Base-rate check (Bayes, '
            "Ch.15 §6.3).</b> With the policy's priors, P(intrusion | alarm) = "
            f"<b>{v.bayes_pia:.3f}</b>. Malware is rare among all files, so even an "
            "accurate detector produces many false alarms; treat the verdict as a "
            "lead for an analyst, not a conviction.</div>"
        )
    name = v.file_info.get("name") or v.sample_path
    return f"""
<section class="sample" id="{_e(anchor)}">
  <div class="grid g3">
    <div class="card hero">
      <div>{gauge_svg(v.confidence, color)}</div>
      <div>
        <div class="muted small">VERDICT</div>
        <div class="verdict-big" style="color:{color}">{_e(verdict.upper())}</div>
        <div class="mono small" style="word-break:break-all">{_e(name)}</div>
        <div class="muted small" style="margin-top:6px">weighted score
          <b class="mono">{v.score:.2f}</b> · thresholds
          <span class="mono">{scoring.suspicious_threshold:.2f}</span> /
          <span class="mono">{scoring.malicious_threshold:.2f}</span></div>
        <div class="muted small">{_e(v.scanned_at)}</div>
      </div>
    </div>
    <div class="card" style="grid-column:span 2">
      <h2>How each signal voted</h2>
      {_contribution_chart(v.signal_results, scoring)}
    </div>
  </div>
  <div class="grid g2" style="margin-top:16px">
    <div class="card"><h2>File</h2>{_file_table(v)}</div>
    <div class="card"><h2>Section entropy</h2>
      {entropy_svg(hd.get("sections") or [], float(hd.get("entropy_threshold", 7.0)))}
      <h2 style="margin-top:14px">Byte distribution</h2>
      {histogram_svg(v.file_info.get("byte_histogram") or [])}
    </div>
  </div>
  <div class="card" style="margin-top:16px"><h2>Signals</h2>
    {_signal_rows(v.signal_results, scoring)}{bayes}</div>
  <div class="card" style="margin-top:16px"><h2>MITRE ATT&amp;CK</h2>
    {_techniques_block(v.techniques)}</div>
  <div class="grid g2" style="margin-top:16px">
    <div class="card"><h2>Imports</h2>{_imports_block(hd)}</div>
    <div class="card"><h2>Indicators of compromise</h2>
      {_ioc_block(ioc.details if ioc else {})}
      <h2 style="margin-top:16px">YARA</h2>{_yara_block(yr.details if yr else {})}</div>
  </div>
</section>"""


def _summary_html(verdicts: list[AggregatedVerdict]) -> str:
    counts: dict[str, int] = {}
    for v in verdicts:
        counts[v.final_verdict.value] = counts.get(v.final_verdict.value, 0) + 1
    legend = "".join(
        f'<div style="margin:6px 0">{_badge(n)} <b class="mono">{counts[n]}</b></div>'
        for n in ("malicious", "suspicious", "benign", "unknown")
        if counts.get(n)
    )
    rows = "".join(
        f"<tr><td><a class='row-link mono' href='#s{i}'>"
        f"{_e(v.file_info.get('name') or v.sample_path)}</a></td>"
        f"<td>{_badge(v.final_verdict.value)}</td>"
        f"<td class='mono'>{v.confidence:.2f}</td>"
        f"<td class='mono'>{len(v.techniques)}</td>"
        f"<td class='mono small muted'>{_e(v.sha256[:16])}…</td></tr>"
        for i, v in enumerate(verdicts)
    )
    return f"""
<div class="grid g3">
  <div class="card hero"><div>{donut_svg(counts)}</div><div>{legend}</div></div>
  <div class="card" style="grid-column:span 2"><h2>Samples</h2>
    <table><tr><th>File</th><th>Verdict</th><th>Conf.</th><th>ATT&amp;CK</th>
    <th>SHA-256</th></tr>{rows}</table></div>
</div>"""


def render_html(
    verdicts: list[AggregatedVerdict],
    scoring: ScoringConfig | None = None,
    title: str = "peSentinel report",
    extra_head: str = "",
    extra_top: str = "",
) -> str:
    """A complete, self-contained HTML document for one or more verdicts."""
    summary = _summary_html(verdicts) if len(verdicts) > 1 else ""
    samples = "".join(
        render_sample_html(v, scoring, anchor=f"s{i}") for i, v in enumerate(verdicts)
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_e(title)}</title><style>{_CSS}</style>{extra_head}</head>
<body><div class="wrap">
<header class="top">{_LOGO}<div><h1>peSentinel</h1>
<div class="sub">Windows-PE malware analyzer · OS protection &amp; security core</div></div></header>
{extra_top}{summary}{samples}
<footer>Generated by peSentinel · static analysis only, samples are never executed</footer>
</div></body></html>"""
