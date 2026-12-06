from __future__ import annotations

from typing import Any

from rich import box
from rich.columns import Columns
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from pesentinel.core.verdict import AggregatedVerdict, SignalResult

_VERDICT_STYLE = {
    "benign": "green",
    "suspicious": "yellow",
    "malicious": "bold red",
    "unknown": "dim",
}
_VERDICT_ICON = {
    "benign": "✔",
    "suspicious": "▲",
    "malicious": "✖",
    "unknown": "?",
}
_SIGNAL_LABEL = {
    "hash_reputation": "Hash reputation",
    "pe_heuristics": "PE heuristics",
    "windows_model": "Windows security model",
    "yara_signatures": "YARA signatures",
    "strings_ioc": "Strings / IOCs",
}


def _bar(value: float, width: int = 20, style: str = "cyan") -> Text:
    """A horizontal bar for a value in [0, 1]."""
    value = max(0.0, min(value, 1.0))
    filled = round(value * width)
    bar = Text("█" * filled, style=style)
    bar.append("░" * (width - filled), style="grey30")
    return bar


def _entropy_style(entropy: float) -> str:
    if entropy >= 7.0:
        return "bold red"
    if entropy >= 6.0:
        return "yellow"
    return "green"


def _human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def _header(verdict: AggregatedVerdict) -> Panel:
    v = verdict.final_verdict.value
    style = _VERDICT_STYLE.get(v, "white")
    info = verdict.file_info
    heur = verdict.signal("pe_heuristics")
    hd: dict[str, Any] = heur.details if heur else {}

    badge = Text(f" {_VERDICT_ICON.get(v, '?')} {v.upper()} ", style=f"reverse {style}")
    line = Text.assemble(badge, "  confidence ")
    line.append_text(_bar(verdict.confidence, 24, style.replace("bold ", "")))
    line.append(f" {verdict.confidence:.2f}")

    meta = Table.grid(padding=(0, 2))
    meta.add_column(style="dim", no_wrap=True)
    meta.add_column(overflow="fold")
    meta.add_row("file", info.get("name") or verdict.sample_path)
    if info:
        meta.add_row("size / type", f"{_human_size(info['size'])} · {info['type']}")
    if hd.get("architecture"):
        meta.add_row(
            "pe", f"{hd['architecture']} · {hd.get('subsystem', '?')} subsystem"
        )
    if hd.get("compile_time"):
        meta.add_row("compiled", hd["compile_time"])
    meta.add_row("sha256", verdict.sha256 or "n/a")
    if info.get("md5"):
        meta.add_row("md5", info["md5"])
    if hd.get("imphash"):
        meta.add_row("imphash", hd["imphash"])
    meta.add_row("path", verdict.sample_path)

    return Panel(
        Group(line, Text(""), meta),
        title="[b]peSentinel Verdict[/b]",
        subtitle=f"[dim]{verdict.scanned_at}[/dim]" if verdict.scanned_at else None,
        border_style=style,
        box=box.ROUNDED,
    )


def _signals_table(results: list[SignalResult]) -> Table:
    table = Table(title="Signal Results", box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("Signal", style="cyan", no_wrap=True)
    table.add_column("Verdict", no_wrap=True)
    table.add_column("Confidence", no_wrap=True)
    table.add_column("Reason", ratio=1)
    for r in results:
        rs = _VERDICT_STYLE.get(r.verdict.value, "white")
        conf = _bar(r.confidence, 10, rs.replace("bold ", ""))
        conf.append(f" {r.confidence:.2f}")
        table.add_row(
            r.signal_name,
            f"[{rs}]{_VERDICT_ICON.get(r.verdict.value, '')} {r.verdict.value}[/{rs}]",
            conf,
            r.reason,
        )
    return table


def _sections_table(details: dict[str, Any]) -> Table | None:
    sections = details.get("sections") or []
    if not sections:
        return None
    table = Table(title="PE Sections", box=box.SIMPLE, expand=True)
    table.add_column("Name", style="bold")
    table.add_column("Raw size", justify="right")
    table.add_column("Entropy (0-8)")
    for s in sections:
        ent = float(s.get("entropy", 0.0))
        style = _entropy_style(ent)
        bar = _bar(ent / 8.0, 16, style.replace("bold ", ""))
        bar.append(f" {ent:.2f}", style=style)
        if s.get("is_packed"):
            bar.append("  packed?", style="bold red")
        table.add_row(str(s.get("name", "")), _human_size(int(s["raw_size"])), bar)
    return table


def _findings_panel(verdict: AggregatedVerdict) -> Panel | None:
    lines: list[Text] = []
    heur = verdict.signal("pe_heuristics")
    if heur and heur.details.get("suspicious_imports"):
        lines.append(Text("Suspicious imports", style="bold"))
        for imp in heur.details["suspicious_imports"][:10]:
            lines.append(Text(f"  • {imp}", style="yellow"))
    ioc = verdict.signal("strings_ioc")
    if ioc:
        d = ioc.details
        for key, label in (
            ("urls", "URLs"),
            ("ips", "IP addresses"),
            ("registry_keys", "Registry keys"),
            ("crypto_wallets", "Crypto wallets"),
        ):
            if d.get(key):
                lines.append(Text(label, style="bold"))
                for item in d[key][:6]:
                    lines.append(Text(f"  • {item}", style="magenta"))
        if d.get("commands"):
            lines.append(Text("Suspicious command lines", style="bold"))
            for c in d["commands"][:6]:
                lines.append(
                    Text.assemble(
                        ("  • ", ""),
                        (c["command"][:70], "red"),
                        (f"  ({c['meaning']})", "dim"),
                    )
                )
    yara_sig = verdict.signal("yara_signatures")
    if yara_sig and yara_sig.details.get("matches"):
        lines.append(Text("YARA matches", style="bold"))
        for m in yara_sig.details["matches"]:
            sev = m.get("severity") or "high"
            lines.append(
                Text.assemble(
                    ("  • ", ""),
                    (m["rule"], "red"),
                    (f"  [{sev}] {m.get('description', '')}", "dim"),
                )
            )
    if not lines:
        return None
    return Panel(
        Group(*lines), title="Findings", border_style="magenta", box=box.ROUNDED
    )


def _techniques_table(verdict: AggregatedVerdict, wide: bool) -> Table | None:
    if not verdict.techniques:
        return None
    table = Table(title="MITRE ATT&CK techniques", box=box.SIMPLE, expand=True)
    table.add_column("ID", style="bold red", no_wrap=True)
    table.add_column("Technique", style="bold", no_wrap=True)
    if wide:
        table.add_column("Tactic", style="cyan", no_wrap=True)
    table.add_column(
        "Evidence", style="dim", ratio=1, no_wrap=True, overflow="ellipsis"
    )
    for t in verdict.techniques:
        evidence = t["evidence"].split("; ")[0]
        if wide:
            table.add_row(t["id"], t["name"], t["tactic"], evidence)
        else:
            table.add_row(t["id"], t["name"], evidence)
    return table


def render_report(verdict: AggregatedVerdict, console: Console | None = None) -> None:
    """Render an ``AggregatedVerdict`` to the terminal via Rich."""
    console = console or Console()
    console.print(_header(verdict))
    console.print(_signals_table(verdict.signal_results))

    heur = verdict.signal("pe_heuristics")
    sections = _sections_table(heur.details) if heur else None
    findings = _findings_panel(verdict)
    if sections is not None and findings is not None and console.width >= 120:
        console.print(Columns([sections, findings], expand=True))
    else:
        for part in (sections, findings):
            if part is not None:
                console.print(part)

    techniques = _techniques_table(verdict, console.width >= 110)
    if techniques is not None:
        console.print(techniques)

    if verdict.bayes_pia is not None:
        console.print(
            f"[dim]Base-rate check (Bayes, Ch.15 §6.3): with the policy's priors, "
            f"P(intrusion | alarm) = {verdict.bayes_pia:.3f}. "
            f"Rare events make even good detectors raise false alarms.[/dim]"
        )


def render_batch_summary(
    verdicts: list[AggregatedVerdict], console: Console | None = None
) -> None:
    """One-line-per-file overview plus verdict totals for batch scans."""
    console = console or Console()
    table = Table(title="Batch summary", box=box.ROUNDED, expand=True)
    table.add_column("File", style="bold", no_wrap=True, overflow="ellipsis")
    table.add_column("Verdict", no_wrap=True)
    table.add_column("Confidence", no_wrap=True)
    table.add_column("ATT&CK", justify="right")
    table.add_column(
        "Top reason", style="dim", ratio=1, no_wrap=True, overflow="ellipsis"
    )
    counts: dict[str, int] = {}
    for v in verdicts:
        name = v.final_verdict.value
        counts[name] = counts.get(name, 0) + 1
        style = _VERDICT_STYLE.get(name, "white")
        flagged = [
            r
            for r in v.signal_results
            if r.verdict.value in ("malicious", "suspicious")
        ]
        top = max(flagged, key=lambda r: r.confidence).reason if flagged else "—"
        conf = _bar(v.confidence, 10, style.replace("bold ", ""))
        conf.append(f" {v.confidence:.2f}")
        table.add_row(
            v.file_info.get("name") or v.sample_path,
            f"[{style}]{_VERDICT_ICON.get(name, '')} {name.upper()}[/{style}]",
            conf,
            str(len(v.techniques)),
            top,
        )
    console.print(table)
    totals = Text("  ")
    for name in ("malicious", "suspicious", "benign", "unknown"):
        if counts.get(name):
            style = _VERDICT_STYLE[name]
            totals.append(f" {counts[name]} {name} ", style=f"reverse {style}")
            totals.append("  ")
    console.print(totals)
