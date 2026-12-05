from __future__ import annotations

import json
from pathlib import Path

import typer
from dotenv import load_dotenv
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from pesentinel.core.html_report import render_html
from pesentinel.core.pipeline import Pipeline, Signal
from pesentinel.core.report import render_batch_summary, render_report
from pesentinel.core.verdict import AggregatedVerdict
from pesentinel.protection.kernel import ProtectionKernel
from pesentinel.security.audit import JsonlAuditSink
from pesentinel.security.policy import (
    PolicyConfig,
    ScoringConfig,
    apply_policy,
    load_policy,
)
from pesentinel.signals.hash_reputation import HashReputationSignal
from pesentinel.signals.pe_heuristics import PEHeuristicsSignal
from pesentinel.signals.strings_ioc import StringsIOCSignal
from pesentinel.signals.windows_model import WindowsModelSignal
from pesentinel.signals.yara_signatures import YaraSignaturesSignal

app = typer.Typer(help="peSentinel — Windows-PE malware analyzer")

load_dotenv()

_DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "data" / "policy.yaml"
_DEFAULT_AUDIT_LOG = Path("data") / "audit.jsonl"
_DEFAULT_RULES_DIR = Path(__file__).resolve().parents[2] / "data" / "rules"


def build_kernel_and_signals(
    policy_path: Path, offline: bool
) -> tuple[ProtectionKernel, list[Signal], PolicyConfig]:
    audit_sink = JsonlAuditSink(_DEFAULT_AUDIT_LOG)
    kernel = ProtectionKernel(audit=audit_sink)
    ProtectionKernel._instance = kernel
    pol = load_policy(policy_path)
    apply_policy(kernel, pol)
    signals: list[Signal] = [
        HashReputationSignal(kernel, offline=offline),
        PEHeuristicsSignal(kernel),
        WindowsModelSignal(kernel),
        YaraSignaturesSignal(kernel, _DEFAULT_RULES_DIR),
        StringsIOCSignal(kernel),
    ]
    return kernel, signals, pol


@app.command()
def scan(
    file: Path = typer.Option(..., "--file", "-f", help="Sample to analyze"),  # noqa: B008
    report: Path | None = typer.Option(None, "--report", help="Write JSON report"),  # noqa: B008
    html: Path | None = typer.Option(None, "--html", help="Write a visual HTML report"),  # noqa: B008
    offline: bool = typer.Option(False, "--offline", help="Skip network signals"),  # noqa: B008
    policy: Path = typer.Option(
        _DEFAULT_POLICY, "--policy", help="Path to policy.yaml"
    ),  # noqa: B008
) -> None:
    """Analyze a single Windows PE sample."""
    console = Console()
    console_err = Console(stderr=True)
    if not file.is_file():
        console_err.print(f"[red]Error:[/red] file not found: {file}")
        raise typer.Exit(code=2)

    try:
        kernel, signals, pol = build_kernel_and_signals(policy, offline)
        pipeline = Pipeline(kernel, signals, pol)
        verdict = pipeline.run(file)
        render_report(verdict, console)

        if report is not None:
            _write_report(verdict, report)
            console.print(f"\n[dim]Report written to {report}[/dim]")
        if html is not None:
            _write_html([verdict], html, pol.scoring, f"peSentinel · {file.name}")
            console.print(f"[dim]HTML report written to {html}[/dim]")
    except Exception as exc:
        console_err.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@app.command()
def batch(
    folder: Path = typer.Option(..., "--folder", help="Directory to batch scan"),  # noqa: B008
    report: Path | None = typer.Option(None, "--report", help="Write JSON report"),  # noqa: B008
    html: Path | None = typer.Option(None, "--html", help="Write a visual HTML report"),  # noqa: B008
    offline: bool = typer.Option(False, "--offline", help="Skip network signals"),  # noqa: B008
    policy: Path = typer.Option(
        _DEFAULT_POLICY, "--policy", help="Path to policy.yaml"
    ),  # noqa: B008
    summary_only: bool = typer.Option(
        False, "--summary", help="Only print the summary table"
    ),  # noqa: B008
) -> None:
    """Batch-analyze all files in a directory."""
    console = Console()
    console_err = Console(stderr=True)
    if not folder.is_dir():
        console_err.print(f"[red]Error:[/red] directory not found: {folder}")
        raise typer.Exit(code=2)

    try:
        kernel, signals, pol = build_kernel_and_signals(policy, offline)
        pipeline = Pipeline(kernel, signals, pol)
        files = sorted(p for p in folder.iterdir() if p.is_file())
        verdicts: list[AggregatedVerdict] = []

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task(
                f"Scanning {len(files)} files...", total=len(files)
            )
            for f in files:
                progress.update(task, description=f"Scanning {f.name}")
                v = pipeline.run(f)
                verdicts.append(v)
                progress.advance(task)

        if not summary_only:
            for v in verdicts:
                render_report(v, console)
                console.print()
        render_batch_summary(verdicts, console)

        if report is not None:
            _write_batch_report(verdicts, report)
            console.print(f"[dim]Batch report written to {report}[/dim]")
        if html is not None:
            _write_html(verdicts, html, pol.scoring, f"peSentinel · {folder.name}")
            console.print(f"[dim]HTML report written to {html}[/dim]")
    except Exception as exc:
        console_err.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@app.command()
def demo(
    out: Path = typer.Option(  # noqa: B008
        Path("demo_samples"), "--out", "-o", help="Where to write the samples"
    ),
) -> None:
    """Create harmless synthetic PE samples to try peSentinel on."""
    from pesentinel.demo.samples import build_demo_samples

    console = Console()
    paths = build_demo_samples(out)
    for p in paths:
        console.print(f"  [green]+[/green] {p}")
    console.print(
        f"\n[bold]{len(paths)} demo samples written.[/bold] They are valid PE files"
        " whose only code is a single `ret`; they cannot do anything when run.\n"
        f"Try: [cyan]pesentinel batch --folder {out} --offline"
        " --html report.html[/cyan]"
    )


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Interface to bind"),
    port: int = typer.Option(8000, "--port", help="Port to listen on"),
    offline: bool = typer.Option(False, "--offline", help="Skip network signals"),  # noqa: B008
    policy: Path = typer.Option(
        _DEFAULT_POLICY, "--policy", help="Path to policy.yaml"
    ),  # noqa: B008
) -> None:
    """Run the web dashboard (upload a file, get a visual report)."""
    from pesentinel.web.server import run_server

    run_server(host, port, policy_path=policy, offline=offline)


def _write_html(
    verdicts: list[AggregatedVerdict], path: Path, scoring: ScoringConfig, title: str
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(verdicts, scoring, title=title), encoding="utf-8")


def _write_report(verdict: AggregatedVerdict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(verdict.to_dict(), indent=2))


def _write_batch_report(verdicts: list[AggregatedVerdict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([v.to_dict() for v in verdicts], indent=2))


if __name__ == "__main__":
    app()
