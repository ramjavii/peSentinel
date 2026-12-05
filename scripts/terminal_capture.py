"""Record peSentinel's terminal output as SVG (used for README images).

Usage: python scripts/terminal_capture.py OUT_DIR
Writes terminal-scan.svg and terminal-batch.svg.
"""

from __future__ import annotations

import io
import sys
import tempfile
from pathlib import Path

from rich.console import Console
from rich.terminal_theme import MONOKAI

from pesentinel.cli import build_kernel_and_signals
from pesentinel.core.pipeline import Pipeline
from pesentinel.core.report import render_batch_summary, render_report
from pesentinel.demo.samples import build_demo_samples

POLICY = Path(__file__).resolve().parents[1] / "data" / "policy.yaml"


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    kernel, signals, pol = build_kernel_and_signals(POLICY, offline=True)
    pipe = Pipeline(kernel, signals, pol)
    with tempfile.TemporaryDirectory() as tmp:
        paths = build_demo_samples(Path(tmp) / "demo_samples")
        verdicts = []
        for p in paths:
            v = pipe.run(p)
            v.sample_path = f"demo_samples/{p.name}"
            verdicts.append(v)

    con = Console(
        record=True,
        file=io.StringIO(),
        width=128,
        force_terminal=True,
        color_system="truecolor",
    )
    render_report(next(v for v in verdicts if "injector" in v.sample_path), con)
    con.save_svg(
        str(out / "terminal-scan.svg"),
        title="pesentinel scan -f demo_samples/injector_dropper.exe --offline",
        theme=MONOKAI,
    )

    con = Console(
        record=True,
        file=io.StringIO(),
        width=110,
        force_terminal=True,
        color_system="truecolor",
    )
    render_batch_summary(verdicts, con)
    con.save_svg(
        str(out / "terminal-batch.svg"),
        title="pesentinel batch --folder demo_samples --offline --summary",
        theme=MONOKAI,
    )


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
