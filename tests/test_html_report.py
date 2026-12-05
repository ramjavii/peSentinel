from __future__ import annotations

from pesentinel.core.html_report import entropy_svg, gauge_svg, render_html
from pesentinel.core.verdict import AggregatedVerdict, SignalResult
from pesentinel.protection.types import Verdict


def _verdict(name: str = "a.exe") -> AggregatedVerdict:
    ioc = SignalResult(
        "strings_ioc",
        Verdict.SUSPICIOUS,
        0.5,
        [],
        "found stuff",
        details={"urls": ["http://x.example/<script>"], "commands": []},
    )
    return AggregatedVerdict(
        final_verdict=Verdict.SUSPICIOUS,
        confidence=0.5,
        signal_results=[ioc],
        sample_path=name,
        sha256="ab" * 32,
        file_info={"name": name, "size": 10, "byte_histogram": [1] * 16},
        techniques=[
            {"id": "T1055", "name": "Process Injection", "tactic": "x", "evidence": "e"}
        ],
    )


def test_single_report_is_self_contained() -> None:
    html = render_html([_verdict()])
    assert html.startswith("<!DOCTYPE html>")
    assert "SUSPICIOUS" in html
    assert "T1055" in html
    assert "<script" not in html.lower().replace("&lt;script", "")
    assert "http://" in html and "&lt;script&gt;" in html


def test_sample_names_are_escaped() -> None:
    html = render_html([_verdict('<img src=x onerror="alert(1)">')])
    assert "<img src=x" not in html
    assert "&lt;img src=x" in html


def test_batch_report_has_summary() -> None:
    html = render_html([_verdict("a.exe"), _verdict("b.exe")])
    assert "FILES" in html
    assert "#s1" in html


def test_charts_render() -> None:
    assert "<svg" in gauge_svg(0.7, "#f00")
    svg = entropy_svg([{"name": ".text", "entropy": 7.5}])
    assert ".text" in svg and "packed" in svg
