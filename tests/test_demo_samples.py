from __future__ import annotations

from pathlib import Path

import pefile
import pytest

from pesentinel.cli import build_kernel_and_signals
from pesentinel.core.pipeline import Pipeline
from pesentinel.demo.samples import DEMO_SAMPLES, build_demo_samples
from pesentinel.protection.types import Verdict

_POLICY = Path(__file__).resolve().parents[1] / "data" / "policy.yaml"


@pytest.fixture
def samples(tmp_path: Path) -> dict[str, Path]:
    return {p.name: p for p in build_demo_samples(tmp_path)}


def test_samples_are_valid_pe(samples: dict[str, Path]) -> None:
    assert set(samples) == set(DEMO_SAMPLES)
    for p in samples.values():
        pe = pefile.PE(str(p))
        assert pe.FILE_HEADER.NumberOfSections >= 2
        assert hasattr(pe, "DIRECTORY_ENTRY_IMPORT")
        pe.close()


def test_full_pipeline_verdicts(
    samples: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    kernel, signals, pol = build_kernel_and_signals(_POLICY, offline=True)
    pipe = Pipeline(kernel, signals, pol)
    results = {name: pipe.run(p) for name, p in samples.items()}

    assert results["hello_console.exe"].final_verdict == Verdict.BENIGN
    assert results["packed_loader.exe"].final_verdict != Verdict.BENIGN
    assert results["injector_dropper.exe"].final_verdict == Verdict.MALICIOUS
    assert results["ransom_marker.exe"].final_verdict == Verdict.MALICIOUS

    dropper = results["injector_dropper.exe"]
    assert dropper.file_info["size"] > 0
    assert dropper.sha256 == dropper.file_info["sha256"]
    assert any(t["id"] == "T1055" for t in dropper.techniques)
    assert dropper.bayes_pia is not None
    assert results["hello_console.exe"].bayes_pia is None
