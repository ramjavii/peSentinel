from __future__ import annotations

import dataclasses
from typing import Any

from pesentinel.protection.types import Verdict


@dataclasses.dataclass(slots=True)
class SignalResult:
    """Output of one detection signal."""

    signal_name: str
    verdict: Verdict
    confidence: float
    evidence: list[str]
    reason: str = ""
    # Structured, signal-specific data (section table, imports, IOCs...)
    # used by the visual reports. Optional so older signals still work.
    details: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "signal_name": self.signal_name,
            "verdict": self.verdict.value,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "reason": self.reason,
            "details": self.details,
        }


@dataclasses.dataclass(slots=True)
class AggregatedVerdict:
    """Final verdict after all signals run (Stage 5 adds scoring)."""

    final_verdict: Verdict
    confidence: float
    signal_results: list[SignalResult]
    bayes_pia: float | None = None
    sample_path: str = ""
    sha256: str = ""
    score: float = 0.0
    # File metadata (size, md5, type...) filled in by the pipeline.
    file_info: dict[str, Any] = dataclasses.field(default_factory=dict)
    # MITRE ATT&CK techniques inferred from the signal evidence.
    techniques: list[dict[str, str]] = dataclasses.field(default_factory=list)
    scanned_at: str = ""

    def signal(self, name: str) -> SignalResult | None:
        """Return the result of the signal called ``name`` if it ran."""
        for r in self.signal_results:
            if r.signal_name == name:
                return r
        return None

    def to_dict(self) -> dict[str, object]:
        return {
            "final_verdict": self.final_verdict.value,
            "confidence": self.confidence,
            "score": self.score,
            "sha256": self.sha256,
            "sample_path": self.sample_path,
            "scanned_at": self.scanned_at,
            "file_info": self.file_info,
            "signals": [r.to_dict() for r in self.signal_results],
            "techniques": list(self.techniques),
            "bayes_pia": self.bayes_pia,
        }


def bayes_pia(
    p_i: float,
    p_a_given_i: float,
    p_a_given_not_i: float,
) -> float:
    """Bayes' theorem: P(I|A) from the text (Ch.15 §6.3).

    P(I|A) = P(I) * P(A|I) / (P(I)*P(A|I) + P(~I)*P(A|~I))

    - p_i: prior probability of intrusion P(I)
    - p_a_given_i: true-alarm rate P(A|I)
    - p_a_given_not_i: false-alarm rate P(A|~I)
    """
    if p_i <= 0:
        return 0.0
    numerator = p_i * p_a_given_i
    denominator = numerator + (1 - p_i) * p_a_given_not_i
    if denominator <= 0:
        return 0.0
    return numerator / denominator
