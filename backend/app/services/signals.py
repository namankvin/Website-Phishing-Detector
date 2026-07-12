"""Internal evidence objects shared by analyzers and the scorer."""

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class DetectedSignal:
    code: str
    category: str
    severity: str
    points: int
    title: str
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)
    score_floor: int = 0
