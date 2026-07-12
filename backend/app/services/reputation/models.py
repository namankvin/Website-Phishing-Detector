"""Provider-neutral threat-intelligence result types."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class ReputationResult:
    provider: str
    status: str
    checked: bool = False
    malicious_match: bool = False
    threat_types: tuple[str, ...] = ()
    cache_hit: bool = False
    cache_duration_seconds: float | None = None
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["threat_types"] = list(self.threat_types)
        return value

