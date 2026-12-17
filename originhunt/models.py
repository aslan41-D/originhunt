from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Candidate:
    ip: str
    source: str
    confidence: int = 0
    evidence: list[str] = field(default_factory=list)
    verified: bool = False
    http_status: int | None = None
    cert_match: bool = False
    favicon_match: bool = False
    title_match: bool = False
    origin_ca_match: bool = False
    leaked_ips: list[str] = field(default_factory=list)
    debug_path_hits: list[str] = field(default_factory=list)

    def add(self, note: str, points: int = 0) -> None:
        self.evidence.append(note)
        self.confidence = min(100, self.confidence + points)