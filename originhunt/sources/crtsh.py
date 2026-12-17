from __future__ import annotations

import requests

from ..models import Candidate
from ..utils import is_ip


class Crtsh:
    name = "crt.sh"

    def query(self, domain: str) -> list[Candidate]:
        try:
            r = requests.get(
                "https://crt.sh/",
                params={"q": f"%.{domain}", "output": "json"},
                timeout=25,
            )
            r.raise_for_status()
            entries = r.json()
        except (requests.RequestException, ValueError):
            return []

        names: set[str] = set()
        for entry in entries:
            for raw in entry.get("name_value", "").split("\n"):
                n = raw.strip().lower()
                if n and domain in n:
                    names.add(n)

        candidates: list[Candidate] = []
        for n in names:
            if is_ip(n):
                candidates.append(
                    Candidate(ip=n, source=self.name, confidence=15,
                              evidence=["CT log IP"])
                )
        return candidates