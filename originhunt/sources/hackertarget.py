from __future__ import annotations

import requests

from ..models import Candidate
from ..utils import is_ip


class HackerTarget:
    name = "hackertarget"

    def query(self, domain: str) -> list[Candidate]:
        try:
            r = requests.get(
                "https://api.hackertarget.com/hostsearch/",
                params={"q": domain},
                timeout=20,
            )
            if r.status_code != 200:
                return []
            text = r.text
        except requests.RequestException:
            return []

        out: list[Candidate] = []
        for line in text.splitlines():
            parts = line.strip().split(",")
            if len(parts) != 2:
                continue
            host, ip = parts[0].strip().lower(), parts[1].strip()
            if is_ip(ip):
                out.append(
                    Candidate(ip=ip, source=f"{self.name}:{host}", confidence=20,
                              evidence=[f"historical DNS for {host}"])
                )
        return out