from __future__ import annotations

import re

import dns.resolver

from ..models import Candidate
from ..utils import is_ip


_IP4_RE = re.compile(r"ip4:(\d{1,3}(?:\.\d{1,3}){3})")


class SpfSource:
    name = "spf"

    def query(self, domain: str) -> list[Candidate]:
        out: list[Candidate] = []
        try:
            answers = dns.resolver.resolve(domain, "TXT")
        except Exception:
            return out

        for rdata in answers:
            text = b"".join(rdata.strings).decode("utf-8", "ignore")
            if not text.startswith("v=spf1"):
                continue
            for m in _IP4_RE.finditer(text):
                ip = m.group(1)
                if is_ip(ip):
                    out.append(
                        Candidate(ip=ip, source="SPF", confidence=40,
                                  evidence=["SPF ip4 mechanism"])
                    )
        return out