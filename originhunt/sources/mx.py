from __future__ import annotations

import dns.resolver

from ..models import Candidate
from ..utils import is_ip


class MxSource:
    name = "mx"

    def query(self, domain: str) -> list[Candidate]:
        out: list[Candidate] = []
        try:
            answers = dns.resolver.resolve(domain, "MX")
        except Exception:
            return out

        for rdata in answers:
            exchange = str(rdata.exchange).rstrip(".").lower()
            try:
                a = dns.resolver.resolve(exchange, "A")
                for ip in a:
                    if is_ip(str(ip)):
                        out.append(
                            Candidate(ip=str(ip), source=f"MX:{exchange}", confidence=35,
                                      evidence=[f"MX host {exchange} resolves here"])
                        )
            except Exception:
                continue
        return out