from __future__ import annotations

import requests

from ..models import Candidate


class CertSpotter:
    name = "certspotter"

    def query(self, domain: str) -> list[Candidate]:
        try:
            r = requests.get(
                "https://api.certspotter.com/v1/issuances",
                params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                timeout=20,
            )
            if r.status_code != 200:
                return []
            data = r.json()
        except (requests.RequestException, ValueError):
            return []

        names: set[str] = set()
        for entry in data:
            for n in entry.get("dns_names", []):
                n = n.strip().lower()
                if n and n != domain:
                    names.add(n)
        # Names resolved later by SubdomainSource; nothing to emit as IP here.
        return []