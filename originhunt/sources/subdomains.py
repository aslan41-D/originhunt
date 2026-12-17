from __future__ import annotations

import concurrent.futures as cf

import dns.resolver
import requests

from ..models import Candidate
from ..utils import is_ip

_COMMON = [
    "www", "mail", "ftp", "dev", "staging", "api", "admin", "portal",
    "vpn", "direct", "origin", "backend", "internal", "test", "beta",
]


class SubdomainSource:
    name = "subdomains"

    def query(self, domain: str) -> list[Candidate]:
        names = set(_COMMON)
        names |= self._from_crtsh(domain)
        names |= self._from_certspotter(domain)

        fqdn = {f"{n}.{domain}" if not n.endswith(domain) else n for n in names}
        out: list[Candidate] = []
        with cf.ThreadPoolExecutor(max_workers=12) as pool:
            futures = {pool.submit(self._resolve, h): h for h in fqdn}
            for fut in cf.as_completed(futures):
                host = futures[fut]
                try:
                    ips = fut.result()
                except Exception:
                    continue
                for ip in ips:
                    if is_ip(ip):
                        out.append(
                            Candidate(ip=ip, source=f"sub:{host}", confidence=25,
                                      evidence=[f"subdomain {host}"])
                        )
        return out

    def _from_crtsh(self, domain: str) -> set[str]:
        try:
            r = requests.get(
                "https://crt.sh/",
                params={"q": f"%.{domain}", "output": "json"},
                timeout=25,
            )
            if r.status_code != 200:
                return set()
            data = r.json()
        except (requests.RequestException, ValueError):
            return set()
        names: set[str] = set()
        for entry in data:
            for n in entry.get("name_value", "").split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n and n.endswith(domain):
                    names.add(n.split(".")[0])
        return names

    def _from_certspotter(self, domain: str) -> set[str]:
        try:
            r = requests.get(
                "https://api.certspotter.com/v1/issuances",
                params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                timeout=20,
            )
            if r.status_code != 200:
                return set()
            data = r.json()
        except (requests.RequestException, ValueError):
            return set()
        names: set[str] = set()
        for entry in data:
            for n in entry.get("dns_names", []):
                n = n.strip().lower().lstrip("*.")
                if n.endswith(domain):
                    names.add(n.split(".")[0])
        return names

    def _resolve(self, host: str) -> list[str]:
        try:
            answers = dns.resolver.resolve(host, "A", lifetime=4)
            return [str(a) for a in answers]
        except Exception:
            return []