from __future__ import annotations

import ipaddress
import re

import requests
import urllib3

from .models import Candidate
from .utils import is_cloudflare_ip

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_STACK_TRACE_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"at [\w.$]+\([\w.]+\.java:\d+\)"),
    re.compile(r"Fatal error:.*in /[\w/.-]+\.php", re.I),
    re.compile(r"goroutine \d+ \["),
    re.compile(r"<b>(?:Warning|Notice|Fatal error)</b>", re.I),
    re.compile(r"Whoops, looks like something went wrong", re.I),
    re.compile(r"\bSystem\.\w+Exception\b"),
]

DEBUG_PATHS = [
    # Sunucu durum / istatistik
    "/server-status", "/server-info",
    # Spring Boot / Java
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/info",
    "/actuator/mappings", "/actuator/beans", "/actuator/heapdump",
    # PHP
    "/phpinfo.php", "/info.php",
    # Framework debugger
    "/_ignition/health-check",
    "/_profiler", "/_wdt/0",
    "/telescope", "/telescope/requests",
    # Sızıntı klasikleri
    "/.git/HEAD", "/.git/config", "/.env",
    # Yönetim panelleri
    "/phpmyadmin", "/pma", "/adminer",
    "/grafana", "/kibana", "/prometheus",
    # API dokümantasyonu
    "/swagger-ui.html", "/v2/api-docs", "/openapi.json",
    # ASP.NET
    "/elmah.axd", "/trace.axd",
    # Genel
    "/debug", "/_debug",
]


def _valid_ips(text: str) -> set[str]:
    out: set[str] = set()
    for m in _IPV4_RE.finditer(text):
        ip = m.group(0)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        out.add(ip)
    return out


def _non_cf_ips(text: str) -> set[str]:
    return {ip for ip in _valid_ips(text) if not is_cloudflare_ip(ip)}


def scan_debug_paths(candidate: Candidate, domain: str) -> None:
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (compatible; originhunt/0.1)",
    })
    session.verify = False

    base = f"https://{candidate.ip}"
    headers = {"Host": domain}

    leaked: set[str] = set()
    hits: list[str] = []

    for path in DEBUG_PATHS:
        try:
            r = session.get(
                base + path, headers=headers,
                timeout=6, allow_redirects=False,
            )
        except requests.RequestException:
            continue

        if r.status_code == 404:
            continue

        body = r.text[:30000]

        body_ips = _non_cf_ips(body)
        if body_ips:
            leaked.update(body_ips)
            hits.append(
                f"{path} body leaked: {','.join(sorted(body_ips))}"
            )

        for name, value in r.headers.items():
            if not isinstance(value, str):
                continue
            header_ips = _non_cf_ips(value)
            if header_ips:
                leaked.update(header_ips)
                hits.append(
                    f"{path} header {name}: {','.join(sorted(header_ips))}"
                )

        if any(p.search(body) for p in _STACK_TRACE_PATTERNS):
            hits.append(f"{path} leaked stack trace (HTTP {r.status_code})")

        if 200 <= r.status_code < 300 and 50 < len(r.content) < 200_000:
            hits.append(
                f"{path} HTTP {r.status_code}, {len(r.content)} bytes"
            )

    if leaked:
        candidate.leaked_ips = sorted(leaked)
        candidate.add(
            f"debug scan leaked {len(leaked)} non-CF IP(s)",
            min(50, 10 * len(leaked)),
        )
    if hits:
        candidate.debug_path_hits = hits[:15]
        candidate.add(
            f"debug scan: {len(hits)} signal(s)",
            min(20, 5 * len(hits)),
        )