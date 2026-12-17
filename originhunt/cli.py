from __future__ import annotations

import argparse
import json
import sys

from .debugscan import scan_debug_paths
from .models import Candidate
from .sources import ALL_SOURCES
from .utils import normalize_domain
from .verify import build_baseline, verify


def _dedupe(cands: list[Candidate]) -> list[Candidate]:
    merged: dict[str, Candidate] = {}
    for c in cands:
        if c.ip not in merged:
            merged[c.ip] = c
        else:
            existing = merged[c.ip]
            existing.confidence = min(100, existing.confidence + c.confidence // 2)
            existing.evidence.extend(c.evidence)
            existing.source += f",{c.source}"
    return list(merged.values())


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="originhunt",
        description="Find real origin IPs behind Cloudflare.",
    )
    p.add_argument("domain", help="target domain, e.g. example.com")
    p.add_argument("--no-verify", action="store_true",
                   help="skip active verification")
    p.add_argument("--debug-scan", action="store_true",
                   help="scan /server-status, /actuator, /.env etc. for IP leaks")
    p.add_argument("--json", action="store_true",
                   help="emit JSON instead of text")
    args = p.parse_args(argv)

    domain = normalize_domain(args.domain)
    if not domain:
        print("originhunt: invalid domain", file=sys.stderr)
        return 2

    print(f"[*] target: {domain}", file=sys.stderr)

    all_candidates: list[Candidate] = []
    for src in ALL_SOURCES:
        try:
            found = src.query(domain)
        except Exception as exc:
            print(f"[!] {src.name} failed: {exc}", file=sys.stderr)
            continue
        if found:
            print(f"[+] {src.name}: {len(found)} candidate(s)", file=sys.stderr)
        all_candidates.extend(found)

    if not all_candidates:
        print("originhunt: no candidates from passive sources", file=sys.stderr)
        return 1

    candidates = _dedupe(all_candidates)
    print(f"[*] {len(candidates)} unique IP(s) after dedupe", file=sys.stderr)

    if not args.no_verify:
        baseline = build_baseline(domain)
        print("[*] baseline collected; verifying candidates", file=sys.stderr)
        candidates = [verify(c, domain, baseline) for c in candidates]

    if args.debug_scan:
        print(f"[*] debug scan on {len(candidates)} candidate(s)", file=sys.stderr)
        for c in candidates:
            scan_debug_paths(c, domain)

    candidates.sort(key=lambda c: (-c.confidence, c.ip))

    if args.json:
        print(json.dumps(
            [
                {
                    "ip": c.ip,
                    "confidence": c.confidence,
                    "verified": c.verified,
                    "origin_ca": c.origin_ca_match,
                    "http_status": c.http_status,
                    "leaked_ips": c.leaked_ips,
                    "debug_hits": c.debug_path_hits,
                    "source": c.source,
                    "evidence": c.evidence,
                }
                for c in candidates
            ],
            indent=2,
        ))
        return 0

    for c in candidates:
        tag = "VERIFIED" if c.verified else "candidate"
        extras = []
        if c.origin_ca_match:
            extras.append("Origin CA")
        if c.leaked_ips:
            extras.append(f"leaked:{len(c.leaked_ips)}")
        extra_str = f"  [{' '.join(extras)}]" if extras else ""
        print(f"\n[{tag}] {c.ip}  confidence={c.confidence}{extra_str}")
        print(f"  sources: {c.source}")
        for ev in c.evidence:
            print(f"  - {ev}")
        if c.leaked_ips:
            print(f"  leaked IPs: {', '.join(c.leaked_ips)}")

    verified = [c for c in candidates if c.verified]
    print(f"\n[*] {len(verified)} verified / {len(candidates)} total",
          file=sys.stderr)
    if not verified:
        print(
            "originhunt: no candidate verified. Possible causes:\n"
            "  - Origin enforces mTLS (Authenticated Origin Pulls): TLS handshake\n"
            "    fails before the cert is readable.\n"
            "  - Origin IP allowlist is strict: HTTP rejected but TLS handshake\n"
            "    with Origin CA cert would still show under 'TLS handshake succeeded'.\n"
            "  - All passive sources returned stale or unrelated IPs.",
            file=sys.stderr,
        )
    return 0 if verified else 1


if __name__ == "__main__":
    raise SystemExit(main())