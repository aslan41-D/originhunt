from __future__ import annotations

import base64
import hashlib
import re
import socket
import ssl

import mmh3
import requests
import urllib3
from requests.adapters import HTTPAdapter

from .models import Candidate
from .utils import is_cloudflare_ip

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _session() -> requests.Session:
    s = requests.Session()
    s.mount("https://", HTTPAdapter(max_retries=1))
    s.headers.update({"User-Agent": "Mozilla/5.0 (compatible; originhunt/0.1)"})
    return s


def _cert_details(host: str, port: int = 443, timeout: float = 5.0) -> dict | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sock = ssock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        ssock = ctx.wrap_socket(
            sock, server_hostname=host, do_handshake_on_connect=False
        )
        try:
            ssock.do_handshake()
        except ssl.SSLError:
            # mTLS (Cloudflare Authenticated Origin Pulls) handshake'i
            # reddeder ama sertifika Certificate mesajında çoktan gelmiş
            # olabilir. Yine de okumayı dene.
            pass
        try:
            der = ssock.getpeercert(binary_form=True)
        except (ValueError, OSError, ssl.SSLError):
            return None
        if not der:
            return None
        return {
            "sha256": hashlib.sha256(der).hexdigest(),
            "der": der,
        }
    except (OSError, ssl.SSLError):
        return None
    finally:
        for s in (ssock, sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def _is_origin_ca(der: bytes) -> bool:
    """Cloudflare Origin CA ile imzalanmış mı?

    Edge sertifikaları 'Google Trust Services' veya 'Cloudflare Inc ECC CA-3'
    gibi issuer'lara sahiptir. Origin CA sertifikasının issuer'ı ise
    'Cloudflare Origin SSL Certificate Authority' — 'origin' kelimesi
    ayırt edicidir.
    """
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        issuer = cert.issuer.rfc4514_string().lower()
        return "cloudflare" in issuer and "origin" in issuer
    except Exception:
        return False


def _favicon_hash(session: requests.Session, base: str) -> str | None:
    for path in ("/favicon.ico", "/favicon.png"):
        try:
            r = session.get(base.rstrip("/") + path, timeout=6, verify=False)
            if r.status_code == 200 and r.content:
                return str(mmh3.hash(base64.b64encode(r.content)))
        except requests.RequestException:
            continue
    return None


def _html_fingerprint(html: str) -> str:
    text = re.sub(r"<script.*?</script>", "", html, flags=re.S | re.I)
    text = re.sub(r"<style.*?</style>", "", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip().lower()
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def verify(candidate: Candidate, domain: str, baseline: dict) -> Candidate:
    if is_cloudflare_ip(candidate.ip):
        candidate.add("Cloudflare edge IP — skipped", 0)
        return candidate

    session = _session()
    https_base = f"https://{candidate.ip}"
    headers = {"Host": domain}

    # --- TLS katmanı: en güçlü origin sinyali ---
    cert = _cert_details(candidate.ip)
    if cert:
        candidate.add("TLS handshake succeeded", 5)
        if _is_origin_ca(cert["der"]):
            candidate.origin_ca_match = True
            candidate.add("Cloudflare Origin CA cert (strong signal)", 60)
        elif baseline.get("cert") and cert["sha256"] == baseline["cert"]:
            candidate.cert_match = True
            candidate.add(
                "SSL cert matches edge baseline (likely edge, not origin)", 0
            )
        else:
            candidate.add("SSL cert present, not Origin CA", 0)
    else:
        candidate.add("TLS handshake failed (mTLS/AOP or wrong host)", 0)

    # --- HTTP katmanı ---
    try:
        r = session.get(
            https_base, headers=headers, timeout=8,
            verify=False, allow_redirects=True,
        )
    except requests.RequestException:
        candidate.add("HTTP connection failed", 0)
        return _finalize(candidate)

    candidate.http_status = r.status_code
    if r.status_code >= 400:
        candidate.add(f"HTTP {r.status_code} with Host: {domain}", 0)
    else:
        candidate.add(f"HTTP {r.status_code} with Host: {domain}", 15)
        if (
            baseline.get("favicon")
            and _favicon_hash(session, https_base) == baseline["favicon"]
        ):
            candidate.favicon_match = True
            candidate.add("favicon hash matches", 30)
        fp = _html_fingerprint(r.text)
        if baseline.get("html") and fp == baseline["html"]:
            candidate.title_match = True
            candidate.add("HTML fingerprint matches", 25)

    return _finalize(candidate)


def _finalize(candidate: Candidate) -> Candidate:
    if candidate.confidence >= 70:
        candidate.verified = True
    return candidate


def build_baseline(domain: str) -> dict:
    session = _session()
    base = f"https://{domain}"
    out: dict = {"favicon": None, "cert": None, "html": None}
    try:
        r = session.get(base, timeout=10, verify=False)
        out["html"] = _html_fingerprint(r.text)
    except requests.RequestException:
        pass
    out["favicon"] = _favicon_hash(session, base)
    cert = _cert_details(domain)
    if cert:
        out["cert"] = cert["sha256"]
    return out