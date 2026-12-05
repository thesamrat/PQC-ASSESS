"""Passive discovery of a firm's public cryptographic surface.

Sources are public records only:
* Certificate Transparency logs (crt.sh) for host names in issued certificates
* DNS over HTTPS for MX, DNSKEY (DNSSEC), CAA and MTA-STS records

Nothing here connects to the firm's own servers.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from pqc_assess import __version__

Fetch = Callable[[str, Dict[str, str]], bytes]

CT_URL = "https://crt.sh/?q={query}&output=json"
DOH_URL = "https://cloudflare-dns.com/dns-query?name={name}&type={rtype}"
USER_AGENT = f"pqc-assess/{__version__} (+https://github.com/thesamrat/pqc-assess)"

# DNSSEC algorithm numbers (IANA). All current ones are quantum-vulnerable.
DNSSEC_ALGORITHMS = {
    5: "RSA/SHA-1", 7: "RSASHA1-NSEC3", 8: "RSA/SHA-256", 10: "RSA/SHA-512", 13: "ECDSA P-256",
    14: "ECDSA P-384", 15: "Ed25519", 16: "Ed448",
}
_PRIORITY = re.compile(
    r"^(www|api|app|portal|login|auth|sso|id|secure|my|vpn|remote|mail|webmail|smtp|online|pay|payments|"
    r"banking|gateway|connect|customer|clients?|partner|shop|store)\d*\."
)
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _default_fetch(url: str, headers: Dict[str, str], timeout: float = 20.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **headers})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URLs
        return resp.read(20 * 1024 * 1024)


def normalise_domain(domain: str) -> str:
    d = domain.strip().lower()
    if "://" in d:
        d = urllib.parse.urlsplit(d).hostname or ""
    d = d.split("/")[0].split(":")[0].strip(".")
    if d.startswith("www."):
        d = d[4:]
    if not _HOSTNAME.match(d):
        raise ValueError(f"not a valid domain name: '{domain}'")
    return d


# ---------------------------------------------------------------------------
# Certificate Transparency
# ---------------------------------------------------------------------------


def parse_crtsh(raw: bytes, domain: str, now: Optional[datetime] = None) -> List[str]:
    """Host names under ``domain`` from crt.sh JSON, keeping only currently valid certificates."""
    now = now or datetime.now(timezone.utc)
    entries = json.loads(raw.decode("utf-8") or "[]")
    names = set()
    for e in entries:
        not_after = e.get("not_after")
        if not_after:
            try:
                if datetime.fromisoformat(not_after.replace("Z", "")).replace(tzinfo=timezone.utc) < now:
                    continue
            except ValueError:
                pass
        for n in str(e.get("name_value", "")).split("\n"):
            n = n.strip().lower().lstrip("*.").rstrip(".")
            if (n == domain or n.endswith("." + domain)) and _HOSTNAME.match(n):
                names.add(n)
    return sorted(names)


def ct_hosts(domain: str, fetch: Optional[Fetch] = None) -> List[str]:
    fetch = fetch or _default_fetch
    raw = fetch(CT_URL.format(query=urllib.parse.quote(f"%.{domain}")), {"Accept": "application/json"})
    return parse_crtsh(raw, domain)


def select_hosts(domain: str, candidates: Iterable[str], max_hosts: int) -> List[str]:
    """Apex and www first, then customer-facing names, then the rest (shortest first)."""
    uniq = sorted(set(candidates) | {domain, f"www.{domain}"})

    def rank(h: str) -> Tuple[int, int, str]:
        if h == domain:
            return (0, 0, h)
        if h == f"www.{domain}":
            return (1, 0, h)
        sub = h[: -len(domain) - 1]
        return (2 if _PRIORITY.match(h) else 3, sub.count(".") * 100 + len(sub), h)

    return sorted(uniq, key=rank)[:max_hosts]


# ---------------------------------------------------------------------------
# DNS (over HTTPS, so no extra dependency and no system resolver quirks)
# ---------------------------------------------------------------------------


def doh_query(name: str, rtype: str, fetch: Optional[Fetch] = None) -> dict:
    fetch = fetch or _default_fetch
    raw = fetch(DOH_URL.format(name=urllib.parse.quote(name), rtype=rtype), {"Accept": "application/dns-json"})
    return json.loads(raw.decode("utf-8"))


@dataclass
class DnsProfile:
    mx_hosts: List[str] = field(default_factory=list)
    dnssec_algorithms: List[str] = field(default_factory=list)
    dnssec_validated: bool = False
    caa_issuers: List[str] = field(default_factory=list)
    mta_sts: bool = False
    errors: List[str] = field(default_factory=list)


def dns_profile(domain: str, fetch: Optional[Fetch] = None) -> DnsProfile:
    p = DnsProfile()

    def answers(rtype: str, name: str = domain) -> List[dict]:
        try:
            resp = doh_query(name, rtype, fetch)
        except Exception as exc:  # noqa: BLE001 - DNS failures are reported, not fatal
            p.errors.append(f"{rtype} lookup failed: {exc}")
            return []
        if rtype == "DNSKEY":
            p.dnssec_validated = bool(resp.get("AD"))
        return [a for a in resp.get("Answer") or [] if isinstance(a, dict)]

    mx = []
    for a in answers("MX"):
        parts = str(a.get("data", "")).split()
        if len(parts) == 2:
            try:
                mx.append((int(parts[0]), parts[1].rstrip(".").lower()))
            except ValueError:
                pass
    p.mx_hosts = [h for _, h in sorted(mx) if h]

    algs = set()
    for a in answers("DNSKEY"):
        parts = str(a.get("data", "")).split()
        if len(parts) >= 3 and parts[2].isdigit():
            n = int(parts[2])
            algs.add(DNSSEC_ALGORITHMS.get(n, f"algorithm {n}"))
    p.dnssec_algorithms = sorted(algs)

    for a in answers("CAA"):
        m = re.search(r'issue(?:wild)?\s+"([^";]*)', str(a.get("data", "")))
        if m and m.group(1):
            p.caa_issuers.append(m.group(1).strip().lower())
    p.caa_issuers = sorted(set(p.caa_issuers))

    p.mta_sts = any("v=stsv1" in str(a.get("data", "")).lower() for a in answers("TXT", f"_mta-sts.{domain}"))
    return p


# ---------------------------------------------------------------------------
# Safety: only probe hosts that resolve to public addresses
# ---------------------------------------------------------------------------


def resolve_public(host: str, allow_private: bool = False) -> Tuple[Optional[str], Optional[str]]:
    """Return (ip, None) if ``host`` resolves to a global address, else (None, reason)."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        return None, f"does not resolve ({exc})"
    for info in infos:
        ip = info[4][0]
        addr = ipaddress.ip_address(ip.split("%")[0])
        if allow_private or addr.is_global:
            return ip, None
    return None, f"resolves only to non-public addresses ({infos[0][4][0]}); skipped"
