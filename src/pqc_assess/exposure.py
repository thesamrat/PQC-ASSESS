"""External Quantum Exposure assessment of a firm's public infrastructure.

Combines passive discovery (Certificate Transparency, DNS) with the same
connections a browser or mail server makes (one TLS handshake and one
hybrid-only ClientHello per endpoint), then scores how exposed the firm's
public cryptography is to quantum attacks, today and in the future.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, Field

from pqc_assess import __version__
from pqc_assess.discovery import (
    DnsProfile,
    Fetch,
    ct_hosts,
    dns_profile,
    normalise_domain,
    resolve_public,
    select_hosts,
)
from pqc_assess.instrument import load_config
from pqc_assess.models import ScanResult, ScanSet
from pqc_assess.scanner import Target, scan_targets

Severity = Literal["critical", "high", "medium", "low", "info", "good"]
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "good": 5}


class Finding(BaseModel):
    severity: Severity
    title: str
    detail: str = ""
    hosts: List[str] = Field(default_factory=list)


class ComponentScore(BaseModel):
    key: str
    label: str
    weight: float
    score: Optional[float] = None  # None = nothing to measure
    detail: str = ""
    why: str = ""


class ExposureReport(BaseModel):
    domain: str
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    tool_version: str = __version__
    config_version: str = ""
    score: Optional[float] = None
    grade: str = "N/A"
    grade_label: str = "No reachable public endpoints"
    components: List[ComponentScore] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
    metrics: Dict[str, object] = Field(default_factory=dict)
    hosts_selected: List[str] = Field(default_factory=list)
    hosts_skipped: List[Tuple[str, str]] = Field(default_factory=list)
    ct_names_found: Optional[int] = None
    dns: Dict[str, object] = Field(default_factory=dict)
    results: List[ScanResult] = Field(default_factory=list)
    methodology: List[str] = Field(default_factory=list)

    def scan_set(self) -> ScanSet:
        """Scan results in the format `pqc-assess assess --evidence` accepts."""
        return ScanSet(results=self.results)


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


def _pct(n: int, d: int) -> Optional[float]:
    return round(100.0 * n / d, 1) if d else None


def compute_exposure(
    domain: str,
    results: List[ScanResult],
    dns: Optional[DnsProfile] = None,
    mail_checked: bool = False,
    config_dir: Optional[Path] = None,
) -> Tuple[List[ComponentScore], Optional[float], str, str, List[Finding], Dict[str, object]]:
    cfg = load_config("exposure.yaml", config_dir)
    comp_cfg = cfg["components"]
    max_days = int(cfg.get("automated_cert_max_days", 100))
    pen = cfg["hygiene_penalties"]

    reachable = [r for r in results if r.reachable and r.protocol == "tls"]
    web = [r for r in reachable if r.role == "web"]
    mail = [r for r in reachable if r.role == "mail"]
    findings: List[Finding] = []

    def hybrid_split(rs: List[ScanResult]) -> Tuple[List[ScanResult], List[ScanResult], List[ScanResult]]:
        yes = [r for r in rs if r.hybrid_pqc_supported is True]
        no = [r for r in rs if r.hybrid_pqc_supported is False]
        unk = [r for r in rs if r.hybrid_pqc_supported is None]
        return yes, no, unk

    def ep(r: ScanResult) -> str:
        return r.host if r.port in (443, 25) else f"{r.host}:{r.port}"

    w_yes, w_no, w_unk = hybrid_split(web)
    m_yes, m_no, m_unk = hybrid_split(mail)
    tls13 = [r for r in reachable if r.tls13_supported]
    with_cert = [r for r in reachable if r.cert_validity_days is not None]
    automated = [r for r in with_cert if r.cert_validity_days <= max_days]

    scores: Dict[str, Tuple[Optional[float], str]] = {
        "hndl_web": (_pct(len(w_yes), len(w_yes) + len(w_no)),
                     f"{len(w_yes)}/{len(w_yes) + len(w_no)} web endpoints offer hybrid ML-KEM"),
        "hndl_mail": (_pct(len(m_yes), len(m_yes) + len(m_no)) if mail_checked else None,
                      f"{len(m_yes)}/{len(m_yes) + len(m_no)} mail servers offer hybrid ML-KEM" if mail_checked else "not checked"),
        "tls13": (_pct(len(tls13), len(reachable)), f"{len(tls13)}/{len(reachable)} endpoints negotiate TLS 1.3"),
        "cert_agility": (_pct(len(automated), len(with_cert)),
                         f"{len(automated)}/{len(with_cert)} certificates valid for <= {max_days} days"),
    }

    # Hygiene
    hygiene = 100.0
    endpoint_pen = 0.0
    unverified = [r for r in reachable if r.cert_verified is False]
    expiring = [r for r in reachable if r.cert_days_remaining is not None and r.cert_days_remaining < 14]
    endpoint_pen += pen["cert_not_verified"] * len(unverified) + pen["cert_expiring_14d"] * len(expiring)
    hygiene -= min(endpoint_pen, pen["max_endpoint_penalty"])
    hyg_notes = []
    dns_ok = dns is not None and not any("CAA" in e for e in dns.errors)
    if dns_ok and not dns.caa_issuers:
        hygiene -= pen["no_caa"]
        hyg_notes.append("no CAA record")
    if dns is not None and dns.mx_hosts and not dns.mta_sts:
        hygiene -= pen["no_mta_sts_with_mx"]
        hyg_notes.append("no MTA-STS")
    if unverified:
        hyg_notes.append(f"{len(unverified)} unverifiable certificate(s)")
    if expiring:
        hyg_notes.append(f"{len(expiring)} certificate(s) expiring within 14 days")
    scores["hygiene"] = (max(0.0, hygiene) if reachable else None, ", ".join(hyg_notes) or "no issues found")

    components = [
        ComponentScore(key=k, label=c["label"], weight=float(c["weight"]), score=scores[k][0],
                       detail=scores[k][1], why=c.get("why", ""))
        for k, c in comp_cfg.items()
    ]
    measured = [c for c in components if c.score is not None]
    total = None
    grade, grade_label = "N/A", "No reachable public endpoints"
    if web or mail:
        wsum = sum(c.weight for c in measured)
        total = round(sum(c.weight * c.score for c in measured) / wsum, 1) if wsum else None
        if total is not None:
            g = next(g for g in sorted(cfg["grades"], key=lambda g: -g["min"]) if total >= g["min"])
            grade, grade_label = g["grade"], g["label"]

    # ---- Findings -----------------------------------------------------------
    if w_no:
        sev: Severity = "critical" if not w_yes else "high"
        findings.append(Finding(
            severity=sev,
            title=f"Harvest-Now-Decrypt-Later exposure on {len(w_no)} of {len(w_yes) + len(w_no)} web endpoints",
            detail="These endpoints refuse hybrid ML-KEM key exchange, so encrypted traffic recorded today can be "
                   "decrypted once a cryptographically relevant quantum computer exists. Enabling X25519MLKEM768 "
                   "(default in OpenSSL 3.5, major CDNs and load balancers) fixes this without new certificates.",
            hosts=[ep(r) for r in w_no],
        ))
    if w_yes:
        findings.append(Finding(
            severity="good",
            title=f"{len(w_yes)} web endpoint(s) already use hybrid post-quantum key exchange",
            detail="Groups negotiated: " + ", ".join(sorted({r.hybrid_pqc_group or "?" for r in w_yes})),
            hosts=[ep(r) for r in w_yes],
        ))
    no_starttls = [r for r in mail if any("No STARTTLS" in n for n in r.notes)]
    if no_starttls:
        findings.append(Finding(
            severity="critical", title="Mail servers accept email without any encryption",
            detail="STARTTLS is not offered, so email in transit is readable today, not just after quantum computers.",
            hosts=[ep(r) for r in no_starttls],
        ))
    mail_no_hybrid = [r for r in m_no if r not in no_starttls]
    if mail_no_hybrid:
        findings.append(Finding(
            severity="high", title=f"{len(mail_no_hybrid)} mail server(s) without hybrid key exchange",
            detail="Server-to-server email is long-lived and valuable: a prime Harvest-Now-Decrypt-Later target.",
            hosts=[ep(r) for r in mail_no_hybrid],
        ))
    if m_yes:
        findings.append(Finding(severity="good", title=f"{len(m_yes)} mail server(s) offer hybrid key exchange",
                                hosts=[ep(r) for r in m_yes]))
    old_tls = [r for r in reachable if not r.tls13_supported and not any("No STARTTLS" in n for n in r.notes)]
    if old_tls:
        findings.append(Finding(
            severity="medium", title=f"{len(old_tls)} endpoint(s) cannot negotiate TLS 1.3",
            detail="Post-quantum key exchange requires TLS 1.3; these need a software or appliance upgrade, "
                   "not just a configuration change.",
            hosts=[f"{ep(r)} ({r.tls_version})" for r in old_tls],
        ))
    long_certs = [r for r in with_cert if r.cert_validity_days > 200]
    if long_certs:
        findings.append(Finding(
            severity="medium", title=f"{len(long_certs)} certificate(s) issued for more than 200 days",
            detail="Suggests manual renewal. Public TLS certificates are limited to 100 days from 15 Mar 2027 and "
                   "47 days from 15 Mar 2029 (CA/B Forum SC-081); automation is also what makes a later move "
                   "to PQC certificates feasible.",
            hosts=[f"{ep(r)} ({r.cert_validity_days}d)" for r in long_certs],
        ))
    if unverified:
        findings.append(Finding(severity="low", title="Certificates that do not verify",
                                hosts=[ep(r) for r in unverified]))
    if expiring:
        findings.append(Finding(severity="low", title="Certificates expiring within 14 days",
                                hosts=[f"{ep(r)} ({r.cert_days_remaining}d)" for r in expiring]))
    vuln_certs = [r for r in reachable if r.quantum_vulnerable_cert]
    if vuln_certs:
        keys = Counter(f"{r.cert_key_type} {r.cert_key_bits or ''}".strip() for r in vuln_certs)
        findings.append(Finding(
            severity="info",
            title=f"{len(vuln_certs)} certificate(s) use quantum-vulnerable keys",
            detail="Key types: " + ", ".join(f"{k} x{v}" for k, v in keys.most_common()) + ". Expected for now: "
                   "public CAs do not yet issue ML-DSA certificates. Authentication is only at risk once a quantum "
                   "computer exists (no harvest-now risk), so prioritise key exchange first.",
        ))
    if dns is not None:
        if dns.dnssec_algorithms:
            findings.append(Finding(
                severity="info", title="DNSSEC is signed with quantum-vulnerable algorithms",
                detail=", ".join(dns.dnssec_algorithms) + ". No PQC DNSSEC algorithm is standardised yet; track it.",
            ))
        if dns_ok and not dns.caa_issuers:
            findings.append(Finding(severity="low", title="No CAA record",
                                    detail="Any CA may issue certificates for this domain; CAA also documents "
                                           "which CAs your PQC certificate roadmap depends on."))
        if dns.mx_hosts and not dns.mta_sts:
            findings.append(Finding(severity="low", title="No MTA-STS policy",
                                    detail="Mail encryption between servers can be silently downgraded."))
    mail_unreachable = [r for r in results if r.role == "mail" and not r.reachable]
    if mail_checked and mail_unreachable and not mail:
        findings.append(Finding(
            severity="info", title="Mail servers could not be reached on port 25",
            detail="Outbound port 25 is often blocked by ISPs and cloud providers; run from a network that allows "
                   "SMTP to include mail in the score. Mail was excluded rather than counted as a failure.",
            hosts=[ep(r) for r in mail_unreachable],
        ))
    inconclusive = [r for r in reachable if r.hybrid_pqc_supported is None and r not in no_starttls]
    if inconclusive:
        findings.append(Finding(severity="info", title=f"Hybrid probe inconclusive on {len(inconclusive)} endpoint(s)",
                                detail="Excluded from the score rather than counted as failures.",
                                hosts=[ep(r) for r in inconclusive]))
    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])

    issuers = Counter((r.cert_issuer or "unknown").split(", ")[-1] for r in with_cert)
    metrics: Dict[str, object] = {
        "endpoints_probed": len(results),
        "endpoints_reachable": len(reachable),
        "web_hybrid_pct": _pct(len(w_yes), len(w_yes) + len(w_no)),
        "mail_hybrid_pct": _pct(len(m_yes), len(m_yes) + len(m_no)) if mail_checked else None,
        "tls13_pct": _pct(len(tls13), len(reachable)),
        "cert_automated_pct": _pct(len(automated), len(with_cert)),
        "max_cert_validity_days": max((r.cert_validity_days for r in with_cert), default=None),
        "certificate_issuers": dict(issuers.most_common()),
        "hybrid_inconclusive": len(inconclusive),
    }
    return components, total, grade, grade_label, findings, metrics


METHODOLOGY = [
    "Host names come from public Certificate Transparency logs (crt.sh) and DNS; no port scanning is performed.",
    "Each selected host receives the same connections a browser makes on port 443: one standard TLS handshake "
    "(version and certificate) and one TLS 1.3 ClientHello offering only hybrid ML-KEM groups, closed after the "
    "server's first reply. No keys are derived and no data is requested.",
    "Mail servers (if enabled) receive the same probes after a standard SMTP EHLO/STARTTLS exchange, as any "
    "sending mail server would perform.",
    "Hosts that resolve only to private or reserved addresses are skipped.",
    "Only the public edge is visible: internal systems, VPNs, code signing and data at rest are out of scope. "
    "Use the PORI assessment for those.",
    "Scores are provisional and indicative, not a certification or penetration test.",
]


def assess_exposure(
    domain: str,
    max_hosts: int = 15,
    use_ct: bool = True,
    use_dns: bool = True,
    extra_hosts: Optional[List[str]] = None,
    check_mail: bool = False,
    allow_private: bool = False,
    timeout: float = 8.0,
    workers: int = 4,
    fetch: Optional[Fetch] = None,
    resolver: Optional[Callable[[str, bool], Tuple[Optional[str], Optional[str]]]] = None,
    scanner: Optional[Callable[..., ScanSet]] = None,
    progress: Optional[Callable[[str], None]] = None,
) -> ExposureReport:
    domain = normalise_domain(domain)
    resolver = resolver or resolve_public
    scanner = scanner or scan_targets
    say = progress or (lambda _m: None)
    report = ExposureReport(domain=domain, config_version=load_config("exposure.yaml")["version"],
                            methodology=list(METHODOLOGY))

    candidates: List[str] = [normalise_domain(h) if "." in h else h for h in (extra_hosts or [])]
    if use_ct:
        say("Reading Certificate Transparency logs...")
        try:
            names = ct_hosts(domain, fetch)
            report.ct_names_found = len(names)
            candidates += names
        except Exception as exc:  # noqa: BLE001 - CT outages must not stop the assessment
            report.methodology.append(f"Certificate Transparency lookup failed ({exc}); used apex/www/extra hosts only.")

    dns: Optional[DnsProfile] = None
    if use_dns:
        say("Querying DNS (MX, DNSKEY, CAA, MTA-STS)...")
        dns = dns_profile(domain, fetch)
        report.dns = asdict(dns)

    targets: List[Target] = []
    say("Resolving hosts...")
    for host in select_hosts(domain, candidates, max_hosts):
        ip, reason = resolver(host, allow_private)
        if ip is None:
            report.hosts_skipped.append((host, reason or "unresolvable"))
            continue
        report.hosts_selected.append(host)
        targets.append(Target(host=host, port=443, protocol="tls"))
    if check_mail and dns is not None:
        for mx in dns.mx_hosts[:3]:
            ip, reason = resolver(mx, allow_private)
            if ip is None:
                report.hosts_skipped.append((mx, reason or "unresolvable"))
                continue
            targets.append(Target(host=mx, port=25, protocol="smtp"))

    say(f"Probing {len(targets)} endpoint(s)...")
    scan = scanner(targets, timeout=timeout, workers=workers) if targets else ScanSet()
    # Hosts with nothing listening on 443 (e.g. mail-only names) are not findings.
    report.results = [r for r in scan.results if r.reachable or r.role == "mail"]
    unreachable = [r.host for r in scan.results if not r.reachable and r.role != "mail"]
    if unreachable:
        report.hosts_skipped += [(h, "no HTTPS service reachable") for h in unreachable]

    (report.components, report.score, report.grade, report.grade_label,
     report.findings, report.metrics) = compute_exposure(domain, report.results, dns, mail_checked=check_mail)
    return report


def benchmark_rows(reports: List[ExposureReport]) -> List[Dict[str, object]]:
    rows = []
    for r in sorted(reports, key=lambda x: (x.score is None, -(x.score or 0))):
        rows.append({
            "domain": r.domain,
            "score": r.score,
            "grade": r.grade,
            "web_hybrid_pct": r.metrics.get("web_hybrid_pct"),
            "tls13_pct": r.metrics.get("tls13_pct"),
            "cert_automated_pct": r.metrics.get("cert_automated_pct"),
            "mail_hybrid_pct": r.metrics.get("mail_hybrid_pct"),
            "endpoints": r.metrics.get("endpoints_reachable", 0),
            "critical_findings": sum(1 for f in r.findings if f.severity == "critical"),
        })
    return rows
