# PQC-ASSESS

**Post-quantum readiness for organisations: an inside-out PORI scorecard, and an outside-in quantum-exposure view of any firm's public infrastructure.**

Most open-source PQC projects are algorithm libraries or certificate scanners. PQC-ASSESS is the **organisational layer** on top of them. It measures how ready an organisation is to migrate, checks those answers against technical evidence, and turns the gaps into a prioritised roadmap mapped to current guidance (NSA, CNSA 2.0, NIST, UK NCSC, EU, India DST, CA/B Forum).

It is built on the **Post-Quantum Cryptography Organisational Readiness Index (PORI)**, with an IT-services lens: firms that must migrate their own estate *and* help their clients migrate.

> **Provisional:** default weights (`src/pqc_assess/config/weights_provisional.yaml`) are equal weights pending empirical PLS-SEM calibration. Outputs are decision-support aids, not certified compliance determinations.

---

## What it does

| | |
| --- | --- |
| **Mosca's inequality check** | Are you already exposed to *Harvest Now, Decrypt Later*? (data lifetime X + migration time Y vs. CRQC horizon Z) |
| **PORI scorecard** | 5 dimensions, 10 (Lite) or 24 (Full) indicators, 0-100 scores, readiness tier with a formative floor rule |
| **Evidence check** | Live scans, CycloneDX CBOMs and CSV inventories *corroborate* or *contradict* self-ratings, giving an **evidence-adjusted score** next to the self-reported one |
| **External exposure** | Grade any organisation A–F from public records and normal connections: Harvest-Now-Decrypt-Later exposure, TLS 1.3, certificate agility, mail and DNS, plus sector benchmarks |
| **Live probes** | Pure Python, no OpenSSL needed: TLS 1.3, hybrid ML-KEM groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), certificate key/validity, SMTP STARTTLS, and SSH hybrid KEX (`mlkem768x25519-sha256`, `sntrup761x25519`) |
| **Prioritised roadmap** | 11 actions ranked from item-level gaps, sector, TOE pressures and Mosca exposure, with a crosswalk to frameworks |
| **Regulatory clock** | Days remaining to CNSA 2.0, NIST IR 8547, UK NCSC, EU roadmap and CA/B Forum certificate-lifetime milestones |
| **Progress tracking** | T1 → T2 comparison, like-for-like even when one assessment was Lite and the other Full |
| **Zero telemetry** | CLI and web app run entirely locally; the web app's CSP forbids any network request |

---

## Zero-install web app

Enable GitHub Pages on `/docs` (or open `docs/index.html` directly). The page does the Mosca check, the Lite/Full scorecard, the roadmap and the regulatory clock. It can export a one-page **board brief** and save a JSON file that the CLI reads.

It loads no CDNs, fonts or analytics, and a strict Content-Security-Policy blocks all outbound connections. Answers stay in your browser's local storage.

---

## Quickstart (CLI)

```bash
pip install git+https://github.com/thesamrat/pqc-assess
```

or, for development:

```bash
git clone https://github.com/thesamrat/pqc-assess.git
cd pqc-assess
pip install -e ".[dev]"
```

Requires Python 3.11+. No other tools are needed: the hybrid ML-KEM probe builds its own TLS 1.3 ClientHello, so it works the same on every machine, whatever OpenSSL version is installed.

### 1. Probe the endpoints you own

```bash
pqc-assess scan www.example.com api.example.com:8443 ssh://bastion.example.com --out scan.json
pqc-assess scan --targets-file hosts.txt --ssh --out scan.json   # also probes port 22 on every host
```

Only scan systems you own or are authorised to test.

### 2. See any organisation's external quantum exposure

```bash
pqc-assess exposure example.com -o exposure.html            # web endpoints found via CT logs + DNS
pqc-assess exposure example.com --mail --evidence-out ev.json # also mail servers; save evidence for step 3
pqc-assess benchmark -f sector.txt -o benchmark.html --reports-dir reports/
```

This finds the firm's public host names in Certificate Transparency logs and reads its DNS records (MX, DNSSEC, CAA, MTA-STS). Each public host then gets one ordinary TLS handshake and one hybrid-only ClientHello. The result is an **A–F grade**, a score breakdown, prioritised findings and a per-endpoint table:

| Component | Weight | What it measures |
| --- | ---: | --- |
| Hybrid PQC on web endpoints | 40 | Harvest-Now-Decrypt-Later exposure of HTTPS traffic |
| Hybrid PQC on mail servers | 15 | the same for email in transit (with `--mail`) |
| TLS 1.3 coverage | 20 | whether PQC key exchange is possible at all |
| Certificate automation | 15 | crypto-agility, and readiness for 47-day certificates |
| Hygiene | 10 | valid certificates, CAA, MTA-STS |

Weights live in `src/pqc_assess/config/exposure.yaml`. Inconclusive probes and unreachable mail servers are left out of the score, never counted as failures.

**What it does and does not do:** it uses only public records and the same connections a browser or a sending mail server makes. There is no port scanning and no vulnerability testing. Hosts that resolve to private addresses are skipped, connections are rate-limited, and each report documents its method. It sees only the public edge: internal systems, VPNs and code signing are covered by the PORI assessment below. Mail checks need outbound port 25, which many ISPs block.

`benchmark` compares a list of organisations, for example a sector, and writes a ranked table (`.html`, `.csv`, `.md`, `.json`) plus one report per firm. Set against PORI survey answers, it gives an objective measure of the gap between what firms claim and what they actually run.

### 3. Assess readiness and check it against evidence

```bash
pqc-assess assess                                   # interactive, Lite (10 indicators)
pqc-assess assess --full --ask-evidence             # interactive, Full (24) with evidence levels
pqc-assess template --full -o workshop.json         # blank file to fill in offline
pqc-assess assess -i workshop.json -e scan.json -e cbom.json -e inventory.csv \
                  -o report.html --save-json t1.json
```

Reports can be `.html` (self-contained, print-ready), `.md` or `.json`. Add `--fail-under 50` to make the command exit non-zero when the evidence-adjusted score is too low, for use as a CI or governance gate.

Set `context.owned_domains` in the assessment file so that scans of third-party hosts are never counted as your evidence.

### 4. Track progress

```bash
pqc-assess diff --t1 examples/sample_t1.json --t2 examples/sample_t2.json -o progress.html
```

### Other commands

```bash
pqc-assess items                                    # list all indicators (Lite ones marked)
pqc-assess export-research -i t1.json -o anon.json  # strip identifiers for opt-in calibration research
```

---

## How PORI works

Five formative dimensions, each scored 0 to 100:

1. **Governance & Strategic Commitment (`GOV`):** named owner, phased roadmap, budget, risk-register tracking.
2. **Cryptographic Visibility (`VIS`):** public-key inventory, automated discovery/CBOM, data-lifetime (HNDL) classification, third-party and legacy visibility.
3. **Technical Agility (`AGI`):** centralised crypto, TLS 1.3, vendor roadmaps, PQC performance testing, certificate automation, hybrid ML-KEM key exchange, PQC code/firmware signing.
4. **Human Capital (`HUM`):** FIPS 203/204/205 training, upskilling, specialist access, PQC-aware design.
5. **Ecosystem Coordination (`ECO`):** procurement clauses, vendor CBOMs, client timelines, a client migration playbook (N/A for non-services firms), industry working groups.

**PORI-Lite is a strict subset of PORI-Full**, so an item ID such as `VIS_3` always means the same question. Files from instrument 1.0 are migrated automatically. Run `pqc-assess items` for the full item bank.

**Floor rule:** if Visibility or Governance is below 25, the tier is capped at Tier 2, whatever the overall score. You cannot be "transition-ready" without knowing where your cryptography is or who owns the migration.

### Evidence levels and the evidence-adjusted score

Each answer carries an evidence level: E0 self-report, E1 policy or plan, E2 operational record, E3 automated artefact. **Verification confidence** summarises how well-evidenced the answers are.

When you supply evidence files, PQC-ASSESS checks the answers they relate to:

| Evidence | Checks |
| --- | --- |
| `scan.json` (from `pqc-assess scan`) | `AGI_2` TLS 1.3 coverage · `AGI_6` hybrid ML-KEM on TLS/SSH · `AGI_5` certificate validity (automation) |
| CycloneDX 1.6 CBOM | `VIS_1` inventory · `VIS_2` automated discovery (generating tool); classifies assets by `nistQuantumSecurityLevel`, OID, then name |
| CSV inventory (`system, algorithm, key_size, data_retention_years, auto_rotation`) | `VIS_1`, `VIS_3` retention classification, `AGI_5` rotation; counts systems failing Mosca's inequality |

The checks have three outcomes:
- **Corroborated:** the answer is treated as E3 evidence.
- **Contradicted:** the answer keeps its self-reported value, and the evidence-adjusted score caps it at what the evidence supports.
- **Inconclusive or unreachable:** nothing changes.

---

## Repository layout

```
src/pqc_assess/
  config/        PORI item bank, weights, tiers, action crosswalk + regulatory clock (CC BY 4.0)
  templates/     Markdown and HTML report templates (CC BY 4.0)
  scanner.py     TLS/SSH/SMTP probes · tlsprobe.py  pure-Python hybrid ML-KEM ClientHello probe
  exposure.py    external exposure scoring · discovery.py  CT logs, DNS-over-HTTPS, public-IP guard
  x509lite.py    dependency-free certificate parser
  algorithms.py  quantum-safety classifier · evidence.py  evidence ingestion
  scoring.py     PORI scoring, tiers, actions · comparison.py  T1/T2
docs/            zero-dependency web app (pori-data.js is generated from config/)
examples/        sample assessments, scan set, CBOM and CSV inventory
scripts/build_web.py   regenerates docs/pori-data.js (CI checks it is in sync)
```

To change the instrument or the crosswalk, edit the YAML and run `python scripts/build_web.py`. The test suite checks that the browser and the CLI score identically.

---

## Sources

The regulatory clock and crosswalk live in `src/pqc_assess/config/crosswalk.yaml`, with a source link for every framework. Entries marked `verify: true` (the Dec 2026 NSA advisory step numbering and the India DST milestone years) should be checked against the primary documents before you quote them.

---

## Privacy

* **Local execution:** no analytics, telemetry or uploads, in either the CLI or the web app.
* **External lookups:** only `exposure`/`benchmark` contact third parties: crt.sh for Certificate Transparency and Cloudflare DNS-over-HTTPS, both receiving only the domain being assessed. Use `--no-ct` / `--no-dns` to skip them.
* **Optional research export:** `pqc-assess export-research` removes the organisation name, UUID, exact date, owned domains, client sectors and evidence notes before you contribute anonymised scores to calibration.

---

## Licensing & citation

* **Code (`src/pqc_assess/*.py`, `tests/`, `docs/*.js` except `pori-data.js`):** Apache License 2.0 (`LICENSE-CODE`)
* **Instrument & templates (`src/pqc_assess/config/`, `src/pqc_assess/templates/`, `docs/pori-data.js`):** CC BY 4.0 (`LICENSE-INSTRUMENT`)
* **Citation:** see `CITATION.cff` or GitHub's "Cite this repository" button.
