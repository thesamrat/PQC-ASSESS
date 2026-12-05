# PQC-ASSESS

**Organisational Post-Quantum Cryptography Readiness Assessment (PORI Framework) + Live TLS/ML-KEM Probe**

Most open-source PQC repositories focus on algorithm libraries or low-level certificate scanners. **PQC-ASSESS** is the organisational assessment layer: it combines a 5-second live TLS 1.3 / hybrid ML-KEM domain probe with a guided readiness scorecard built on the **Post-Quantum Cryptography Organisational Readiness Index (PORI)** (Pandey & Navle, 2026).

> **Important Notice:** Default scoring weights (`config/weights_provisional.yaml`) are provisional equal weights pending empirical PLS-SEM calibration. All outputs are internal decision-support aids, not certified compliance determinations.

---

## Live Zero-Install Web App

Enable GitHub Pages on `/docs` to use the browser-based **Mosca's Theorem Risk Slider**, **2-Minute PORI Lite Scorecard**, and **One-Click Board Brief Exporter** with zero installation and zero telemetry.

---

## Quickstart (CLI)

```bash
git clone https://github.com/<your-username>/PQC-ASSESS.git
cd PQC-ASSESS
pip install -e .
```

### 1. Run a 5-second live TLS 1.3 and hybrid ML-KEM domain probe
```bash
pqc-assess scan cloudflare.com --out scan_evidence.json
```

### 2. Run the 2-minute PORI Lite organisational assessment
```bash
pqc-assess assess --evidence scan_evidence.json --out report.html --save-json t1_baseline.json
```
Add `--full` to use the complete 22-indicator formative instrument.

### 3. Track six-month progress (T1 vs. T2)
```bash
pqc-assess diff --t1 examples/sample_t1.json --t2 examples/sample_t2.json --out progress_report.md
```

---

## How PORI Works

PQC-ASSESS evaluates five formative organisational dimensions on a 0 to 100 scale:

1. **Governance and Strategic Commitment (`GOV`):** named owner, written roadmap, approved budget, board risk tracking.
2. **Cryptographic Visibility (`VIS`):** inventory coverage, automated discovery, classification by confidentiality lifetime.
3. **Technical Agility (`AGI`):** centralised crypto/PKI, TLS 1.3 and hybrid ML-KEM testing, vendor roadmap assessment.
4. **Human Capital (`HUM`):** staff training on NIST FIPS 203/204/205 and access to specialist expertise.
5. **Ecosystem Coordination (`ECO`):** vendor CBOM requests, procurement clauses, and client migration alignment (with dedicated intermediary guidance for IT services firms).

Every report maps your gaps directly to the **December 2026 NSA Advisory (`PP-26-4956`)** and **India's DST Task Force 2026 Quantum-Safe Roadmap**.

---

## Privacy Guarantee

* **100% Local Execution:** Zero analytics, zero telemetry, zero cloud uploads.
* **Optional Research Export:** Run `pqc-assess export-research --input t1.json --out anon.json` to strip all identifiers and free-text notes before contributing anonymised scores to empirical calibration.

---

## Limitations

* The foundational paper proposes the PORI construct and research design without reporting primary empirical survey findings yet.
* Empirical calibration uses non-probability quota sampling (analytical generalisation rather than population-level statistical estimates).
* The six-month follow-up window captures early migration milestones rather than complete multi-year enterprise transitions.

---

## Licensing & Citation

* **Code (`src/`, `tests/`):** Apache License 2.0 (`LICENSE-CODE`)
* **Instrument & Templates (`config/`, `templates/`):** Creative Commons Attribution 4.0 International (`LICENSE-INSTRUMENT`)
* **Citation:** See `CITATION.cff` or use GitHub's "Cite this repository" button.
