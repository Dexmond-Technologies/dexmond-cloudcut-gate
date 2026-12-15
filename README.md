# Dexmond CloudCut IaC Gate (`dexmond-cloudcut-gate`)

**Part of [DEXMOND SQUARE](https://dexmond.com/square.html)** — Deterministic **Terraform (`.tf` & `.tf.json`)** (AWS, Azure, GCP) & **Kubernetes YAML** security rules engine, PR regression baseline diffing, attack-path minimum-cut remediation gate with independent BFS zero-path verification, and **SARIF 2.1.0** + JSON report output.

- **Product & Free In-Browser Min-Cut Solver:** https://dexmond.com/cloudcut.html
- **Zero Dependencies & Strictly Read-Only:** Pure Node.js 24 standard library — linear-time HCL/JSON/YAML scanner that never runs `terraform apply`, refuses symlinks, workspace escapes, and YAML anchors/aliases (Billion-Laughs safe), and enforces 256 KiB per-file / 1 MiB project caps.
- **Multi-Cloud Rules + Secret Hygiene:** Offline provider-isolated rules for **AWS (`CC-AWS-*`)**, **Azure (`CC-AZR-*`)**, **GCP (`CC-GCP-*`)**, and **redacted hardcoded secret detection (`CC-GEN-SEC-001`)** with CIS, NIST 800-53, and OWASP mappings and exact file/line locations.
- **Exact Branch-and-Bound Min-Cut:** Computes the minimum-cost set of controls that severs 100% of attack paths to RDS, S3, Azure Storage/SQL, GCP GCS/CloudSQL, K8s Node Root, and Cluster Secrets, then proves 0 reachable crown jewels via independent BFS.
- **Hosted API Mode (Optional):** When `api_key` is supplied, invokes `POST /v1/cloudcut/terraform/scan` (with automatic fallback to `POST /v1/execute` `service: 'E-04'`) with FIPS-204 ML-DSA-65 proof receipts and strict API key redaction.

## Quickstart (GitHub Actions + Code Scanning + PR Regression Gate)

```yaml
name: CloudCut IaC Security Gate
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  cloudcut:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Dexmond CloudCut IaC Gate
        uses: Dexmond-Technologies/dexmond-cloudcut-gate@v2
        with:
          scan_dir: infra
          api_key: ${{ secrets.DEXMOND_API_KEY }} # optional (hosted /v1/cloudcut/terraform/scan + ML-DSA-65)
          fail_on_paths: 'true'
          fail_on_findings: 'true'                # opt-in structured findings gate (default: false)
          severity_threshold: high                # critical | high | medium | low
          baseline_file: .cloudcut-baseline.json  # optional prior JSON report for PR diffing
          fail_on_new_only: 'true'                # block only newly introduced regressions
          sarif_output: dexmond-cloudcut.sarif
          report_output: dexmond-cloudcut-report.json

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: dexmond-cloudcut.sarif
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `scan_dir` | `.` | Workspace-relative directory to scan recursively for `.tf`, `.tf.json`, and K8s `.yaml`/`.yml` |
| `api_key` | `''` | Optional Dexmond Shield Org API key (`dx_live_...`) for hosted `/v1/cloudcut/terraform/scan` (with E-04 fallback) |
| `api_url` | `https://api.dexmond.com` | Dexmond Unified API base URL (HTTPS required; loopback HTTP allowed for local dev) |
| `fail_on_paths` | `'true'` | Fail when active attack paths to crown jewels > 0 |
| `fail_on_findings` | `'false'` | Fail when structured findings meet or exceed `severity_threshold` |
| `severity_threshold` | `'high'` | Minimum finding severity to fail on (`critical` \| `high` \| `medium` \| `low`) |
| `baseline_file` | `''` | Optional workspace-relative prior CloudCut JSON report/findings baseline for PR regression diffing |
| `fail_on_new_only` | `'false'` | When `baseline_file` is set and `fail_on_findings: 'true'`, fail only on newly introduced findings |
| `sarif_output` | `dexmond-cloudcut.sarif` | Output path for SARIF 2.1.0 report (attack-path cuts + multi-cloud findings) |
| `report_output` | `dexmond-cloudcut-report.json` | Output path for full JSON report (usable as a future `baseline_file`) |
| `sign_receipt` | `'true'` | Request FIPS-204 ML-DSA-65 + Ed25519 receipt in hosted mode |

## Outputs

| Output | Description |
|---|---|
| `attack_paths_count` | Number of active attack paths reaching crown jewels |
| `min_cut_fixes` | Minimum number of remediations required to sever 100% of remediable paths |
| `zero_paths_proven` | `true` when independent BFS proves 0 crown jewels remain reachable post-fix |
| `sarif_file` | Workspace path to generated SARIF 2.1.0 report |
| `findings_count` | Total structured multi-cloud findings detected |
| `new_findings_count` | Newly introduced findings relative to `baseline_file` (or total findings if no baseline) |
| `critical_count` | Count of `critical` structured findings |
| `high_count` | Count of `high` structured findings |
| `report_file` | Workspace path to generated JSON report |

> **Compliance Disclaimer:** Static Terraform analysis maps findings to CIS, NIST 800-53, and OWASP guidance for engineering remediation. Passing a CloudCut scan does NOT constitute formal regulatory or compliance certification (e.g., SOC 2, ISO 27001, PCI-DSS, HIPAA).

## License
MIT — Dexmond Technologies Ltd (Dublin, Ireland, CRO 821095).
