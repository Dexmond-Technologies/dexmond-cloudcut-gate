# Dexmond CloudCut IaC Gate (`dexmond-cloudcut-gate`)

**Part of [DEXMOND SQUARE](https://dexmond.com/square.html)** — Deterministic **Terraform HCL (AWS, Azure, GCP)** & **Kubernetes YAML** attack-path minimum-cut remediation gate with independent BFS zero-path verification and **SARIF 2.1.0** output.

- **Product & Free In-Browser Min-Cut Solver:** https://dexmond.com/cloudcut.html
- **Zero Dependencies:** Pure Node.js standard library — linear-time brace/YAML scanner that refuses symlinks and YAML anchors/aliases (Billion-Laughs safe).
- **Exact Branch-and-Bound:** Computes the minimum-cost set of controls that severs 100% of attack paths to RDS, S3, Azure Storage/SQL, GCP GCS/CloudSQL, K8s Node Root, and Cluster Secrets, then proves 0 reachable crown jewels via independent BFS.

## Quickstart (GitHub Actions + Code Scanning)

```yaml
name: CloudCut IaC Attack-Path Gate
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
        uses: Dexmond-Technologies/dexmond-cloudcut-gate@v1
        with:
          scan_dir: infra
          api_key: ${{ secrets.DEXMOND_API_KEY }} # optional (Shield Org for hosted E-04 + ML-DSA-65)
          fail_on_paths: 'true'
          sarif_output: dexmond-cloudcut.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: dexmond-cloudcut.sarif
```

## License
MIT — Dexmond Technologies Ltd (Dublin, Ireland, CRO 821095).
