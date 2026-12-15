import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  solveLocalCloudCut,
  buildSarif,
  validateApiUrl,
  validateSeverityThreshold,
  safeWriteFileSync,
  collectIacFiles,
  scanTerraformFindings,
  compareAgainstBaseline,
  evaluateGate,
  runHosted,
  buildStepSummaryMarkdown,
  scrubSecrets,
  COMPLIANCE_DISCLAIMER,
} from './run.mjs';

const RUN_MJS_PATH = path.join(path.dirname(fileURLToPath(import.meta.url)), 'run.mjs');

/* ============================================================================
 * Preserved v1 Core Tests
 * ============================================================================ */

test('cloudcut-gate finds exact min-cut over exposed AWS Terraform + K8s RBAC and proves 0 post-fix paths via BFS', () => {
  const terraform_hcl = `
resource "aws_security_group" "public_sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_instance" "bastion" {
  vpc_security_group_ids = [aws_security_group.public_sg.id]
  iam_instance_profile   = aws_iam_instance_profile.admin_role.name
}
resource "aws_iam_role_policy" "admin_policy" {
  role = aws_iam_role.admin_role.id
  policy = "{\\"Action\\": \\"*\\", \\"Resource\\": \\"*\\"}"
}
resource "aws_db_instance" "prod_pg" {
  publicly_accessible    = true
  vpc_security_group_ids = [aws_security_group.public_sg.id]
}
`;
  const kubernetes_yaml = `
apiVersion: v1
kind: Service
metadata:
  name: api-gw
spec:
  type: LoadBalancer
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api-gw
spec:
  template:
    spec:
      serviceAccountName: ops-sa
      containers:
        - name: app
          securityContext:
            privileged: true
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: ops-admin-binding
roleRef:
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: ops-sa
`;

  const rep = solveLocalCloudCut({ terraform_hcl, kubernetes_yaml });
  assert.ok(rep.attack_paths.total_found >= 4, `Expected >=4 attack paths, got ${rep.attack_paths.total_found}`);
  assert.ok(rep.remediation_plan.fix_count >= 2);
  assert.equal(rep.verification_proof.independent_bfs_executed, true);
  assert.equal(rep.verification_proof.zero_attack_paths_proven, true);
  assert.ok(rep.findings.length >= 4, `Expected structured findings alongside attack paths, got ${rep.findings.length}`);
  assert.equal(rep.compliance_disclaimer, COMPLIANCE_DISCLAIMER);

  const sarif = buildSarif(rep, 'infra');
  assert.equal(sarif.version, '2.1.0');
  const cutResults = sarif.runs[0].results.filter((r) => r.ruleId.startsWith('CLOUDCUT_'));
  const findingResults = sarif.runs[0].results.filter((r) => r.ruleId.startsWith('CC-'));
  assert.equal(cutResults.length, rep.remediation_plan.fix_count);
  assert.equal(findingResults.length, rep.findings.length);
  assert.equal(sarif.runs[0].results.length, rep.remediation_plan.fix_count + rep.findings.length);
});

test('cloudcut-gate refuses YAML anchors/aliases (Billion Laughs protection)', () => {
  assert.throws(
    () => solveLocalCloudCut({ kubernetes_yaml: 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: &a evil\n  other: *a' }),
    /YAML anchors/
  );

  // Also verify file-based workspace collection refuses a K8s YAML bomb
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dx-cloudcut-yamlbomb-'));
  try {
    fs.writeFileSync(
      path.join(tmpDir, 'bomb.yaml'),
      'apiVersion: v1\nkind: Pod\nmetadata:\n  name: &a lol\n  labels:\n    x: *a\n',
      'utf8'
    );
    assert.throws(() => collectIacFiles(tmpDir, tmpDir), /YAML anchors/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('cloudcut-gate enforces HTTPS api_url and refuses symlink SARIF clobber', () => {
  assert.equal(validateApiUrl('https://api.dexmond.com/'), 'https://api.dexmond.com');
  assert.equal(validateApiUrl('http://127.0.0.1:8787'), 'http://127.0.0.1:8787');
  assert.throws(() => validateApiUrl('http://evil.example.com'), /Refusing non-HTTPS/);
  assert.throws(() => validateApiUrl('https://user:pass@api.dexmond.com'), /embedded credentials/);
  assert.throws(() => validateApiUrl('https://api.dexmond.com?x=1'), /query string/);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dx-cloudcut-sec-'));
  try {
    const target = path.join(tmpDir, 'victim.txt');
    const sym = path.join(tmpDir, 'out.sarif');
    fs.writeFileSync(target, 'keep-intact', 'utf8');
    fs.symlinkSync(target, sym);
    assert.throws(() => safeWriteFileSync(sym, '{}', tmpDir), /Refusing to overwrite symlink/);
    assert.equal(fs.readFileSync(target, 'utf8'), 'keep-intact');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

/* ============================================================================
 * New v2 Tests: Multi-File .tf + .tf.json, Multi-Cloud Rules, Redaction,
 * Baseline Regression Diff, Severity Threshold, Symlinks, Caps & Hosted Mode
 * ============================================================================ */

test('cloudcut-gate parses .tf.json files for both attack-path solving and structured AWS findings', () => {
  const tfJson = JSON.stringify({
    resource: {
      aws_s3_bucket: {
        public_exports: {
          bucket: 'corp-public-exports',
          acl: 'public-read',
        },
      },
      aws_db_instance: {
        analytics_db: {
          publicly_accessible: true,
          storage_encrypted: false,
        },
      },
      aws_iam_role: {
        open_role: {
          assume_role_policy: JSON.stringify({
            Version: '2012-10-17',
            Statement: [{ Effect: 'Allow', Principal: '*', Action: 'sts:AssumeRole' }],
          }),
        },
      },
    },
  }, null, 2);

  const rep = solveLocalCloudCut({
    terraform_files: [{ path: 'infra/prod.tf.json', format: 'json', content: tfJson }],
  });

  assert.ok(rep.attack_paths.total_found >= 2, `Expected >=2 attack paths from .tf.json, got ${rep.attack_paths.total_found}`);
  assert.equal(rep.verification_proof.zero_attack_paths_proven, true);

  const ruleIds = new Set(rep.findings.map((f) => f.rule_id));
  assert.ok(ruleIds.has('CC-AWS-STG-001'), 'Expected CC-AWS-STG-001 on public S3 .tf.json');
  assert.ok(ruleIds.has('CC-AWS-DB-001'), 'Expected CC-AWS-DB-001 on public RDS .tf.json');
  assert.ok(ruleIds.has('CC-AWS-DB-002'), 'Expected CC-AWS-DB-002 on unencrypted RDS .tf.json');
  assert.ok(ruleIds.has('CC-AWS-IAM-002'), 'Expected CC-AWS-IAM-002 on wildcard trust policy .tf.json');
  for (const f of rep.findings) {
    assert.equal(f.file, 'infra/prod.tf.json');
    assert.ok(f.line >= 1);
    assert.ok(f.standards.cis.length > 0 || f.standards.nist_800_53.length > 0);
  }
});

test('cloudcut-gate detects structured multi-cloud findings across AWS, Azure, and GCP with CIS/NIST/OWASP tags', () => {
  const files = [
    {
      path: 'aws/main.tf',
      format: 'hcl',
      content: `
resource "aws_s3_bucket" "safe_with_pab" {
  bucket = "corp-safe-bucket"
}
resource "aws_s3_bucket_public_access_block" "safe_pab" {
  bucket                  = aws_s3_bucket.safe_with_pab.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_kms_key" "app_key" {
  description = "no rotation"
}
resource "aws_ebs_volume" "unencrypted_vol" {
  availability_zone = "eu-west-1a"
  size              = 40
}
`,
    },
    {
      path: 'azure/main.tf',
      format: 'hcl',
      content: `
resource "azurerm_network_security_group" "web_nsg" {
  security_rule {
    name                       = "allow-ssh"
    direction                  = "Inbound"
    access                     = "Allow"
    source_address_prefix      = "Internet"
    destination_port_range     = "22"
  }
}
resource "azurerm_storage_account" "blobs" {
  allow_nested_items_to_be_public = true
  enable_https_traffic_only       = false
  min_tls_version                 = "TLS1_0"
}
resource "azurerm_mssql_server" "sql" {
  public_network_access_enabled = true
}
resource "azurerm_key_vault" "kv" {
  public_network_access_enabled = true
  purge_protection_enabled      = false
}
resource "azurerm_kubernetes_cluster" "aks" {
  role_based_access_control_enabled = false
}
resource "azurerm_linux_virtual_machine" "vm" {
  disable_password_authentication = false
}
resource "azurerm_role_assignment" "owner_grant" {
  role_definition_name = "Owner"
}
`,
    },
    {
      path: 'gcp/main.tf',
      format: 'hcl',
      content: `
resource "google_compute_firewall" "allow_all_ssh" {
  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22", "3389"]
  }
}
resource "google_storage_bucket" "data_lake" {
  name                        = "corp-lake"
  uniform_bucket_level_access = false
}
resource "google_storage_bucket_iam_binding" "public_lake" {
  bucket  = google_storage_bucket.data_lake.name
  role    = "roles/storage.objectViewer"
  members = ["allUsers"]
}
resource "google_sql_database_instance" "pg" {
  settings {
    ip_configuration {
      ipv4_enabled = true
      require_ssl  = false
      authorized_networks {
        value = "0.0.0.0/0"
      }
    }
  }
}
resource "google_project_iam_member" "owner_bind" {
  role   = "roles/owner"
  member = "user:dev@example.com"
}
resource "google_compute_instance" "app_vm" {
  service_account {
    scopes = ["cloud-platform"]
  }
  shielded_instance_config {
    enable_secure_boot = false
  }
}
resource "google_container_cluster" "gke" {
  enable_legacy_abac = true
}
`,
    },
  ];

  const { findings } = scanTerraformFindings({ terraform_files: files });
  const ruleIds = new Set(findings.map((f) => f.rule_id));

  // Cross-file AWS PAB check: safe_with_pab has a PAB so CC-AWS-STG-002 should NOT fire for it
  assert.equal(findings.some((f) => f.rule_id === 'CC-AWS-STG-002' && f.resource === 'aws_s3_bucket.safe_with_pab'), false);
  assert.ok(ruleIds.has('CC-AWS-SEC-001'));
  assert.ok(ruleIds.has('CC-AWS-STG-003'));

  // Azure rules
  for (const id of [
    'CC-AZR-NET-001', 'CC-AZR-STG-001', 'CC-AZR-STG-002', 'CC-AZR-STG-003',
    'CC-AZR-DB-001', 'CC-AZR-SEC-001', 'CC-AZR-SEC-002', 'CC-AZR-CMP-001',
    'CC-AZR-CMP-002', 'CC-AZR-IAM-001',
  ]) {
    assert.ok(ruleIds.has(id), `Expected Azure rule ${id}`);
  }

  // GCP rules
  for (const id of [
    'CC-GCP-NET-001', 'CC-GCP-STG-001', 'CC-GCP-STG-002', 'CC-GCP-DB-001',
    'CC-GCP-DB-002', 'CC-GCP-IAM-001', 'CC-GCP-CMP-001', 'CC-GCP-CMP-002',
    'CC-GCP-CMP-003', 'CC-GCP-CMP-004',
  ]) {
    assert.ok(ruleIds.has(id), `Expected GCP rule ${id}`);
  }

  // Check SARIF includes CIS/NIST/OWASP properties and unique rule IDs
  const rep = solveLocalCloudCut({ terraform_files: files });
  const sarif = buildSarif(rep, '.');
  const ruleIdList = sarif.runs[0].tool.driver.rules.map((r) => r.id);
  assert.equal(new Set(ruleIdList).size, ruleIdList.length, 'SARIF driver.rules IDs must be unique');
  const azrRule = sarif.runs[0].tool.driver.rules.find((r) => r.id === 'CC-AZR-IAM-001');
  assert.ok(azrRule.properties.cis.includes('CIS Azure 1.21'));
  assert.ok(azrRule.properties.nist_800_53.includes('AC-6'));
  assert.ok(azrRule.properties.owasp.length > 0);
});

test('cloudcut-gate detects hardcoded secrets (CC-GEN-SEC-001) and redacts all secret literals in findings, SARIF, and Step Summary', () => {
  // Dynamically assembled synthetic fixtures (never real credentials)
  const syntheticDbPass = ['Synthetic', 'DbPass', '987654!'].join('_');
  const syntheticAwsId = ['AKIA', '000000000000TEST'].join('');
  const syntheticToken = ['dx', 'live', 'synthetic_fixture_1234567890'].join('_');

  const hcl = `
resource "aws_db_instance" "prod" {
  identifier        = "prod-db"
  password          = "${syntheticDbPass}"
  storage_encrypted = true
}
resource "aws_lambda_function" "fn" {
  environment {
    variables = {
      AWS_ACCESS = "${syntheticAwsId}"
      DEX_KEY    = "${syntheticToken}"
    }
  }
}
`;
  const rep = solveLocalCloudCut({ terraform_hcl: hcl });
  const secFindings = rep.findings.filter((f) => f.rule_id === 'CC-GEN-SEC-001');
  assert.equal(secFindings.length, 3, `Expected 3 CC-GEN-SEC-001 findings (top-level + nested map vars), got ${secFindings.length}`);
  assert.equal(secFindings[0].severity, 'critical');

  const sarif = buildSarif(rep, 'infra');
  const summary = buildStepSummaryMarkdown(rep, ['main.tf'], { enabled: false });
  const serialized = JSON.stringify({ rep, sarif, summary });

  assert.equal(serialized.includes(syntheticDbPass), false, 'Hardcoded DB password MUST NOT leak into report/SARIF/summary');
  assert.equal(serialized.includes(syntheticAwsId), false, 'AWS key ID fixture MUST NOT leak into report/SARIF/summary');
  assert.equal(serialized.includes(syntheticToken), false, 'API token fixture MUST NOT leak into report/SARIF/summary');
  assert.ok(serialized.includes('[REDACTED_SECRET]'));
});

test('cloudcut-gate PR baseline regression diff and configurable severity_threshold gate', () => {
  const baselineHcl = `
resource "aws_kms_key" "legacy_key" {
  description = "existing medium finding"
}
resource "aws_ebs_volume" "legacy_vol" {
  availability_zone = "eu-west-1a"
}
`;
  const prHcl = `
${baselineHcl}
resource "aws_db_instance" "new_unencrypted_db" {
  publicly_accessible = false
  storage_encrypted   = false
}
`;

  const baseRep = solveLocalCloudCut({ terraform_hcl: baselineHcl });
  const prRep = solveLocalCloudCut({ terraform_hcl: prHcl });

  // Diff PR against baseline
  const diff = compareAgainstBaseline(prRep.findings, baseRep);
  assert.equal(diff.existing_findings_count, baseRep.findings.length);
  assert.equal(diff.new_findings_count, 1);
  assert.equal(diff.new_findings[0].rule_id, 'CC-AWS-DB-002');
  assert.equal(diff.new_findings[0].severity, 'high');
  assert.equal(diff.new_findings[0].regression_status, 'new');
  assert.equal(diff.resolved_findings_count, 0);

  const annotatedRep = { ...prRep, findings: diff.findings };

  // 1. fail_on_new_only=true + severity_threshold=high => FAILS because new CC-AWS-DB-002 is high
  const gateFailHigh = evaluateGate({
    report: annotatedRep,
    failOnPaths: false,
    failOnFindings: true,
    severityThreshold: 'high',
    failOnNewOnly: true,
    baselineEnabled: true,
  });
  assert.equal(gateFailHigh.passed, false);
  assert.equal(gateFailHigh.thresholdViolations.length, 1);

  // 2. fail_on_new_only=true + severity_threshold=critical => PASSES because new finding is only high
  const gatePassCritical = evaluateGate({
    report: annotatedRep,
    failOnPaths: false,
    failOnFindings: true,
    severityThreshold: 'critical',
    failOnNewOnly: true,
    baselineEnabled: true,
  });
  assert.equal(gatePassCritical.passed, true);

  // 3. Re-scanning baseline against itself with fail_on_new_only=true => PASSES (0 new findings)
  const sameDiff = compareAgainstBaseline(baseRep.findings, baseRep);
  assert.equal(sameDiff.new_findings_count, 0);
  const gateNoRegression = evaluateGate({
    report: { ...baseRep, findings: sameDiff.findings },
    failOnPaths: false,
    failOnFindings: true,
    severityThreshold: 'low',
    failOnNewOnly: true,
    baselineEnabled: true,
  });
  assert.equal(gateNoRegression.passed, true);

  // 4. Backwards compatibility: fail_on_findings=false passes when attack_paths=0
  const gateBackCompat = evaluateGate({
    report: annotatedRep,
    failOnPaths: true,
    failOnFindings: false,
    severityThreshold: 'low',
    failOnNewOnly: false,
    baselineEnabled: false,
  });
  assert.equal(gateBackCompat.passed, true);

  // 5. Invalid severity_threshold fails closed
  assert.throws(() => validateSeverityThreshold('extreme'), /Invalid severity_threshold/);
});

test('cloudcut-gate refuses symlinks in scan_dir and enforces 256 KiB per-file cap', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dx-cloudcut-walk-'));
  const outsideFile = path.join(os.tmpdir(), `dx-outside-${Date.now()}.tf`);
  try {
    fs.writeFileSync(outsideFile, 'resource "aws_db_instance" "secret" { publicly_accessible = true }\n', 'utf8');
    fs.writeFileSync(path.join(tmpRoot, 'normal.tf'), 'resource "aws_kms_key" "k1" {}\n', 'utf8');
    fs.symlinkSync(outsideFile, path.join(tmpRoot, 'escape.tf'));

    // Oversized file (> 256 KiB)
    const bigContent = '# ' + 'A'.repeat(270 * 1024) + '\nresource "aws_kms_key" "k_big" {}\n';
    fs.writeFileSync(path.join(tmpRoot, 'huge.tf'), bigContent, 'utf8');

    const collected = collectIacFiles(tmpRoot, tmpRoot);
    assert.deepEqual(collected.scannedFiles, ['normal.tf']);
    assert.ok(collected.skippedFiles.some((s) => s.path === 'escape.tf' && s.reason === 'symlink_refused'));
    assert.ok(collected.skippedFiles.some((s) => s.path === 'huge.tf' && s.reason.startsWith('exceeds_256kib_cap')));

    // Verify 1 MiB project cap across multiple valid <256 KiB files
    const pad = '# ' + 'B'.repeat(220 * 1024) + '\nresource "aws_kms_key" "k" {}\n';
    for (let idx = 1; idx <= 6; idx += 1) {
      fs.writeFileSync(path.join(tmpRoot, `chunk_${idx}.tf`), pad, 'utf8');
    }
    const collectedCap = collectIacFiles(tmpRoot, tmpRoot);
    assert.ok(collectedCap.totalBytes <= 1024 * 1024, `Total bytes ${collectedCap.totalBytes} must stay <= 1 MiB`);
    assert.ok(collectedCap.skippedFiles.some((s) => s.reason === 'exceeds_1mib_project_cap'));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    fs.rmSync(outsideFile, { force: true });
  }
});

test('cloudcut-gate hosted mode calls /v1/cloudcut/terraform/scan, falls back to E-04 on 404, and redacts api_key on error', async () => {
  const syntheticApiKey = ['dx', 'live', 'hosted_unit_fixture_999999'].join('_');
  const collected = {
    terraform_files: [{ path: 'main.tf', format: 'hcl', content: 'resource "aws_kms_key" "k" {}', bytes: 29 }],
    terraform_hcl: 'resource "aws_kms_key" "k" {}',
    kubernetes_yaml: '',
  };

  // 1. Primary endpoint /v1/cloudcut/terraform/scan succeeds
  const calls1 = [];
  const fakeFetchPrimary = async (url, init) => {
    calls1.push({ url, headers: init.headers, body: JSON.parse(init.body) });
    return {
      ok: true,
      status: 200,
      json: async () => ({
        result: {
          findings: [{ rule_id: 'CC-AWS-SEC-001', provider: 'aws', resource: 'aws_kms_key.k', file: 'main.tf', line: 1, severity: 'medium', title: 'KMS rotation disabled' }],
          attack_path_analysis: {
            attack_paths: { total_found: 0, top_paths: [] },
            remediation_plan: { fix_count: 0, total_remediation_cost: 0, fixes: [] },
            verification_proof: { independent_bfs_executed: true, post_fix_reachable_crown_jewels: [], zero_attack_paths_proven: true },
          },
          compliance_disclaimer: COMPLIANCE_DISCLAIMER,
        },
        proof_receipt: { signature_alg: 'ML-DSA-65+Ed25519', proof_key_id: 'key_v2' },
      }),
    };
  };

  const res1 = await runHosted(collected, 'https://api.dexmond.com', syntheticApiKey, true, 'high', fakeFetchPrimary);
  assert.equal(calls1.length, 1);
  assert.equal(calls1[0].url, 'https://api.dexmond.com/v1/cloudcut/terraform/scan');
  assert.equal(calls1[0].headers['X-API-Key'], syntheticApiKey);
  assert.equal(calls1[0].body.sign_receipt, true);
  assert.equal(res1.mode, 'hosted_terraform_v2');
  assert.equal(res1.proof_receipt.proof_key_id, 'key_v2');
  assert.equal(res1.findings.length, 1);

  // 2. Fallback to /v1/execute (service: E-04) when /v1/cloudcut/terraform/scan returns 404
  const calls2 = [];
  const fakeFetchFallback = async (url, init) => {
    calls2.push({ url, body: JSON.parse(init.body) });
    if (url.endsWith('/v1/cloudcut/terraform/scan')) {
      return { ok: false, status: 404, text: async () => 'Not Found' };
    }
    return {
      ok: true,
      status: 200,
      json: async () => ({
        result: {
          attack_paths: { total_found: 0, top_paths: [] },
          remediation_plan: { fix_count: 0, total_remediation_cost: 0, fixes: [] },
          verification_proof: { independent_bfs_executed: true, post_fix_reachable_crown_jewels: [], zero_attack_paths_proven: true },
        },
        proof_receipt: { signature_alg: 'ML-DSA-65', proof_key_id: 'legacy_e04' },
      }),
    };
  };

  const res2 = await runHosted(collected, 'https://api.dexmond.com', syntheticApiKey, true, 'high', fakeFetchFallback);
  assert.equal(calls2.length, 2);
  assert.equal(calls2[0].url, 'https://api.dexmond.com/v1/cloudcut/terraform/scan');
  assert.equal(calls2[1].url, 'https://api.dexmond.com/v1/execute');
  assert.equal(calls2[1].body.service, 'E-04');
  assert.equal(res2.mode, 'hosted_e04');
  // Local structured findings seamlessly populated even on legacy E-04 fallback
  assert.equal(res2.findings.some((f) => f.rule_id === 'CC-AWS-SEC-001'), true);

  // 3. Error redacts api_key completely
  const fakeFetchErr = async () => ({
    ok: false,
    status: 401,
    text: async () => `Unauthorized key: ${syntheticApiKey}`,
  });
  await assert.rejects(
    () => runHosted(collected, 'https://api.dexmond.com', syntheticApiKey, true, 'high', fakeFetchErr),
    (err) => {
      assert.equal(err.message.includes(syntheticApiKey), false, 'API key MUST be redacted from error message');
      assert.ok(err.message.includes('[REDACTED_SECRET]'));
      return true;
    }
  );
});

test('cloudcut-gate CLI end-to-end writes all v2 outputs, SARIF, JSON report, Step Summary, and blocks on PR regression', () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'dx-cloudcut-e2e-'));
  try {
    fs.mkdirSync(path.join(ws, 'infra'), { recursive: true });
    fs.writeFileSync(
      path.join(ws, 'infra', 'base.tf'),
      'resource "aws_kms_key" "existing_key" {\n  description = "existing"\n}\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(ws, 'infra', 'extra.tf.json'),
      JSON.stringify({
        resource: {
          aws_ebs_volume: {
            unenc: { availability_zone: 'eu-west-1a', size: 20 },
          },
        },
      }, null, 2),
      'utf8'
    );

    // Step 1: Generate baseline report (pass with fail_on_findings=false)
    const ghOut1 = path.join(ws, 'gh_out_1.txt');
    const ghSum1 = path.join(ws, 'gh_sum_1.md');
    execFileSync(process.execPath, [RUN_MJS_PATH], {
      cwd: ws,
      env: {
        ...process.env,
        GITHUB_WORKSPACE: ws,
        GITHUB_OUTPUT: ghOut1,
        GITHUB_STEP_SUMMARY: ghSum1,
        CLOUDCUT_SCAN_DIR: 'infra',
        CLOUDCUT_FAIL_ON_PATHS: 'true',
        CLOUDCUT_FAIL_ON_FINDINGS: 'false',
        CLOUDCUT_SARIF_OUTPUT: 'out.sarif',
        CLOUDCUT_REPORT_OUTPUT: 'baseline.json',
      },
    });

    const outMap1 = Object.fromEntries(
      fs.readFileSync(ghOut1, 'utf8').trim().split('\n').map((l) => l.split('='))
    );
    assert.equal(outMap1.attack_paths_count, '0');
    assert.equal(outMap1.findings_count, '2');
    assert.equal(outMap1.high_count, '1');
    assert.equal(outMap1.critical_count, '0');
    assert.equal(outMap1.report_file, 'baseline.json');

    const summaryMd = fs.readFileSync(ghSum1, 'utf8');
    assert.ok(summaryMd.includes('CC-AWS-STG-003'));
    assert.ok(summaryMd.includes('formal regulatory or compliance certification'));

    // Step 2: Re-run with baseline_file + fail_on_new_only=true + fail_on_findings=true => PASS (0 new findings)
    const passRes = spawnSync(process.execPath, [RUN_MJS_PATH], {
      cwd: ws,
      env: {
        ...process.env,
        GITHUB_WORKSPACE: ws,
        CLOUDCUT_SCAN_DIR: 'infra',
        CLOUDCUT_FAIL_ON_PATHS: 'false',
        CLOUDCUT_FAIL_ON_FINDINGS: 'true',
        CLOUDCUT_SEVERITY_THRESHOLD: 'medium',
        CLOUDCUT_BASELINE_FILE: 'baseline.json',
        CLOUDCUT_FAIL_ON_NEW_ONLY: 'true',
        CLOUDCUT_SARIF_OUTPUT: 'out2.sarif',
        CLOUDCUT_REPORT_OUTPUT: 'report2.json',
      },
      encoding: 'utf8',
    });
    assert.equal(passRes.status, 0, `Expected pass with 0 new findings, stderr: ${passRes.stderr}`);

    // Step 3: Introduce a new critical finding in PR => FAIL (exit 1) with new_findings_count=1
    fs.writeFileSync(
      path.join(ws, 'infra', 'pr_change.tf'),
      'resource "azurerm_role_assignment" "bad_rbac" {\n  role_definition_name = "Owner"\n}\n',
      'utf8'
    );
    const ghOut3 = path.join(ws, 'gh_out_3.txt');
    const failRes = spawnSync(process.execPath, [RUN_MJS_PATH], {
      cwd: ws,
      env: {
        ...process.env,
        GITHUB_WORKSPACE: ws,
        GITHUB_OUTPUT: ghOut3,
        CLOUDCUT_SCAN_DIR: 'infra',
        CLOUDCUT_FAIL_ON_PATHS: 'false',
        CLOUDCUT_FAIL_ON_FINDINGS: 'true',
        CLOUDCUT_SEVERITY_THRESHOLD: 'critical',
        CLOUDCUT_BASELINE_FILE: 'baseline.json',
        CLOUDCUT_FAIL_ON_NEW_ONLY: 'true',
        CLOUDCUT_SARIF_OUTPUT: 'out3.sarif',
        CLOUDCUT_REPORT_OUTPUT: 'report3.json',
      },
      encoding: 'utf8',
    });
    assert.equal(failRes.status, 1, `Expected exit 1 on new critical finding, stdout=${failRes.stdout}, stderr=${failRes.stderr}`);
    const outMap3 = Object.fromEntries(
      fs.readFileSync(ghOut3, 'utf8').trim().split('\n').map((l) => l.split('='))
    );
    assert.equal(outMap3.new_findings_count, '1');
    assert.equal(outMap3.critical_count, '1');

    // Step 4: Attacker tries symlink baseline_file escape => refused (exit 2)
    const outsideBase = path.join(os.tmpdir(), `dx-outside-base-${Date.now()}.json`);
    fs.writeFileSync(outsideBase, '{"findings":[]}', 'utf8');
    fs.symlinkSync(outsideBase, path.join(ws, 'evil_baseline.json'));
    try {
      const symRes = spawnSync(process.execPath, [RUN_MJS_PATH], {
        cwd: ws,
        env: {
          ...process.env,
          GITHUB_WORKSPACE: ws,
          CLOUDCUT_SCAN_DIR: 'infra',
          CLOUDCUT_BASELINE_FILE: 'evil_baseline.json',
        },
        encoding: 'utf8',
      });
      assert.equal(symRes.status, 2);
      assert.match(symRes.stderr, /Refusing symlink/);
    } finally {
      fs.rmSync(outsideBase, { force: true });
    }
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

/* ============================================================================
 * B-7108 Red-Team Security Regression Tests
 * ============================================================================ */

test('B-7108: runHosted enforces redirect=error, rejects CR/LF in apiKey, and avoids duplicate terraform_files+terraform_hcl', async () => {
  const seenCalls = [];
  const mockFetch = async (url, opts) => {
    seenCalls.push({ url, opts, body: JSON.parse(opts.body) });
    return {
      ok: true,
      status: 200,
      json: async () => ({
        result: { findings: [], attack_paths: { total_found: 0 }, remediation_plan: { fix_count: 0, fixes: [] } },
      }),
    };
  };

  await assert.rejects(
    () => runHosted({ terraform_hcl: 'resource "aws_s3_bucket" "b" {}' }, 'https://api.dexmond.com', 'dx_live_bad\r\nX-Evil: 1', false, 'high', mockFetch),
    /Control characters rejected/
  );

  await runHosted(
    {
      terraform_files: [{ path: 'main.tf', content: 'resource "aws_s3_bucket" "b" {}' }],
      terraform_hcl: 'resource "aws_s3_bucket" "b" {}',
    },
    'https://api.dexmond.com',
    'dx_live_valid_token_12345',
    false,
    'high',
    mockFetch
  );
  assert.equal(seenCalls.length, 1);
  assert.equal(seenCalls[0].opts.redirect, 'error');
  assert.ok(Array.isArray(seenCalls[0].body.terraform_files));
  assert.equal(seenCalls[0].body.terraform_hcl, undefined, 'must not duplicate terraform_hcl when terraform_files is present');
});

test('B-7108: safeWriteFileSync blocks dangling-symlink parent directory escape and scrubSecrets redacts dxk_live_', () => {
  assert.equal(scrubSecrets('leaked dxk_live_abc123456789 token', []), 'leaked [REDACTED_SECRET] token');
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'dx-cc-b7108-'));
  try {
    const danglingDir = path.join(ws, 'dangling_out');
    fs.symlinkSync('/tmp/nonexistent-escape-target-99999', danglingDir);
    assert.throws(
      () => safeWriteFileSync(path.join(danglingDir, 'report.sarif'), '{}', ws),
      /symlink/i
    );
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test('B-7108: __proto__ injection cannot bypass rules and deeply nested lists do not stack-overflow', () => {
  const tfJson = JSON.stringify({
    resource: {
      aws_db_instance: {
        evil: {
          __proto__: { storage_encrypted: true },
          engine: 'postgres',
        },
      },
    },
  });
  const res = scanTerraformFindings({ terraform_files: [{ path: 'evil.tf.json', content: tfJson }] });
  assert.ok(res.findings.some((f) => f.rule_id === 'CC-AWS-DB-002'), 'must still flag unencrypted RDS despite __proto__');

  const nestedLists = 'resource "aws_s3_bucket" "n" { x = ' + '['.repeat(200) + '1' + ']'.repeat(200) + ' }';
  assert.doesNotThrow(() => scanTerraformFindings({ terraform_hcl: nestedLists }));

  const md = buildStepSummaryMarkdown(
    {
      mode: 'local',
      findings: [{ rule_id: 'CC-TEST', severity: 'high', resource: '<img src=x onerror=alert(1)>', file: 'a.tf', line: 1, remediation: '[evil](https://evil.example)' }],
      remediation_plan: { fixes: [] },
      attack_paths: { total_found: 0 },
    },
    ['a.tf']
  );
  assert.ok(!md.includes('<img '), 'HTML tags must be escaped in Step Summary');
  assert.ok(!md.includes('[evil]('), 'Markdown link syntax must be escaped in Step Summary');
});
