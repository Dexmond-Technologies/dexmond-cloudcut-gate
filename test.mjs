import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { solveLocalCloudCut, buildSarif, validateApiUrl, safeWriteFileSync, scrubSecrets } from './run.mjs';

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
  const sarif = buildSarif(rep, 'infra');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, rep.remediation_plan.fix_count);
});

test('cloudcut-gate refuses YAML anchors/aliases (Billion Laughs protection)', () => {
  assert.throws(
    () => solveLocalCloudCut({ kubernetes_yaml: 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: &a evil\n  other: *a' }),
    /YAML anchors/
  );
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
    const nested = path.join(tmpDir, 'reports', 'cloudcut', 'out.sarif');
    safeWriteFileSync(nested, '{"ok":true}', tmpDir);
    assert.equal(fs.readFileSync(nested, 'utf8'), '{"ok":true}');
    assert.equal(scrubSecrets('HTTP 500 dx_live_testsecret123456', ['dx_live_testsecret123456']), 'HTTP 500 [REDACTED]');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
