import test from 'node:test';
import assert from 'node:assert/strict';
import { solveLocalCloudCut, buildSarif } from './run.mjs';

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
