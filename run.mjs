#!/usr/bin/env node
/**
 * Dexmond CloudCut IaC Security Gate (Zero-Dependency Pure Node.js Runner)
 *
 * Scans workspace Terraform (.tf) and Kubernetes (.yaml/.yml) manifests (refusing symlinks &
 * YAML anchors/aliases), compiles an infrastructure/IAM attack graph, computes exact
 * minimum-cost hitting-set remediations (or calls hosted E-04 atlas-remediate with ML-DSA-65
 * proof receipts when CLOUDCUT_API_KEY is supplied), verifies 0 reachable crown jewels via
 * independent BFS, and writes SARIF 2.1.0 for GitHub Code Scanning.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ACTION_VERSION = '1.0.1';
const USER_AGENT = `dexmond-cloudcut-gate/${ACTION_VERSION}`;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const MAX_IAC_BYTES = 256 * 1024;
const MAX_FILES = 100;
const SKIP_DIRS = new Set(['.git', 'node_modules', '.terraform', 'vendor', 'dist', 'build', '.venv', 'venv']);

export function validateApiUrl(rawUrl) {
  const cleaned = String(rawUrl || 'https://api.dexmond.com').trim().replace(/\/+$/, '');
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error(`Invalid api_url: "${cleaned}"`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Refusing api_url containing embedded credentials.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('Refusing api_url containing query string or fragment.');
  }
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(host))) {
    throw new Error(`Refusing non-HTTPS api_url "${cleaned}" (only https:// or loopback http:// is allowed).`);
  }
  return cleaned;
}

export function scrubSecrets(text, secrets = []) {
  let out = String(text == null ? '' : text);
  for (const s of secrets) {
    if (typeof s === 'string' && s.length >= 6) {
      out = out.split(s).join('[REDACTED]');
    }
  }
  return out.replace(/\b(?:dxk?_(?:live|test)_[A-Za-z0-9_-]{8,})\b/g, '[REDACTED]');
}

export function safeWriteFileSync(absPath, content, workspaceRoot) {
  const realRoot = fs.realpathSync(workspaceRoot);
  const relFromRoot = path.relative(realRoot, path.resolve(absPath));
  if (relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot)) {
    throw new Error(`Output path escapes workspace root: ${absPath}`);
  }
  const parentDir = path.dirname(absPath);
  const relParentParts = path.relative(realRoot, path.resolve(parentDir)).split(path.sep).filter(Boolean);
  let cursor = realRoot;
  for (const seg of relParentParts) {
    cursor = path.join(cursor, seg);
    if (fs.existsSync(cursor)) {
      if (fs.lstatSync(cursor).isSymbolicLink()) {
        throw new Error(`Output directory escapes workspace root via symlink: ${absPath}`);
      }
    } else {
      fs.mkdirSync(cursor, { recursive: true });
    }
  }
  const realParent = fs.realpathSync(parentDir);
  const relParent = path.relative(realRoot, realParent);
  if (relParent.startsWith('..') || path.isAbsolute(relParent)) {
    throw new Error(`Output directory escapes workspace root via symlink: ${absPath}`);
  }
  let st = null;
  try {
    st = fs.lstatSync(absPath);
  } catch {
    st = null;
  }
  if (st && st.isSymbolicLink()) {
    throw new Error(`Refusing to overwrite symlink output path: ${absPath}`);
  }
  fs.writeFileSync(absPath, content, 'utf8');
}

function resolveWorkspacePath(relPath, workspaceRoot) {
  if (typeof relPath === 'string' && /[\0\r\n]/.test(relPath)) {
    throw new Error('Control characters rejected in path.');
  }
  const abs = path.resolve(workspaceRoot, relPath || '.');
  const rel = path.relative(workspaceRoot, abs);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Path escapes workspace root: ${relPath}`);
  }
  return abs;
}

function collectIacFiles(dir, workspaceRoot) {
  const tfChunks = [];
  const k8sChunks = [];
  const scannedFiles = [];
  let tfBytes = 0;
  let k8sBytes = 0;

  function walk(cur) {
    if (scannedFiles.length >= MAX_FILES) return;
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (scannedFiles.length >= MAX_FILES) break;
      if (ent.isSymbolicLink()) continue;
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) walk(full);
        continue;
      }
      if (!ent.isFile()) continue;
      const ext = path.extname(ent.name).toLowerCase();
      if (ext === '.tf') {
        const text = fs.readFileSync(full, 'utf8');
        if (tfBytes + Buffer.byteLength(text, 'utf8') < MAX_IAC_BYTES) {
          tfChunks.push(`# file: ${path.relative(workspaceRoot, full)}\n${text}`);
          tfBytes += Buffer.byteLength(text, 'utf8');
          scannedFiles.push(path.relative(workspaceRoot, full));
        }
      } else if (ext === '.yaml' || ext === '.yml') {
        const text = fs.readFileSync(full, 'utf8');
        if (/^apiVersion:/m.test(text) && /^kind:/m.test(text) && !/(?:^|\s)[&*][a-zA-Z0-9_-]{1,64}(?:\s|$)/m.test(text)) {
          if (k8sBytes + Buffer.byteLength(text, 'utf8') < MAX_IAC_BYTES) {
            k8sChunks.push(text);
            k8sBytes += Buffer.byteLength(text, 'utf8');
            scannedFiles.push(path.relative(workspaceRoot, full));
          }
        }
      }
    }
  }

  walk(dir);
  return {
    terraform_hcl: tfChunks.join('\n\n'),
    kubernetes_yaml: k8sChunks.join('\n---\n'),
    scannedFiles,
  };
}

function extractTerraformBlocks(hclText) {
  const blocks = [];
  const headerRe = /\bresource\s+"([a-zA-Z0-9_]+)"\s+"([a-zA-Z0-9_-]+)"\s*\{/g;
  let m;
  while ((m = headerRe.exec(hclText)) !== null) {
    const type = m[1];
    const name = m[2];
    const bodyStart = headerRe.lastIndex;
    let depth = 1;
    let i = bodyStart;
    let inStr = false;
    let esc = false;
    while (i < hclText.length && depth > 0) {
      const ch = hclText[i];
      if (inStr) {
        if (esc) esc = false;
        else if (ch === '\\') esc = true;
        else if (ch === '"') inStr = false;
      } else {
        if (ch === '"') inStr = true;
        else if (ch === '{') depth += 1;
        else if (ch === '}') depth -= 1;
      }
      i += 1;
    }
    blocks.push({ type, name, body: hclText.slice(bodyStart, Math.max(bodyStart, i - 1)) });
    headerRe.lastIndex = i;
  }
  return blocks;
}

export function compileLocalGraph({ terraform_hcl = '', kubernetes_yaml = '' }) {
  const nodes = new Map();
  const edges = [];
  const edgeKeys = new Set();

  function addNode(id, type = 'asset', flags = {}) {
    const prev = nodes.get(id);
    if (prev) {
      prev.entry_point = prev.entry_point || Boolean(flags.entry_point);
      prev.crown_jewel = prev.crown_jewel || Boolean(flags.crown_jewel);
      return;
    }
    nodes.set(id, { id, type, entry_point: Boolean(flags.entry_point), crown_jewel: Boolean(flags.crown_jewel) });
  }

  function addEdge({ from, to, relation, risk = 5, remediation_cost = 1, control }) {
    const key = `${from}|${to}|${relation}`;
    if (edgeKeys.has(key)) return;
    edgeKeys.add(key);
    edges.push({ id: `iac_e_${edges.length + 1}`, from, to, relation, risk, remediation_cost, remediable: true, control });
  }

  if (terraform_hcl.trim()) {
    for (const { type, name, body } of extractTerraformBlocks(terraform_hcl)) {
      const resId = `tf:${type}.${name}`;
      if (type === 'aws_security_group' || type === 'aws_security_group_rule') {
        const sgNode = `aws:sg:${name}`;
        addNode(sgNode, 'network_sg');
        const hasWorld = /["'](?:0\.0\.0\.0\/0|::\/0)["']/.test(body);
        const isIngress = type === 'aws_security_group' ? /\bingress\s*\{/.test(body) : /\btype\s*=\s*["']ingress["']/.test(body);
        if (hasWorld && isIngress) {
          const sens = /\b(?:from_port|to_port)\s*=\s*(?:0|22|3389|5432|3306|6379|2375)\b/.test(body);
          addNode('internet', 'external', { entry_point: true });
          addEdge({ from: 'internet', to: sgNode, relation: sens ? 'world_open_sensitive_port' : 'world_open_ingress', risk: sens ? 9.5 : 5.5, remediation_cost: 1, control: `Restrict 0.0.0.0/0 ingress CIDR on ${type}.${name}` });
        }
      } else if (type === 'aws_instance' || type === 'aws_launch_template') {
        const instNode = `aws:compute:${name}`;
        addNode(instNode, 'compute');
        if (/\bassociate_public_ip_address\s*=\s*true\b/.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({ from: 'internet', to: instNode, relation: 'public_ip_exposure', risk: 7.5, remediation_cost: 2, control: `Disable associate_public_ip_address on ${type}.${name}` });
        }
        for (const rm of body.matchAll(/aws_security_group\.([a-zA-Z0-9_-]+)\.id/g)) {
          const sgNode = `aws:sg:${rm[1]}`;
          addNode(sgNode, 'network_sg');
          addEdge({ from: sgNode, to: instNode, relation: 'sg_allows_traffic_to_compute', risk: 6.5, remediation_cost: 2, control: `Tighten security group attachment ${rm[1]} -> ${name}` });
        }
        for (const rm of body.matchAll(/aws_iam_(?:instance_profile|role)\.([a-zA-Z0-9_-]+)\./g)) {
          const roleNode = `aws:iam_role:${rm[1]}`;
          addNode(roleNode, 'iam_role');
          const imds2 = /\bhttp_tokens\s*=\s*["']required["']/.test(body);
          addEdge({
            from: instNode,
            to: roleNode,
            relation: imds2 ? 'assumes_instance_role' : 'imds_v1_credential_theft',
            risk: imds2 ? 4.5 : 9.0,
            remediation_cost: imds2 ? 3 : 1,
            control: imds2 ? `Reduce permissions on IAM role ${rm[1]}` : `Enforce metadata_options { http_tokens = "required" } on ${type}.${name}`,
          });
        }
      } else if (['aws_iam_role', 'aws_iam_policy', 'aws_iam_role_policy', 'aws_iam_role_policy_attachment'].includes(type)) {
        const roleMatch = body.match(/aws_iam_role\.([a-zA-Z0-9_-]+)\./);
        const roleNode = `aws:iam_role:${roleMatch ? roleMatch[1] : name}`;
        addNode(roleNode, 'iam_role');
        const wildcard = /AdministratorAccess/i.test(body)
          || (/"Action"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/.test(body) && /"Resource"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/.test(body))
          || /"Action"\s*:\s*(?:"(?:iam|s3|rds|secretsmanager):\*"|\[\s*"(?:iam|s3|rds|secretsmanager):\*"\s*\])/.test(body);
        if (wildcard) {
          addNode('aws:crown_jewel_account_data', 'crown_jewel', { crown_jewel: true });
          addEdge({ from: roleNode, to: 'aws:crown_jewel_account_data', relation: 'wildcard_iam_privilege_escalation', risk: 10, remediation_cost: 2, control: `Replace wildcard IAM actions/resources on ${resId} with least-privilege ARNs` });
        }
      } else if (type === 'aws_db_instance' || type === 'aws_rds_cluster') {
        const dbNode = `aws:rds:${name}`;
        addNode(dbNode, 'database', { crown_jewel: true });
        if (/\bpublicly_accessible\s*=\s*true\b/.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({ from: 'internet', to: dbNode, relation: 'rds_publicly_accessible', risk: 10, remediation_cost: 1, control: `Set publicly_accessible = false on ${type}.${name}` });
        }
        for (const rm of body.matchAll(/aws_security_group\.([a-zA-Z0-9_-]+)\.id/g)) {
          const sgNode = `aws:sg:${rm[1]}`;
          addNode(sgNode, 'network_sg');
          addEdge({ from: sgNode, to: dbNode, relation: 'sg_allows_db_port', risk: 8.5, remediation_cost: 1, control: `Remove public SG ${rm[1]} from database ${name}` });
        }
      } else if (type === 'aws_s3_bucket' || type === 'aws_s3_bucket_public_access_block') {
        const bRef = body.match(/aws_s3_bucket\.([a-zA-Z0-9_-]+)\.id/);
        const s3Node = `aws:s3:${bRef ? bRef[1] : name}`;
        addNode(s3Node, 'storage', { crown_jewel: true });
        if (/\bacl\s*=\s*["']public-read(?:-write)?["']/.test(body) || /\bblock_public_acls\s*=\s*false\b/.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({ from: 'internet', to: s3Node, relation: 'public_s3_bucket_exposure', risk: 9.5, remediation_cost: 1, control: `Enable S3 Block Public Access on ${s3Node}` });
        }
      } else if (type === 'azurerm_storage_account') {
        const stNode = `azure:storage:${name}`;
        addNode(stNode, 'storage', { crown_jewel: true });
        if (/\ballow_nested_items_to_be_public\s*=\s*true\b/.test(body) || /\ballow_blob_public_access\s*=\s*true\b/.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({ from: 'internet', to: stNode, relation: 'azure_public_storage_exposure', risk: 9.5, remediation_cost: 1, control: `Set allow_nested_items_to_be_public = false on ${type}.${name}` });
        }
      } else if (['azurerm_mssql_server', 'azurerm_postgresql_flexible_server', 'azurerm_mssql_firewall_rule'].includes(type)) {
        const dbNode = `azure:db:${name}`;
        addNode(dbNode, 'database', { crown_jewel: true });
        if (/\bpublic_network_access_enabled\s*=\s*true\b/.test(body) || (/\bstart_ip_address\s*=\s*["']0\.0\.0\.0["']/.test(body) && /\bend_ip_address\s*=\s*["'](?:255\.255\.255\.255|0\.0\.0\.0)["']/.test(body))) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({ from: 'internet', to: dbNode, relation: 'azure_public_database_exposure', risk: 10, remediation_cost: 1, control: `Disable public_network_access_enabled on ${type}.${name}` });
        }
      } else if (type === 'azurerm_role_assignment' && /\brole_definition_name\s*=\s*["'](?:Owner|Contributor|User Access Administrator)["']/i.test(body)) {
        const pNode = `azure:principal:${name}`;
        addNode(pNode, 'iam_role', { entry_point: true });
        addNode('azure:crown_jewel_subscription', 'crown_jewel', { crown_jewel: true });
        addEdge({ from: pNode, to: 'azure:crown_jewel_subscription', relation: 'azure_privileged_rbac_assignment', risk: 9.5, remediation_cost: 2, control: `Replace Owner/Contributor role on ${type}.${name} with least-privilege scoped role` });
      } else if (type === 'google_storage_bucket_iam_binding' || type === 'google_storage_bucket_iam_member') {
        const bm = body.match(/\bbucket\s*=\s*(?:google_storage_bucket\.([a-zA-Z0-9_-]+)\.name|["']([a-zA-Z0-9_.-]+)["'])/);
        const bName = bm ? (bm[1] || bm[2]) : name;
        const gcsNode = `gcp:gcs:${bName}`;
        addNode(gcsNode, 'storage', { crown_jewel: true });
        if (/["'](?:allUsers|allAuthenticatedUsers)["']/.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({ from: 'internet', to: gcsNode, relation: 'gcp_public_gcs_bucket', risk: 9.5, remediation_cost: 1, control: `Remove allUsers/allAuthenticatedUsers from ${type}.${name} on bucket ${bName}` });
        }
      } else if (type === 'google_sql_database_instance') {
        const sqlNode = `gcp:cloudsql:${name}`;
        addNode(sqlNode, 'database', { crown_jewel: true });
        if (/\bipv4_enabled\s*=\s*true\b/.test(body) && /["']0\.0\.0\.0\/0["']/.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({ from: 'internet', to: sqlNode, relation: 'gcp_public_cloudsql_instance', risk: 10, remediation_cost: 1, control: `Disable ipv4_enabled or remove 0.0.0.0/0 authorized_networks on ${type}.${name}` });
        }
      } else if ((type === 'google_project_iam_member' || type === 'google_project_iam_binding') && /\brole\s*=\s*["']roles\/(?:owner|editor|iam\.securityAdmin)["']/i.test(body)) {
        const isPub = /["'](?:allUsers|allAuthenticatedUsers)["']/.test(body);
        const src = isPub ? 'internet' : `gcp:principal:${name}`;
        addNode(src, isPub ? 'external' : 'iam_role', { entry_point: true });
        addNode('gcp:crown_jewel_project', 'crown_jewel', { crown_jewel: true });
        addEdge({ from: src, to: 'gcp:crown_jewel_project', relation: 'gcp_privileged_iam_binding', risk: 10, remediation_cost: 1, control: `Replace primitive roles/owner or roles/editor on ${type}.${name} with least-privilege IAM role` });
      }
    }
  }

  if (kubernetes_yaml.trim()) {
    if (/(?:^|\s)[&*][a-zA-Z0-9_-]{1,64}(?:\s|$)/m.test(kubernetes_yaml)) {
      throw new Error('YAML anchors/aliases (&/*) refused for DoS safety.');
    }
    const docs = kubernetes_yaml.split(/^---\s*$/m).map((d) => d.trim()).filter(Boolean);
    for (const doc of docs) {
      const km = doc.match(/^kind:\s*["']?([A-Za-z0-9]+)["']?/m);
      if (!km) continue;
      const kind = km[1];
      const meta = doc.match(/^metadata:\r?\n((?:[ \t]+.*\r?\n?)*)/m)?.[1] || doc;
      const nm = meta.match(/^[ \t]+name:\s*["']?([a-zA-Z0-9_.-]+)["']?/m);
      const name = nm ? nm[1] : `unnamed_${nodes.size + 1}`;

      if (kind === 'Ingress') {
        const ingNode = `k8s:ingress:${name}`;
        addNode('internet', 'external', { entry_point: true });
        addNode(ingNode, 'k8s_ingress');
        addEdge({ from: 'internet', to: ingNode, relation: 'http_ingress_exposed', risk: 6.0, remediation_cost: 3, control: `Enforce WAF/TLS/mTLS on Ingress/${name}` });
        for (const sm of doc.matchAll(/service:\s*\n\s+name:\s*["']?([a-zA-Z0-9_.-]+)["']?/g)) {
          const svcNode = `k8s:workload:${sm[1]}`;
          addNode(svcNode, 'k8s_workload');
          addEdge({ from: ingNode, to: svcNode, relation: 'ingress_routes_to_workload', risk: 5.5, remediation_cost: 2, control: `Add NetworkPolicy restricting Ingress/${name} -> ${sm[1]}` });
        }
      } else if (kind === 'Service' && /^\s*type:\s*["']?(?:LoadBalancer|NodePort)["']?/m.test(doc)) {
        const wlNode = `k8s:workload:${name}`;
        addNode('internet', 'external', { entry_point: true });
        addNode(wlNode, 'k8s_workload');
        addEdge({ from: 'internet', to: wlNode, relation: 'public_k8s_service', risk: 7.5, remediation_cost: 2, control: `Change Service/${name} to ClusterIP behind authenticated ingress` });
      } else if (['Deployment', 'Pod', 'DaemonSet', 'StatefulSet'].includes(kind)) {
        const wlNode = `k8s:workload:${name}`;
        addNode(wlNode, 'k8s_workload');
        const priv = /^\s*privileged:\s*true\b/m.test(doc);
        const hostNs = /^\s*(?:hostNetwork|hostPID):\s*true\b/m.test(doc);
        const sock = /\/var\/run\/docker\.sock\b/.test(doc);
        if (priv || hostNs || sock) {
          addNode('k8s:node_root', 'crown_jewel', { crown_jewel: true });
          addEdge({ from: wlNode, to: 'k8s:node_root', relation: sock ? 'docker_sock_host_escape' : (priv ? 'privileged_container_escape' : 'host_namespace_escape'), risk: 10, remediation_cost: 1, control: `Drop privileged/hostNetwork/docker.sock on ${kind}/${name} and enforce restricted PSS` });
        }
        const saM = doc.match(/^\s*serviceAccountName:\s*["']?([a-zA-Z0-9_.-]+)["']?/m);
        if (saM && !/^\s*automountServiceAccountToken:\s*false\b/m.test(doc)) {
          const saNode = `k8s:sa:${saM[1]}`;
          addNode(saNode, 'k8s_service_account');
          addEdge({ from: wlNode, to: saNode, relation: 'automounted_service_account_token', risk: 7.0, remediation_cost: 1, control: `Set automountServiceAccountToken: false on ${kind}/${name}` });
        }
      } else if (kind === 'ClusterRoleBinding' || kind === 'RoleBinding') {
        const admin = /^\s*name:\s*["']?cluster-admin["']?/m.test(doc);
        const saRef = doc.match(/kind:\s*["']?ServiceAccount["']?[\s\S]{0,160}?name:\s*["']?([a-zA-Z0-9_.-]+)["']?/);
        if (admin && saRef) {
          const saNode = `k8s:sa:${saRef[1]}`;
          addNode(saNode, 'k8s_service_account');
          addNode('k8s:cluster_secrets', 'crown_jewel', { crown_jewel: true });
          addEdge({ from: saNode, to: 'k8s:cluster_secrets', relation: 'cluster_admin_rbac_binding', risk: 10, remediation_cost: 1, control: `Remove cluster-admin binding ${kind}/${name} from ServiceAccount ${saRef[1]}` });
        }
      }
    }
  }

  return { nodes: Array.from(nodes.values()), edges };
}

export function solveLocalCloudCut({ terraform_hcl = '', kubernetes_yaml = '' }) {
  const graph = compileLocalGraph({ terraform_hcl, kubernetes_yaml });
  const entryPoints = graph.nodes.filter((n) => n.entry_point).map((n) => n.id);
  const jewels = new Set(graph.nodes.filter((n) => n.crown_jewel).map((n) => n.id));
  const adj = new Map();
  const edgeById = new Map();
  for (const e of graph.edges) {
    edgeById.set(e.id, e);
    if (!adj.has(e.from)) adj.set(e.from, []);
    adj.get(e.from).push(e);
  }

  // Bounded DFS path enumeration
  const paths = [];
  for (const ep of entryPoints) {
    const stack = [{ node: ep, visited: new Set([ep]), nodes: [ep], edge_ids: [] }];
    while (stack.length && paths.length < 250) {
      const cur = stack.pop();
      if (jewels.has(cur.node) && cur.edge_ids.length > 0) {
        paths.push({ nodes: cur.nodes, edge_ids: cur.edge_ids });
        continue;
      }
      if (cur.edge_ids.length >= 10) continue;
      for (const e of adj.get(cur.node) || []) {
        if (cur.visited.has(e.to)) continue;
        const nv = new Set(cur.visited);
        nv.add(e.to);
        stack.push({ node: e.to, visited: nv, nodes: [...cur.nodes, e.to], edge_ids: [...cur.edge_ids, e.id] });
      }
    }
  }

  // Exact Branch-and-Bound minimum-cost hitting set over attack paths
  let bestIds = null;
  let bestCost = Infinity;
  let explored = 0;

  function bnb(remaining, chosen, cost) {
    explored += 1;
    if (explored > 25000 || cost >= bestCost) return;
    if (remaining.length === 0) {
      bestCost = cost;
      bestIds = [...chosen];
      return;
    }
    remaining.sort((a, b) => a.edge_ids.length - b.edge_ids.length);
    const pivot = remaining[0];
    const candidates = [...pivot.edge_ids].sort((a, b) => edgeById.get(a).remediation_cost - edgeById.get(b).remediation_cost);
    for (const eid of candidates) {
      const c = edgeById.get(eid).remediation_cost;
      if (cost + c >= bestCost) continue;
      const nextRem = remaining.filter((p) => !p.edge_ids.includes(eid));
      chosen.push(eid);
      bnb(nextRem, chosen, cost + c);
      chosen.pop();
    }
  }

  if (paths.length > 0) {
    bnb([...paths], [], 0);
  } else {
    bestIds = [];
    bestCost = 0;
  }

  // Independent post-fix BFS verification
  const cutSet = new Set(bestIds || []);
  const reachable = new Set();
  const seen = new Set(entryPoints);
  const q = [...entryPoints];
  while (q.length) {
    const u = q.shift();
    if (jewels.has(u)) reachable.add(u);
    for (const e of adj.get(u) || []) {
      if (cutSet.has(e.id) || seen.has(e.to)) continue;
      seen.add(e.to);
      q.push(e.to);
    }
  }

  const fixes = (bestIds || []).map((eid) => {
    const e = edgeById.get(eid);
    return {
      edge_id: e.id,
      from: e.from,
      to: e.to,
      relation: e.relation,
      control: e.control,
      remediation_cost: e.remediation_cost,
      attack_paths_broken: paths.filter((p) => p.edge_ids.includes(eid)).length,
    };
  });

  return {
    mode: 'local_branch_and_bound',
    topology_summary: { node_count: graph.nodes.length, edge_count: graph.edges.length, entry_points: entryPoints, crown_jewels: [...jewels] },
    attack_paths: { total_found: paths.length, top_paths: paths.slice(0, 25) },
    remediation_plan: { fix_count: fixes.length, total_remediation_cost: bestCost === Infinity ? 0 : bestCost, fixes },
    verification_proof: { independent_bfs_executed: true, post_fix_reachable_crown_jewels: [...reachable], zero_attack_paths_proven: reachable.size === 0 },
  };
}

export function buildSarif(report, scanDir) {
  const fixes = report.remediation_plan?.fixes || [];
  const rules = fixes.map((f) => ({
    id: `CLOUDCUT_${String(f.relation || 'CUT').toUpperCase()}`,
    name: f.relation,
    shortDescription: { text: f.control },
    defaultConfiguration: { level: 'error' },
    properties: { tags: ['security', 'iac', 'attack-path', 'dexmond-cloudcut'] },
  }));
  const results = fixes.map((f) => ({
    ruleId: `CLOUDCUT_${String(f.relation || 'CUT').toUpperCase()}`,
    level: 'error',
    message: { text: `${f.control} (breaks ${f.attack_paths_broken} attack path(s): ${f.from} -> ${f.to}, cost=${f.remediation_cost})` },
    locations: [{ physicalLocation: { artifactLocation: { uri: scanDir || '.' }, region: { startLine: 1 } } }],
  }));
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'dexmond-cloudcut-gate', version: ACTION_VERSION, informationUri: 'https://dexmond.com/cloudcut.html', rules } },
      results,
    }],
  };
}

async function runHosted({ terraform_hcl, kubernetes_yaml }, apiUrl, apiKey, signReceipt) {
  if (/[\r\n\0]/.test(String(apiKey || ''))) {
    throw new Error('Control characters rejected in CLOUDCUT_API_KEY.');
  }
  const safeBase = validateApiUrl(apiUrl);
  const url = `${safeBase}/v1/execute`;
  const res = await fetch(url, {
    method: 'POST',
    redirect: 'error',
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': apiKey,
      'User-Agent': USER_AGENT,
    },
    body: JSON.stringify({
      service: 'E-04',
      sign_receipt: signReceipt,
      params: {
        ...(terraform_hcl ? { terraform_hcl } : {}),
        ...(kubernetes_yaml ? { kubernetes_yaml } : {}),
      },
    }),
    signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(30_000) : undefined,
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) {
    throw new Error(scrubSecrets(`Hosted E-04 API returned HTTP ${res.status}: ${JSON.stringify(data || {})}`, [apiKey]));
  }
  const result = data.result || data;
  return { mode: 'hosted_e04', ...result, proof_receipt: data.proof_receipt || null };
}

function writeGhOutput(pairs) {
  const p = process.env.GITHUB_OUTPUT;
  if (!p) return;
  fs.appendFileSync(p, Object.entries(pairs).map(([k, v]) => `${k}=${String(v).replace(/[\r\n]/g, ' ')}`).join('\n') + '\n', 'utf8');
}

function writeStepSummary(report, scannedFiles) {
  const p = process.env.GITHUB_STEP_SUMMARY;
  if (!p) return;
  const fixes = report.remediation_plan?.fixes || [];
  const rows = fixes.length
    ? fixes.map((f) => `| \`${String(f.relation || '').replace(/[\r\n|`]/g, ' ')}\` | ${String(f.control || '').replace(/[\r\n]/g, ' ').replace(/\|/g, '\\|')} | ${f.attack_paths_broken} | ${f.remediation_cost} |`).join('\n')
    : '| `CLEAN` | 0 active attack paths to crown jewels | 0 | 0 |';
  const md = [
    `## Dexmond CloudCut IaC Gate (\`${report.mode}\`)`,
    `- **Files Scanned:** ${scannedFiles.length} | **Active Attack Paths:** **${report.attack_paths?.total_found ?? 0}** | **Min-Cut Fixes:** **${fixes.length}**`,
    `- **Independent Post-Fix BFS Proof:** \`zero_attack_paths_proven=${report.verification_proof?.zero_attack_paths_proven}\``,
    report.proof_receipt ? `- **Compliance Proof:** \`${report.proof_receipt.signature_alg}\` (\`${report.proof_receipt.proof_key_id}\`)` : '',
    '',
    '| Relation | Minimum-Cost Remediation Control | Paths Broken | Cost |',
    '|---|---|---:|---:|',
    rows,
    '',
  ].filter(Boolean).join('\n');
  fs.appendFileSync(p, md + '\n', 'utf8');
}

async function main() {
  const workspaceRoot = process.env.GITHUB_WORKSPACE || process.cwd();
  const scanDir = process.env.CLOUDCUT_SCAN_DIR || '.';
  const apiKey = (process.env.CLOUDCUT_API_KEY || '').trim();
  const apiUrl = (process.env.CLOUDCUT_API_URL || 'https://api.dexmond.com').trim();
  const failOnPaths = (process.env.CLOUDCUT_FAIL_ON_PATHS || 'true').trim().toLowerCase() !== 'false';
  const sarifRel = (process.env.CLOUDCUT_SARIF_OUTPUT || 'dexmond-cloudcut.sarif').trim();
  const signReceipt = (process.env.CLOUDCUT_SIGN_RECEIPT || 'true').trim().toLowerCase() !== 'false';

  const absScanDir = resolveWorkspacePath(scanDir, workspaceRoot);
  const scanSt = fs.lstatSync(absScanDir);
  if (scanSt.isSymbolicLink() || !scanSt.isDirectory()) {
    throw new Error(`Refusing symlink or non-directory scan_dir: ${scanDir}`);
  }
  const realRoot = fs.realpathSync(workspaceRoot);
  const realScanDir = fs.realpathSync(absScanDir);
  const relScan = path.relative(realRoot, realScanDir);
  if (relScan.startsWith('..') || path.isAbsolute(relScan)) {
    throw new Error(`scan_dir escapes workspace root via symlink: ${scanDir}`);
  }
  const collected = collectIacFiles(realScanDir, realRoot);

  let report;
  if (!collected.terraform_hcl.trim() && !collected.kubernetes_yaml.trim()) {
    report = {
      mode: 'no_iac_found',
      attack_paths: { total_found: 0, top_paths: [] },
      remediation_plan: { fix_count: 0, total_remediation_cost: 0, fixes: [] },
      verification_proof: { independent_bfs_executed: true, post_fix_reachable_crown_jewels: [], zero_attack_paths_proven: true },
    };
  } else {
    report = apiKey
      ? await runHosted(collected, apiUrl, apiKey, signReceipt)
      : solveLocalCloudCut(collected);
  }

  const sarif = buildSarif(report, scanDir);
  const absSarif = resolveWorkspacePath(sarifRel, workspaceRoot);
  safeWriteFileSync(absSarif, JSON.stringify(sarif, null, 2), workspaceRoot);

  const pathCount = report.attack_paths?.total_found ?? 0;
  const fixCount = report.remediation_plan?.fix_count ?? 0;
  const proven = Boolean(report.verification_proof?.zero_attack_paths_proven);

  writeGhOutput({
    attack_paths_count: pathCount,
    min_cut_fixes: fixCount,
    zero_paths_proven: proven,
    sarif_file: sarifRel,
  });
  writeStepSummary(report, collected.scannedFiles);

  console.log(`[dexmond-cloudcut-gate] mode=${report.mode} files=${collected.scannedFiles.length} attack_paths=${pathCount} min_cut_fixes=${fixCount} zero_paths_proven=${proven}`);
  for (const f of report.remediation_plan?.fixes || []) {
    console.log(`  [CUT cost=${f.remediation_cost} breaks=${f.attack_paths_broken}] ${f.control}`);
  }

  if (failOnPaths && pathCount > 0) {
    console.error(`[dexmond-cloudcut-gate] FAILED: ${pathCount} active attack path(s) reach crown jewels.`);
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main().catch((err) => {
    console.error(`[dexmond-cloudcut-gate] ERROR: ${scrubSecrets(err.message, [process.env.CLOUDCUT_API_KEY])}`);
    process.exit(2);
  });
}
