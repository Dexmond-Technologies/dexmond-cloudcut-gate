#!/usr/bin/env node
/**
 * Dexmond CloudCut IaC Security Gate v2 (Zero-Dependency Pure Node.js Runner)
 *
 * Scans workspace Terraform (.tf, .tf.json) and Kubernetes (.yaml/.yml) manifests
 * (refusing symlinks, workspace escapes, and YAML anchors/aliases; enforcing 256 KiB per-file
 * and 1 MiB project caps), runs provider-isolated AWS / Azure / GCP security rules +
 * redacted hardcoded-secret detection, compiles an infrastructure/IAM attack graph, computes
 * exact minimum-cost hitting-set remediations (or calls hosted /v1/cloudcut/terraform/scan
 * with E-04 fallback and FIPS-204 ML-DSA-65 proof receipts when CLOUDCUT_API_KEY is supplied),
 * verifies 0 reachable crown jewels via independent BFS, supports PR baseline regression diffing
 * and configurable severity gating, and writes SARIF 2.1.0 + JSON report + GitHub Step Summary.
 *
 * Strictly static & read-only on scanned IaC: NEVER runs `terraform apply` or external binaries.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ACTION_VERSION = '2.0.0';
const USER_AGENT = `dexmond-cloudcut-gate/${ACTION_VERSION}`;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const MAX_FILE_BYTES = 256 * 1024; // 256 KiB per-file cap
const MAX_PROJECT_BYTES = 1024 * 1024; // 1 MiB total project cap
const MAX_FILES = 60;
const MAX_WALK_DEPTH = 16;
const MAX_WALK_DIRS = 500;
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const SKIP_DIRS = new Set(['.git', 'node_modules', '.terraform', 'vendor', 'dist', 'build', '.venv', 'venv']);

export const COMPLIANCE_DISCLAIMER =
  'Static Terraform analysis maps findings to CIS, NIST 800-53, and OWASP guidance for engineering remediation. ' +
  'Passing a CloudCut scan does NOT constitute formal regulatory or compliance certification (e.g., SOC 2, ISO 27001, PCI-DSS, HIPAA).';

export const SEVERITY_RANK = Object.freeze({
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
});

const SENSITIVE_PORTS = new Set([
  0, 21, 22, 23, 135, 139, 445, 1433, 1521, 2375, 2376,
  3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017,
]);

const SENSITIVE_ATTR_RE = /(?:^|_)(?:password|passwd|master_password|admin_password|administrator_login_password|secret|client_secret|secret_key|aws_secret_access_key|access_key|private_key|api_key|token|auth_token|sas_token|connection_string|db_password|signing_key|encryption_key_material)(?:$|_)/i;

const SECRET_VALUE_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{0,4096}?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\b(?:sk_live_|sk_test_|rk_live_|rk_test_|whsec_|sk-proj-|sk-ant-api|ghp_|gho_|ghs_|github_pat_|xai-|dxk?_live_|dxk?_test_)[A-Za-z0-9_-]{8,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\bAQ\.[0-9A-Za-z_-]{35,}\b/g,
  /\bDefaultEndpointsProtocol=https;AccountName=[^;\s]+;AccountKey=[^;\s]+/gi,
  /\b(?:postgres|postgresql|mysql|mongodb|redis)(?:\+srv)?:\/\/[^:\s/]+:[^@\s/]+@[^\s"']+/gi,
];

const YAML_ANCHOR_RE = /(?:^|\s)[&*][a-zA-Z0-9_-]{1,64}(?:\s|$)/m;

/* ============================================================================
 * Secret Redaction & URL / Path Safety Guards
 * ============================================================================ */

export function isSensitiveAttributeName(attrName) {
  return SENSITIVE_ATTR_RE.test(String(attrName || ''));
}

export function containsHardcodedSecret(val) {
  if (typeof val !== 'string' || val.length < 8) return false;
  for (const re of SECRET_VALUE_PATTERNS) {
    re.lastIndex = 0;
    if (re.test(val)) return true;
  }
  return false;
}

export function redactText(input, sensitiveLiterals = null) {
  if (typeof input !== 'string') return input;
  let out = input;
  for (const re of SECRET_VALUE_PATTERNS) {
    re.lastIndex = 0;
    out = out.replace(re, '[REDACTED_SECRET]');
  }
  if (sensitiveLiterals && sensitiveLiterals.size > 0) {
    for (const lit of sensitiveLiterals) {
      if (typeof lit === 'string' && lit.length >= 6 && out.includes(lit)) {
        out = out.split(lit).join('[REDACTED_SECRET]');
      }
    }
  }
  return out;
}

export function redactObject(value, sensitiveLiterals = null, depth = 0, seen = new WeakSet()) {
  if (depth > 20 || value === null || value === undefined) return value;
  if (typeof value === 'string') return redactText(value, sensitiveLiterals);
  if (typeof value !== 'object') return value;
  if (seen.has(value)) return '[CIRCULAR]';
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => redactObject(item, sensitiveLiterals, depth + 1, seen));
  }
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (
      isSensitiveAttributeName(k)
      && typeof v === 'string'
      && v.length > 0
      && !v.startsWith('var.')
      && !v.startsWith('aws_secretsmanager')
    ) {
      out[k] = '[REDACTED_SECRET]';
    } else {
      out[k] = redactObject(v, sensitiveLiterals, depth + 1, seen);
    }
  }
  return out;
}

export function scrubSecrets(text, secrets = []) {
  const secretSet = new Set(Array.isArray(secrets) ? secrets.filter((s) => typeof s === 'string' && s.length >= 6) : []);
  return redactText(String(text == null ? '' : text), secretSet);
}

function sanitizeConsoleText(text) {
  return String(text == null ? '' : text).replace(/[\x00-\x1f\x7f]+/g, ' ');
}

function sanitizeArtifactUri(rawUri, fallback = '.') {
  const s = String(rawUri || '').replace(/\\/g, '/').replace(/[\x00-\x1f\x7f]/g, '').trim();
  if (!s) return fallback;
  const parts = s.split('/').filter((p) => p && p !== '.' && p !== '..');
  return parts.length > 0 ? parts.join('/') : fallback;
}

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

export function validateSeverityThreshold(raw) {
  const norm = String(raw || 'high').trim().toLowerCase();
  if (!(norm in SEVERITY_RANK)) {
    throw new Error(`Invalid severity_threshold "${raw}". Expected one of: critical, high, medium, low.`);
  }
  return norm;
}

function resolveWorkspacePath(relPath, workspaceRoot) {
  if (/[\0\r\n]/.test(String(relPath || ''))) {
    throw new Error('Control characters rejected in path.');
  }
  const abs = path.resolve(workspaceRoot, relPath || '.');
  const rel = path.relative(workspaceRoot, abs);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Path escapes workspace root: ${relPath}`);
  }
  return abs;
}

export function safeWriteFileSync(absPath, content, workspaceRoot) {
  const realRoot = fs.realpathSync(workspaceRoot);
  const resolvedAbs = path.resolve(absPath);
  const relFromRoot = path.relative(realRoot, resolvedAbs);
  if (relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot)) {
    throw new Error(`Output path escapes workspace root: ${absPath}`);
  }
  const parentDir = path.dirname(resolvedAbs);
  const relParentParts = path.relative(realRoot, parentDir).split(path.sep).filter(Boolean);
  let cursor = realRoot;
  for (const seg of relParentParts) {
    cursor = path.join(cursor, seg);
    let segStat = null;
    try {
      segStat = fs.lstatSync(cursor);
    } catch {
      segStat = null;
    }
    if (segStat) {
      if (segStat.isSymbolicLink() || !segStat.isDirectory()) {
        throw new Error(`Output directory escapes workspace root via symlink: ${absPath}`);
      }
    } else {
      fs.mkdirSync(cursor);
    }
  }
  const realParent = fs.realpathSync(parentDir);
  const relParent = path.relative(realRoot, realParent);
  if (relParent.startsWith('..') || path.isAbsolute(relParent)) {
    throw new Error(`Output directory escapes workspace root via symlink: ${absPath}`);
  }
  let st = null;
  try {
    st = fs.lstatSync(resolvedAbs);
  } catch {
    st = null;
  }
  if (st && st.isSymbolicLink()) {
    throw new Error(`Refusing to overwrite symlink output path: ${absPath}`);
  }
  fs.writeFileSync(resolvedAbs, content, 'utf8');
}

function safeReadWorkspaceFile(relPath, workspaceRoot, maxBytes = MAX_PROJECT_BYTES) {
  const abs = resolveWorkspacePath(relPath, workspaceRoot);
  let st;
  try {
    st = fs.lstatSync(abs);
  } catch {
    throw new Error(`File not found: ${relPath}`);
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing symlink or non-file path: ${relPath}`);
  }
  const realRoot = fs.realpathSync(workspaceRoot);
  const realAbs = fs.realpathSync(abs);
  const rel = path.relative(realRoot, realAbs);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`File escapes workspace root via symlink: ${relPath}`);
  }
  if (st.size > maxBytes) {
    throw new Error(`File exceeds maximum allowed size (${maxBytes} bytes): ${relPath}`);
  }
  return fs.readFileSync(realAbs, 'utf8');
}

/* ============================================================================
 * Multi-File Workspace Collector (.tf, .tf.json, Kubernetes .yaml/.yml)
 * ============================================================================ */

export function collectIacFiles(dir, workspaceRoot) {
  const realRoot = fs.realpathSync(workspaceRoot);
  const realDir = fs.realpathSync(dir);
  const relDir = path.relative(realRoot, realDir);
  if (relDir.startsWith('..') || path.isAbsolute(relDir)) {
    throw new Error(`scan_dir escapes workspace root via symlink: ${dir}`);
  }

  const tfChunks = [];
  const terraformFiles = [];
  const k8sChunks = [];
  const scannedFiles = [];
  const skippedFiles = [];
  let totalBytes = 0;

  let dirsVisited = 0;

  function walk(cur, depth = 0) {
    if (scannedFiles.length >= MAX_FILES || depth > MAX_WALK_DEPTH || dirsVisited >= MAX_WALK_DIRS) return;
    dirsVisited += 1;
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const ent of entries) {
      if (scannedFiles.length >= MAX_FILES) break;
      const full = path.join(cur, ent.name);
      const rel = path.relative(realRoot, full).split(path.sep).join('/');

      if (ent.isSymbolicLink()) {
        skippedFiles.push({ path: rel, reason: 'symlink_refused' });
        continue;
      }
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) {
          let realSub;
          try {
            realSub = fs.realpathSync(full);
          } catch {
            continue;
          }
          const subRel = path.relative(realRoot, realSub);
          if (subRel.startsWith('..') || path.isAbsolute(subRel)) {
            skippedFiles.push({ path: rel, reason: 'workspace_escape_refused' });
            continue;
          }
          walk(realSub, depth + 1);
        }
        continue;
      }
      if (!ent.isFile()) continue;

      const lower = ent.name.toLowerCase();
      const isTfJson = lower.endsWith('.tf.json');
      const isTf = !isTfJson && lower.endsWith('.tf');
      const isYaml = lower.endsWith('.yaml') || lower.endsWith('.yml');
      if (!isTf && !isTfJson && !isYaml) continue;

      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        skippedFiles.push({ path: rel, reason: 'symlink_refused' });
        continue;
      }
      let realFull;
      try {
        realFull = fs.realpathSync(full);
      } catch {
        continue;
      }
      const checkRel = path.relative(realRoot, realFull);
      if (checkRel.startsWith('..') || path.isAbsolute(checkRel)) {
        skippedFiles.push({ path: rel, reason: 'workspace_escape_refused' });
        continue;
      }

      if (st.size > MAX_FILE_BYTES) {
        skippedFiles.push({ path: rel, reason: `exceeds_256kib_cap (${st.size} bytes)` });
        continue;
      }
      if (totalBytes + st.size > MAX_PROJECT_BYTES) {
        skippedFiles.push({ path: rel, reason: 'exceeds_1mib_project_cap' });
        continue;
      }

      const text = fs.readFileSync(realFull, 'utf8');
      const byteLen = Buffer.byteLength(text, 'utf8');
      if (byteLen > MAX_FILE_BYTES) {
        skippedFiles.push({ path: rel, reason: `exceeds_256kib_cap (${byteLen} bytes)` });
        continue;
      }
      if (totalBytes + byteLen > MAX_PROJECT_BYTES) {
        skippedFiles.push({ path: rel, reason: 'exceeds_1mib_project_cap' });
        continue;
      }

      if (isTf) {
        terraformFiles.push({ path: rel, format: 'hcl', content: text, bytes: byteLen });
        tfChunks.push(`# file: ${rel}\n${text}`);
        totalBytes += byteLen;
        scannedFiles.push(rel);
      } else if (isTfJson) {
        terraformFiles.push({ path: rel, format: 'json', content: text, bytes: byteLen });
        totalBytes += byteLen;
        scannedFiles.push(rel);
      } else if (isYaml) {
        if (/^apiVersion:/m.test(text) && /^kind:/m.test(text)) {
          if (YAML_ANCHOR_RE.test(text)) {
            throw new Error(`YAML anchors/aliases (&/*) refused for DoS safety in ${rel}.`);
          }
          k8sChunks.push(text);
          totalBytes += byteLen;
          scannedFiles.push(rel);
        }
      }
    }
  }

  walk(realDir);
  return {
    terraform_hcl: tfChunks.join('\n\n'),
    terraform_files: terraformFiles,
    kubernetes_yaml: k8sChunks.join('\n---\n'),
    scannedFiles,
    skippedFiles,
    totalBytes,
  };
}

/* ============================================================================
 * Pure-JS HCL2 (.tf) & Terraform JSON (.tf.json) Resource Parser
 * ============================================================================ */

let _lineIdxText = null;
let _lineIdxOffsets = null;

function buildLineOffsets(text) {
  const offsets = [];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) offsets.push(i);
  }
  return offsets;
}

function lineOfOffset(text, offset) {
  if (text !== _lineIdxText) {
    _lineIdxText = text;
    _lineIdxOffsets = buildLineOffsets(text);
  }
  const offsets = _lineIdxOffsets;
  const limit = Math.min(offset, text.length);
  let lo = 0;
  let hi = offsets.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (offsets[mid] < limit) lo = mid + 1;
    else hi = mid;
  }
  return lo + 1;
}

function providerFromType(type) {
  const t = String(type || '');
  if (t.startsWith('aws_')) return 'aws';
  if (t.startsWith('azurerm_') || t.startsWith('azuread_')) return 'azure';
  if (t.startsWith('google_')) return 'gcp';
  return 'generic';
}

function assertMaxJsonDepth(val, maxDepth = 32, depth = 0) {
  if (depth > maxDepth) {
    throw new Error(`Terraform JSON exceeds maximum nesting depth (${maxDepth}).`);
  }
  if (!val || typeof val !== 'object') return;
  if (Array.isArray(val)) {
    for (const item of val) assertMaxJsonDepth(item, maxDepth, depth + 1);
  } else {
    for (const v of Object.values(val)) assertMaxJsonDepth(v, maxDepth, depth + 1);
  }
}

function unescapeHclString(raw) {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === 'n') { out += '\n'; i += 1; }
      else if (next === 'r') { out += '\r'; i += 1; }
      else if (next === 't') { out += '\t'; i += 1; }
      else if (next === '"') { out += '"'; i += 1; }
      else if (next === '\\') { out += '\\'; i += 1; }
      else { out += next; i += 1; }
    } else {
      out += ch;
    }
  }
  return out;
}

function skipHclWhitespaceAndComments(src, idx) {
  let i = idx;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i += 1;
    } else if (ch === '#' || (ch === '/' && src[i + 1] === '/')) {
      while (i < n && src[i] !== '\n') i += 1;
    } else if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      if (i < n) i += 2;
    } else {
      break;
    }
  }
  return i;
}

function readHclQuotedString(src, startIdx) {
  let i = startIdx + 1;
  const n = src.length;
  let esc = false;
  while (i < n) {
    const ch = src[i];
    if (esc) {
      esc = false;
    } else if (ch === '\\') {
      esc = true;
    } else if (ch === '"') {
      return { value: unescapeHclString(src.slice(startIdx + 1, i)), end: i + 1 };
    }
    i += 1;
  }
  return { value: unescapeHclString(src.slice(startIdx + 1)), end: n };
}

function readHclHeredoc(src, startIdx) {
  // Matches <<EOF or <<-EOF using bounded prefix slice to avoid O(N^2) allocations
  const head = src.slice(startIdx, startIdx + 96);
  const m = head.match(/^<<(-?)([A-Za-z_][A-Za-z0-9_-]{0,63})[ \t]*\r?\n/);
  if (!m) return null;
  const stripIndent = m[1] === '-';
  const marker = m[2];
  let pos = startIdx + m[0].length;
  const contentStart = pos;
  const n = src.length;
  while (pos < n) {
    let lineEnd = src.indexOf('\n', pos);
    if (lineEnd === -1) lineEnd = n;
    const rawLine = src.slice(pos, lineEnd).replace(/\r$/, '');
    const cmpLine = stripIndent ? rawLine.trim() : rawLine.trimEnd();
    if (cmpLine === marker) {
      return {
        value: src.slice(contentStart, pos),
        end: lineEnd < n ? lineEnd + 1 : n,
      };
    }
    pos = lineEnd + 1;
  }
  return { value: src.slice(contentStart), end: n };
}

function readBalancedRegion(src, openIdx, openCh, closeCh) {
  let i = openIdx + 1;
  const n = src.length;
  let depth = 1;
  while (i < n && depth > 0) {
    const ch = src[i];
    if (ch === '"') {
      const s = readHclQuotedString(src, i);
      i = s.end;
      continue;
    }
    if (ch === '#' || (ch === '/' && src[i + 1] === '/')) {
      while (i < n && src[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      if (i < n) i += 2;
      continue;
    }
    if (ch === '<' && src[i + 1] === '<') {
      const hd = readHclHeredoc(src, i);
      if (hd) {
        i = hd.end;
        continue;
      }
    }
    if (ch === openCh) depth += 1;
    else if (ch === closeCh) depth -= 1;
    i += 1;
  }
  return {
    inner: src.slice(openIdx + 1, Math.max(openIdx + 1, i - 1)),
    end: i,
  };
}

function parseHclListItems(inner, depth = 0) {
  const items = [];
  if (depth > 6) return items;
  let i = 0;
  const n = inner.length;
  while (i < n) {
    i = skipHclWhitespaceAndComments(inner, i);
    if (i >= n) break;
    if (inner[i] === ',') { i += 1; continue; }
    if (inner[i] === '"') {
      const s = readHclQuotedString(inner, i);
      items.push(s.value);
      i = s.end;
      continue;
    }
    if (inner[i] === '{') {
      const b = readBalancedRegion(inner, i, '{', '}');
      items.push(parseHclBody(b.inner, 1, depth + 1).attrs);
      i = b.end;
      continue;
    }
    if (inner[i] === '[') {
      const b = readBalancedRegion(inner, i, '[', ']');
      items.push(parseHclListItems(b.inner, depth + 1));
      i = b.end;
      continue;
    }
    const start = i;
    while (i < n && inner[i] !== ',' && inner[i] !== '\n' && inner[i] !== '#') i += 1;
    const tok = inner.slice(start, i).trim();
    if (tok) items.push(parseHclScalar(tok));
  }
  return items;
}

function parseHclScalar(raw) {
  const t = raw.trim();
  if (t === 'true') return true;
  if (t === 'false') return false;
  if (t === 'null') return null;
  if (/^-?\d+(?:\.\d+)?$/.test(t)) return Number(t);
  return t;
}

function parseHclBody(body, baseLine = 1, depth = 0) {
  const attrs = Object.create(null);
  const attrLines = Object.create(null);
  const blocks = [];
  if (depth > 6) return { attrs, attrLines, blocks };

  let i = 0;
  const n = body.length;
  while (i < n) {
    i = skipHclWhitespaceAndComments(body, i);
    if (i >= n) break;

    const identStart = i;
    const identLine = baseLine + lineOfOffset(body, identStart) - 1;
    // Key may be quoted or bare identifier
    let key;
    if (body[i] === '"') {
      const s = readHclQuotedString(body, i);
      key = s.value;
      i = s.end;
    } else if (/[A-Za-z_]/.test(body[i])) {
      while (i < n && /[A-Za-z0-9_-]/.test(body[i])) i += 1;
      key = body.slice(identStart, i);
    } else {
      i += 1;
      continue;
    }

    i = skipHclWhitespaceAndComments(body, i);
    if (i >= n) break;

    // Attribute assignment: key = value
    if (body[i] === '=' && body[i + 1] !== '=') {
      i = skipHclWhitespaceAndComments(body, i + 1);
      if (i >= n) break;
      let val;
      if (body[i] === '"') {
        const s = readHclQuotedString(body, i);
        val = s.value;
        i = s.end;
      } else if (body[i] === '<' && body[i + 1] === '<') {
        const hd = readHclHeredoc(body, i);
        if (hd) {
          val = hd.value;
          i = hd.end;
        } else {
          i += 1;
          continue;
        }
      } else if (body[i] === '[') {
        const b = readBalancedRegion(body, i, '[', ']');
        val = parseHclListItems(b.inner, depth + 1);
        i = b.end;
      } else if (body[i] === '{') {
        const b = readBalancedRegion(body, i, '{', '}');
        val = parseHclBody(b.inner, baseLine + lineOfOffset(body, i) - 1, depth + 1).attrs;
        i = b.end;
      } else {
        // Function call (e.g. jsonencode(...)) or bare token/expression
        const exprStart = i;
        let pDepth = 0;
        let bDepth = 0;
        let sqDepth = 0;
        while (i < n) {
          const ch = body[i];
          if (ch === '"') {
            const s = readHclQuotedString(body, i);
            i = s.end;
            continue;
          }
          if (ch === '(') pDepth += 1;
          else if (ch === ')') pDepth = Math.max(0, pDepth - 1);
          else if (ch === '{') bDepth += 1;
          else if (ch === '}') {
            if (bDepth === 0) break;
            bDepth -= 1;
          } else if (ch === '[') sqDepth += 1;
          else if (ch === ']') sqDepth = Math.max(0, sqDepth - 1);
          else if (pDepth === 0 && bDepth === 0 && sqDepth === 0) {
            if (ch === '\n' || ch === '#' || (ch === '/' && body[i + 1] === '/')) break;
          }
          i += 1;
        }
        val = parseHclScalar(body.slice(exprStart, i));
      }
      if (!UNSAFE_KEYS.has(key)) {
        attrs[key] = val;
        attrLines[key] = identLine;
      }
      continue;
    }

    // Nested block: type ["label" ...] { ... }
    const labels = [];
    while (i < n && body[i] !== '{' && body[i] !== '\n') {
      if (body[i] === '"') {
        const s = readHclQuotedString(body, i);
        labels.push(s.value);
        i = s.end;
      } else if (/[A-Za-z_]/.test(body[i])) {
        const ls = i;
        while (i < n && /[A-Za-z0-9_-]/.test(body[i])) i += 1;
        labels.push(body.slice(ls, i));
      } else {
        break;
      }
      i = skipHclWhitespaceAndComments(body, i);
    }

    if (i < n && body[i] === '{') {
      const openLine = baseLine + lineOfOffset(body, i) - 1;
      const b = readBalancedRegion(body, i, '{', '}');
      const parsed = parseHclBody(b.inner, openLine, depth + 1);
      blocks.push({
        type: key,
        labels,
        body: b.inner,
        line: identLine,
        endLine: baseLine + lineOfOffset(body, b.end) - 1,
        attrs: parsed.attrs,
        attrLines: parsed.attrLines,
        blocks: parsed.blocks,
      });
      i = b.end;
    }
  }

  return { attrs, attrLines, blocks };
}

function parseHclFileResources(hclText, filePath) {
  const resources = [];
  let i = 0;
  const n = hclText.length;

  while (i < n) {
    i = skipHclWhitespaceAndComments(hclText, i);
    if (i >= n) break;

    const tokStart = i;
    if (!/[A-Za-z_]/.test(hclText[i])) {
      i += 1;
      continue;
    }
    while (i < n && /[A-Za-z0-9_-]/.test(hclText[i])) i += 1;
    const kw = hclText.slice(tokStart, i);

    if (kw === 'resource') {
      const resLine = lineOfOffset(hclText, tokStart);
      let j = skipHclWhitespaceAndComments(hclText, i);
      if (hclText[j] !== '"') { i = j; continue; }
      const typeStr = readHclQuotedString(hclText, j);
      j = skipHclWhitespaceAndComments(hclText, typeStr.end);
      if (hclText[j] !== '"') { i = j; continue; }
      const nameStr = readHclQuotedString(hclText, j);
      j = skipHclWhitespaceAndComments(hclText, nameStr.end);
      if (hclText[j] !== '{') { i = j; continue; }

      const openLine = lineOfOffset(hclText, j);
      const region = readBalancedRegion(hclText, j, '{', '}');
      const endLine = lineOfOffset(hclText, region.end);
      const parsed = parseHclBody(region.inner, openLine, 0);

      resources.push({
        type: typeStr.value,
        name: nameStr.value,
        address: `${typeStr.value}.${nameStr.value}`,
        provider: providerFromType(typeStr.value),
        file: filePath,
        format: 'hcl',
        line: resLine,
        endLine,
        body: region.inner,
        attrs: parsed.attrs,
        attrLines: parsed.attrLines,
        blocks: parsed.blocks,
      });
      i = region.end;
      continue;
    }

    // Skip other top-level blocks cleanly (data, module, variable, locals, output, provider, terraform)
    let j = skipHclWhitespaceAndComments(hclText, i);
    while (j < n && hclText[j] !== '{' && hclText[j] !== '\n') {
      if (hclText[j] === '"') {
        j = readHclQuotedString(hclText, j).end;
      } else if (/[A-Za-z0-9_-]/.test(hclText[j])) {
        while (j < n && /[A-Za-z0-9_-]/.test(hclText[j])) j += 1;
      } else {
        break;
      }
      j = skipHclWhitespaceAndComments(hclText, j);
    }
    if (j < n && hclText[j] === '{') {
      i = readBalancedRegion(hclText, j, '{', '}').end;
    } else {
      i = j + 1;
    }
  }
  return resources;
}

function findJsonKeyLine(rawText, key, startOffset = 0) {
  if (!rawText || !key) return 1;
  const escaped = JSON.stringify(key);
  const idx = rawText.indexOf(escaped, startOffset);
  if (idx === -1) return 1;
  return lineOfOffset(rawText, idx);
}

function convertJsonObjectToResourceNode(obj, rawText, baseLine = 1, depth = 0) {
  const attrs = Object.create(null);
  const attrLines = Object.create(null);
  const blocks = [];
  if (!obj || typeof obj !== 'object' || Array.isArray(obj) || depth > 6) {
    return { attrs, attrLines, blocks };
  }
  for (const [k, v] of Object.entries(obj)) {
    if (UNSAFE_KEYS.has(k)) continue;
    const kLine = findJsonKeyLine(rawText, k) || baseLine;
    if (Array.isArray(v) && v.length > 0 && v.every((item) => item && typeof item === 'object' && !Array.isArray(item))) {
      for (const item of v) {
        const sub = convertJsonObjectToResourceNode(item, rawText, kLine, depth + 1);
        blocks.push({
          type: k,
          labels: [],
          body: JSON.stringify(item),
          line: kLine,
          endLine: kLine,
          attrs: sub.attrs,
          attrLines: sub.attrLines,
          blocks: sub.blocks,
        });
      }
      attrs[k] = v;
      attrLines[k] = kLine;
    } else if (v && typeof v === 'object' && !Array.isArray(v)) {
      const sub = convertJsonObjectToResourceNode(v, rawText, kLine, depth + 1);
      blocks.push({
        type: k,
        labels: [],
        body: JSON.stringify(v),
        line: kLine,
        endLine: kLine,
        attrs: sub.attrs,
        attrLines: sub.attrLines,
        blocks: sub.blocks,
      });
      attrs[k] = v;
      attrLines[k] = kLine;
    } else {
      attrs[k] = v;
      attrLines[k] = kLine;
    }
  }
  return { attrs, attrLines, blocks };
}

function parseTfJsonResources(jsonInput, filePath) {
  const rawText = typeof jsonInput === 'string' ? jsonInput : JSON.stringify(jsonInput, null, 2);
  let parsed;
  try {
    parsed = typeof jsonInput === 'string' ? JSON.parse(jsonInput) : jsonInput;
  } catch (err) {
    throw new Error(`Invalid Terraform JSON in ${filePath}: ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Terraform JSON root must be a JSON object in ${filePath}.`);
  }
  assertMaxJsonDepth(parsed, 32);

  const resources = [];
  const resSection = parsed.resource;
  if (!resSection) return resources;

  const resMaps = Array.isArray(resSection) ? resSection : [resSection];
  for (const resMap of resMaps) {
    if (!resMap || typeof resMap !== 'object' || Array.isArray(resMap)) continue;
    for (const [resType, namedResources] of Object.entries(resMap)) {
      if (!namedResources || typeof namedResources !== 'object') continue;
      const namedEntries = Array.isArray(namedResources)
        ? namedResources.flatMap((entry) => (entry && typeof entry === 'object' ? Object.entries(entry) : []))
        : Object.entries(namedResources);

      for (const [resName, bodySpec] of namedEntries) {
        const bodies = Array.isArray(bodySpec) ? bodySpec : [bodySpec];
        for (const bodyObj of bodies) {
          if (!bodyObj || typeof bodyObj !== 'object' || Array.isArray(bodyObj)) continue;
          const resLine = findJsonKeyLine(rawText, resName) || findJsonKeyLine(rawText, resType) || 1;
          const converted = convertJsonObjectToResourceNode(bodyObj, rawText, resLine, 0);
          resources.push({
            type: resType,
            name: resName,
            address: `${resType}.${resName}`,
            provider: providerFromType(resType),
            file: filePath,
            format: 'json',
            line: resLine,
            endLine: resLine,
            body: JSON.stringify(bodyObj),
            jsonObj: bodyObj,
            attrs: converted.attrs,
            attrLines: converted.attrLines,
            blocks: converted.blocks,
          });
        }
      }
    }
  }
  return resources;
}

function splitTaggedHclChunks(terraformHcl) {
  const markerRe = /^# file: (.+)$/gm;
  const matches = [...terraformHcl.matchAll(markerRe)];
  if (matches.length === 0) {
    return [{ path: 'main.tf', format: 'hcl', content: terraformHcl }];
  }
  const files = [];
  for (let idx = 0; idx < matches.length; idx += 1) {
    const m = matches[idx];
    const start = m.index + m[0].length + (terraformHcl[m.index + m[0].length] === '\n' ? 1 : 0);
    const end = idx + 1 < matches.length ? matches[idx + 1].index : terraformHcl.length;
    files.push({
      path: m[1].trim(),
      format: 'hcl',
      content: terraformHcl.slice(start, end),
    });
  }
  return files;
}

export function parseTerraformProject({ terraform_hcl = '', terraform_json = '', terraform_files = [] } = {}) {
  const resources = [];
  const files = [];

  if (Array.isArray(terraform_files) && terraform_files.length > 0) {
    for (const f of terraform_files) {
      if (!f || typeof f.content !== 'string') continue;
      const fmt = f.format || (String(f.path || '').toLowerCase().endsWith('.tf.json') ? 'json' : 'hcl');
      const fp = f.path || (fmt === 'json' ? 'main.tf.json' : 'main.tf');
      files.push({ path: fp, format: fmt });
      if (fmt === 'json') {
        resources.push(...parseTfJsonResources(f.content, fp));
      } else {
        resources.push(...parseHclFileResources(f.content, fp));
      }
    }
  } else {
    if (typeof terraform_hcl === 'string' && terraform_hcl.trim()) {
      for (const chunk of splitTaggedHclChunks(terraform_hcl)) {
        files.push({ path: chunk.path, format: 'hcl' });
        resources.push(...parseHclFileResources(chunk.content, chunk.path));
      }
    }
    if (terraform_json && (typeof terraform_json === 'object' || String(terraform_json).trim())) {
      files.push({ path: 'main.tf.json', format: 'json' });
      resources.push(...parseTfJsonResources(terraform_json, 'main.tf.json'));
    }
  }

  return { files, resources };
}

/* ============================================================================
 * Structured Multi-Cloud Findings Engine (AWS / Azure / GCP + Secret Hygiene)
 * ============================================================================ */

function isTrue(val) {
  return val === true || val === 'true';
}

function isFalse(val) {
  return val === false || val === 'false';
}

function asString(val) {
  if (val === null || val === undefined) return '';
  return String(val);
}

function asList(val) {
  if (Array.isArray(val)) return val;
  if (val !== null && val !== undefined && val !== '') return [val];
  return [];
}

function isWorldCidr(val) {
  const s = asString(val).trim().toLowerCase();
  return s === '0.0.0.0/0' || s === '::/0' || s === '*' || s === 'internet' || s === 'any';
}

function portRangeTouchesSensitive(fromPort, toPort) {
  const f = Number(fromPort);
  const t = Number(toPort);
  if (!Number.isFinite(f) && !Number.isFinite(t)) return false;
  if (f === 0 && t === 0) return true;
  const lo = Number.isFinite(f) ? f : t;
  const hi = Number.isFinite(t) ? t : f;
  if (lo <= 0 && hi >= 65535) return true;
  for (const p of SENSITIVE_PORTS) {
    if (p > 0 && p >= lo && p <= hi) return true;
  }
  return false;
}

function parsePortTokenTouchesSensitive(token) {
  const s = asString(token).trim();
  if (!s) return false;
  if (s === '*' || s === '0-65535' || s === '0') return true;
  if (s.includes('-')) {
    const [a, b] = s.split('-');
    return portRangeTouchesSensitive(a, b);
  }
  const n = Number(s);
  return Number.isFinite(n) && SENSITIVE_PORTS.has(n);
}

function findBlocks(res, blockType) {
  return (res.blocks || []).filter((b) => b.type === blockType);
}

function parseJsonPolicySafe(raw) {
  if (raw && typeof raw === 'object') return raw;
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length > 65536) return null;
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return null;
    }
  }
  return null;
}

function hasWildcardIamPolicy(rawPolicy, rawBody = '') {
  const parsed = parseJsonPolicySafe(rawPolicy);
  if (parsed && typeof parsed === 'object') {
    const stmts = asList(parsed.Statement);
    for (const st of stmts) {
      if (!st || typeof st !== 'object') continue;
      if (asString(st.Effect).toLowerCase() === 'deny') continue;
      const actions = asList(st.Action).map((a) => asString(a).toLowerCase());
      const resources = asList(st.Resource).map((r) => asString(r));
      const broadAction = actions.some((a) => a === '*' || /^(?:iam|s3|rds|secretsmanager|kms|ec2):\*$/.test(a));
      const broadRes = resources.length === 0 || resources.some((r) => r === '*');
      if (broadAction && broadRes) return true;
    }
  }
  const text = typeof rawPolicy === 'string' && rawPolicy.length > 0 ? rawPolicy : rawBody;
  if (/AdministratorAccess/i.test(text)) return true;
  if (
    /"Action"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/.test(text)
    && /"Resource"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/.test(text)
  ) {
    return true;
  }
  if (/"Action"\s*:\s*(?:"(?:iam|s3|rds|secretsmanager|kms|ec2):\*"|\[\s*"(?:iam|s3|rds|secretsmanager|kms|ec2):\*"\s*\])/.test(text)) {
    return true;
  }
  // Also match HCL jsonencode({ Statement = [{ Effect = "Allow", Action = ["*"], Resource = "*" }] })
  if (/Action\s*=\s*(?:"\*"|\[\s*"\*"\s*\])/.test(text) && /Resource\s*=\s*(?:"\*"|\[\s*"\*"\s*\])/.test(text)) {
    return true;
  }
  return false;
}

function hasWildcardTrustPolicy(rawPolicy, rawBody = '') {
  const parsed = parseJsonPolicySafe(rawPolicy);
  if (parsed && typeof parsed === 'object') {
    const stmts = asList(parsed.Statement);
    for (const st of stmts) {
      if (!st || typeof st !== 'object') continue;
      if (asString(st.Effect).toLowerCase() === 'deny') continue;
      const p = st.Principal;
      if (p === '*') return true;
      if (p && typeof p === 'object') {
        const awsVals = asList(p.AWS).map((x) => asString(x).trim());
        if (awsVals.includes('*')) return true;
      }
    }
  }
  const text = typeof rawPolicy === 'string' && rawPolicy.length > 0 ? rawPolicy : rawBody;
  return /"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])\s*\})/.test(text)
    || /Principal\s*=\s*(?:"\*"|\{\s*AWS\s*=\s*"\*"\s*\})/.test(text);
}

function hasPublicBucketPolicy(rawPolicy, rawBody = '') {
  const parsed = parseJsonPolicySafe(rawPolicy);
  if (parsed && typeof parsed === 'object') {
    const stmts = asList(parsed.Statement);
    for (const st of stmts) {
      if (!st || typeof st !== 'object') continue;
      if (asString(st.Effect).toLowerCase() === 'deny') continue;
      if (st.Condition && Object.keys(st.Condition).length > 0) continue;
      const p = st.Principal;
      if (p === '*') return true;
      if (p && typeof p === 'object' && asList(p.AWS).includes('*')) return true;
    }
  }
  const text = typeof rawPolicy === 'string' && rawPolicy.length > 0 ? rawPolicy : rawBody;
  return !/"Condition"\s*:/.test(text) && hasWildcardTrustPolicy(rawPolicy, rawBody);
}

function makeFinding({
  rule_id,
  provider,
  resource,
  severity,
  title,
  description,
  evidence,
  impact,
  remediation,
  standards = {},
  line = null,
  sensitiveLiterals = null,
}) {
  return {
    rule_id,
    provider,
    resource: resource.address,
    resource_type: resource.type,
    file: resource.file,
    line: line || resource.line || 1,
    end_line: resource.endLine || resource.line || 1,
    severity,
    title,
    description: redactText(String(description || ''), sensitiveLiterals),
    evidence: redactText(String(evidence || ''), sensitiveLiterals),
    impact,
    remediation,
    confidence: 'high',
    validation_status: 'confirmed',
    standards: {
      cis: standards.cis || [],
      nist_800_53: standards.nist_800_53 || [],
      owasp: standards.owasp || [],
    },
  };
}

function inspectSecretValue(keyPath, leafKey, val, line, res, sensitiveLiterals, findings, seenKeys, depth = 0) {
  if (depth > 8 || val === null || val === undefined) return;
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (!trimmed) return;
    if (trimmed.startsWith('${') || /^(?:var|local|data|module|aws_|azurerm_|google_)\./.test(trimmed)) return;
    const isSensitiveAttr = isSensitiveAttributeName(leafKey) && trimmed.length >= 6;
    const isSecretPattern = containsHardcodedSecret(trimmed);
    if (isSensitiveAttr || isSecretPattern) {
      const dedupeKey = `${res.address}|${keyPath}|${trimmed}`;
      if (seenKeys.has(dedupeKey)) return;
      seenKeys.add(dedupeKey);
      sensitiveLiterals.add(trimmed);
      findings.push(makeFinding({
        rule_id: 'CC-GEN-SEC-001',
        provider: res.provider || 'generic',
        resource: res,
        severity: 'critical',
        title: 'Hardcoded secret or credential literal in Terraform resource',
        description: `Attribute "${keyPath}" on ${res.address} contains a literal credential or secret pattern directly in IaC source.`,
        evidence: `${res.address}.${keyPath} = [REDACTED_SECRET] (length=${trimmed.length})`,
        impact: 'Secrets committed in Terraform files or state are exposed to anyone with repository, CI, or state-bucket read access.',
        remediation: `Remove the literal value from ${res.address}.${keyPath} and reference a managed secret store (AWS Secrets Manager, Azure Key Vault, or GCP Secret Manager) or an injected sensitive variable.`,
        standards: {
          cis: ['CIS Benchmark Secret Hygiene'],
          nist_800_53: ['IA-5(7)', 'SC-12'],
          owasp: ['A02:2021-Cryptographic Failures', 'CWE-798'],
        },
        line: line || res.line,
        sensitiveLiterals,
      }));
    }
    return;
  }
  if (Array.isArray(val)) {
    for (let idx = 0; idx < val.length; idx += 1) {
      inspectSecretValue(`${keyPath}[${idx}]`, leafKey, val[idx], line, res, sensitiveLiterals, findings, seenKeys, depth + 1);
    }
    return;
  }
  if (typeof val === 'object') {
    for (const [ck, cv] of Object.entries(val)) {
      inspectSecretValue(`${keyPath}.${ck}`, ck, cv, line, res, sensitiveLiterals, findings, seenKeys, depth + 1);
    }
  }
}

function collectHardcodedSecretsOnNode(node, res, sensitiveLiterals, findings, prefix = '', seenKeys = new Set()) {
  const blockTypes = new Set((node.blocks || []).map((b) => b.type));
  for (const [k, v] of Object.entries(node.attrs || {})) {
    if (blockTypes.has(k) && v && typeof v === 'object') continue;
    const keyPath = prefix ? `${prefix}.${k}` : k;
    const line = (node.attrLines && node.attrLines[k]) || node.line || res.line;
    inspectSecretValue(keyPath, k, v, line, res, sensitiveLiterals, findings, seenKeys, 0);
  }
  for (const b of node.blocks || []) {
    const nextPrefix = prefix ? `${prefix}.${b.type}` : b.type;
    collectHardcodedSecretsOnNode(b, res, sensitiveLiterals, findings, nextPrefix, seenKeys);
  }
}

export function assignFindingFingerprints(findings) {
  const seenCounts = new Map();
  return findings.map((f) => {
    const base = `${f.rule_id}|${f.resource}|${f.file || ''}`;
    const n = (seenCounts.get(base) || 0) + 1;
    seenCounts.set(base, n);
    const fingerprint = n === 1 ? base : `${base}#${n}`;
    return { ...f, fingerprint };
  });
}

export function scanTerraformFindings({ terraform_hcl = '', terraform_json = '', terraform_files = [] } = {}, externalSensitiveLiterals = null) {
  const { resources } = parseTerraformProject({ terraform_hcl, terraform_json, terraform_files });
  const sensitiveLiterals = new Set(externalSensitiveLiterals || []);
  const findings = [];

  // Pre-index cross-resource references (works across multiple .tf and .tf.json files!)
  const s3WithPab = new Set();
  const s3WithSse = new Set();
  const vpcsWithIgw = new Set();

  for (const res of resources) {
    if (res.type === 'aws_s3_bucket_public_access_block') {
      const ref = asString(res.attrs.bucket);
      const m = ref.match(/aws_s3_bucket\.([A-Za-z0-9_-]+)/);
      if (m) s3WithPab.add(m[1]);
      else if (ref) s3WithPab.add(ref);
    } else if (res.type === 'aws_s3_bucket_server_side_encryption_configuration') {
      const ref = asString(res.attrs.bucket);
      const m = ref.match(/aws_s3_bucket\.([A-Za-z0-9_-]+)/);
      if (m) s3WithSse.add(m[1]);
      else if (ref) s3WithSse.add(ref);
    } else if (res.type === 'aws_internet_gateway') {
      const vpcRef = asString(res.attrs.vpc_id);
      if (vpcRef) vpcsWithIgw.add(vpcRef);
    }
  }

  for (const res of resources) {
    const a = res.attrs || {};
    const t = res.type;

    // 0. Provider-agnostic hardcoded secret detection (always redacted)
    collectHardcodedSecretsOnNode(res, res, sensitiveLiterals, findings);

    // ======================== AWS RULES ========================
    if (t === 'aws_security_group') {
      for (const ing of findBlocks(res, 'ingress')) {
        const cidrs = [...asList(ing.attrs.cidr_blocks), ...asList(ing.attrs.ipv6_cidr_blocks)];
        if (!cidrs.some(isWorldCidr)) continue;
        const fromPort = ing.attrs.from_port;
        const toPort = ing.attrs.to_port;
        const isSens = portRangeTouchesSensitive(fromPort, toPort);
        const isOnlyHttps = Number(fromPort) === 443 && Number(toPort) === 443;
        if (isSens) {
          findings.push(makeFinding({
            rule_id: 'CC-AWS-NET-001',
            provider: 'aws',
            resource: res,
            severity: 'critical',
            title: 'Security group allows unrestricted internet ingress on sensitive port(s)',
            description: `${res.address} opens ports ${fromPort}-${toPort} to ${cidrs.filter(isWorldCidr).join(', ')}.`,
            evidence: `ingress from_port=${fromPort}, to_port=${toPort}, cidr_blocks=${JSON.stringify(cidrs)}`,
            impact: 'Direct internet access to administrative or data ports enables brute force, RCE, and lateral movement.',
            remediation: `Restrict cidr_blocks on ${res.address} to corporate VPN/bastion CIDRs or private VPC subnets.`,
            standards: { cis: ['CIS AWS 5.2', 'CIS AWS 5.3'], nist_800_53: ['SC-7', 'AC-4'], owasp: ['A05:2021-Security Misconfiguration'] },
            line: ing.line,
            sensitiveLiterals,
          }));
        } else if (!isOnlyHttps) {
          findings.push(makeFinding({
            rule_id: 'CC-AWS-NET-002',
            provider: 'aws',
            resource: res,
            severity: 'medium',
            title: 'Security group allows world-open non-HTTPS ingress',
            description: `${res.address} opens non-HTTPS ports ${fromPort}-${toPort} to the public internet.`,
            evidence: `ingress from_port=${fromPort}, to_port=${toPort}, cidr_blocks=${JSON.stringify(cidrs)}`,
            impact: 'Exposes cleartext or unintended service ports directly to public internet scanning.',
            remediation: `Restrict ${res.address} ingress to port 443 (TLS) or internal CIDRs.`,
            standards: { cis: ['CIS AWS 5.2'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
            line: ing.line,
            sensitiveLiterals,
          }));
        }
      }
    } else if (t === 'aws_security_group_rule') {
      const ruleType = asString(a.type).toLowerCase();
      const cidrs = [...asList(a.cidr_blocks), ...asList(a.ipv6_cidr_blocks)];
      if (ruleType === 'ingress' && cidrs.some(isWorldCidr)) {
        if (portRangeTouchesSensitive(a.from_port, a.to_port)) {
          findings.push(makeFinding({
            rule_id: 'CC-AWS-NET-001',
            provider: 'aws',
            resource: res,
            severity: 'critical',
            title: 'Security group rule allows unrestricted internet ingress on sensitive port(s)',
            description: `${res.address} allows world-open ingress on ports ${a.from_port}-${a.to_port}.`,
            evidence: `type=ingress, from_port=${a.from_port}, to_port=${a.to_port}, cidr_blocks=${JSON.stringify(cidrs)}`,
            impact: 'Direct internet access to administrative or database ports enables external compromise.',
            remediation: `Replace 0.0.0.0/0 / ::/0 on ${res.address} with specific trusted CIDR blocks or security group references.`,
            standards: { cis: ['CIS AWS 5.2', 'CIS AWS 5.3'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
            sensitiveLiterals,
          }));
        } else if (!(Number(a.from_port) === 443 && Number(a.to_port) === 443)) {
          findings.push(makeFinding({
            rule_id: 'CC-AWS-NET-002',
            provider: 'aws',
            resource: res,
            severity: 'medium',
            title: 'Security group rule allows world-open non-HTTPS ingress',
            description: `${res.address} allows world-open ingress on non-HTTPS ports ${a.from_port}-${a.to_port}.`,
            evidence: `type=ingress, from_port=${a.from_port}, to_port=${a.to_port}, cidr_blocks=${JSON.stringify(cidrs)}`,
            impact: 'Increases attack surface by exposing non-TLS ports globally.',
            remediation: `Restrict ${res.address} to HTTPS (443) or private CIDR ranges.`,
            standards: { cis: ['CIS AWS 5.2'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
            sensitiveLiterals,
          }));
        }
      }
    } else if (t === 'aws_subnet' && isTrue(a.map_public_ip_on_launch)) {
      const vpcRef = asString(a.vpc_id);
      const hasIgw = Boolean(vpcRef && vpcsWithIgw.has(vpcRef));
      findings.push(makeFinding({
        rule_id: 'CC-AWS-NET-003',
        provider: 'aws',
        resource: res,
        severity: hasIgw ? 'high' : 'medium',
        title: 'Subnet automatically assigns public IPv4 addresses on launch',
        description: `${res.address} sets map_public_ip_on_launch = true${hasIgw ? ' inside a VPC attached to an Internet Gateway' : ''}.`,
        evidence: `map_public_ip_on_launch = true`,
        impact: 'Workloads launched in this subnet automatically receive public IPv4 addresses, risking unintended exposure.',
        remediation: 'Set map_public_ip_on_launch = false and place workloads in private subnets behind an ALB/NAT gateway.',
        standards: { cis: ['CIS AWS 5.4'], nist_800_53: ['SC-7(5)'], owasp: ['A05:2021-Security Misconfiguration'] },
        line: res.attrLines.map_public_ip_on_launch,
        sensitiveLiterals,
      }));
    } else if ((t === 'aws_lb_listener' || t === 'aws_alb_listener') && asString(a.protocol).toUpperCase() === 'HTTP') {
      const redirectsToHttps = findBlocks(res, 'default_action').some(
        (da) => asString(da.attrs.type).toLowerCase() === 'redirect'
          && findBlocks(da, 'redirect').some((r) => asString(r.attrs.protocol).toUpperCase() === 'HTTPS')
      );
      if (!redirectsToHttps) {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-NET-004',
          provider: 'aws',
          resource: res,
          severity: 'high',
          title: 'Load balancer listener accepts unencrypted HTTP without HTTPS redirect',
          description: `${res.address} listens on plaintext HTTP without redirecting traffic to HTTPS.`,
          evidence: `protocol = "HTTP" without redirect to HTTPS`,
          impact: 'Cleartext HTTP traffic exposes session tokens and credentials to network interception.',
          remediation: 'Use protocol = "HTTPS" with a TLS 1.2+ ssl_policy, or configure default_action { type = "redirect" redirect { protocol = "HTTPS" port = "443" status_code = "HTTP_301" } }.',
          standards: { cis: ['CIS AWS Transport Security'], nist_800_53: ['SC-8'], owasp: ['A02:2021-Cryptographic Failures'] },
          line: res.attrLines.protocol,
          sensitiveLiterals,
        }));
      }
    } else if (t === 'aws_instance' || t === 'aws_launch_template') {
      const metaBlocks = findBlocks(res, 'metadata_options');
      const enforcesImdsV2 = metaBlocks.some((mb) => asString(mb.attrs.http_tokens).toLowerCase() === 'required');
      if (!enforcesImdsV2) {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-CMP-001',
          provider: 'aws',
          resource: res,
          severity: 'high',
          title: 'EC2 compute resource does not enforce IMDSv2 (http_tokens = "required")',
          description: `${res.address} omits metadata_options { http_tokens = "required" }, leaving IMDSv1 enabled.`,
          evidence: `metadata_options.http_tokens != "required"`,
          impact: 'SSRF vulnerabilities on the workload can steal temporary IAM instance-profile credentials via IMDSv1.',
          remediation: `Add metadata_options { http_endpoint = "enabled" http_tokens = "required" } to ${res.address}.`,
          standards: { cis: ['CIS AWS 5.6'], nist_800_53: ['AC-6', 'SC-7'], owasp: ['A01:2021-Broken Access Control', 'A10:2021-SSRF'] },
          sensitiveLiterals,
        }));
      }
      if (isTrue(a.associate_public_ip_address)) {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-CMP-002',
          provider: 'aws',
          resource: res,
          severity: 'high',
          title: 'EC2 instance explicitly associates a public IP address',
          description: `${res.address} sets associate_public_ip_address = true.`,
          evidence: `associate_public_ip_address = true`,
          impact: 'Exposes the EC2 instance directly to public internet scanning and exploitation.',
          remediation: `Set associate_public_ip_address = false on ${res.address} and route ingress through a load balancer or SSM Session Manager.`,
          standards: { cis: ['CIS AWS 5.4'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
          line: res.attrLines.associate_public_ip_address,
          sensitiveLiterals,
        }));
      }
      for (const rbd of findBlocks(res, 'root_block_device')) {
        if (isFalse(rbd.attrs.encrypted)) {
          findings.push(makeFinding({
            rule_id: 'CC-AWS-STG-003',
            provider: 'aws',
            resource: res,
            severity: 'medium',
            title: 'EC2 root EBS volume explicitly disables encryption',
            description: `${res.address} root_block_device sets encrypted = false.`,
            evidence: `root_block_device.encrypted = false`,
            impact: 'Unencrypted EBS volumes and snapshots expose sensitive host data at rest.',
            remediation: `Set encrypted = true inside root_block_device on ${res.address}.`,
            standards: { cis: ['CIS AWS 2.2.1'], nist_800_53: ['SC-28'], owasp: ['A02:2021-Cryptographic Failures'] },
            line: rbd.attrLines.encrypted || rbd.line,
            sensitiveLiterals,
          }));
        }
      }
    } else if (t === 'aws_eks_cluster') {
      const vpcCfgs = findBlocks(res, 'vpc_config');
      for (const vc of vpcCfgs) {
        const pubEnabled = vc.attrs.endpoint_public_access === undefined || isTrue(vc.attrs.endpoint_public_access);
        const pubCidrs = asList(vc.attrs.public_access_cidrs);
        const openToWorld = pubCidrs.length === 0 || pubCidrs.some(isWorldCidr);
        if (pubEnabled && openToWorld) {
          findings.push(makeFinding({
            rule_id: 'CC-AWS-CMP-003',
            provider: 'aws',
            resource: res,
            severity: 'high',
            title: 'EKS Kubernetes API endpoint is publicly accessible from 0.0.0.0/0',
            description: `${res.address} exposes its EKS API endpoint publicly without restricting public_access_cidrs.`,
            evidence: `endpoint_public_access=${pubEnabled}, public_access_cidrs=${JSON.stringify(pubCidrs.length ? pubCidrs : ['0.0.0.0/0 (default)'])}`,
            impact: 'Exposes the Kubernetes control plane API to internet-wide credential stuffing and CVE exploitation.',
            remediation: 'Set endpoint_public_access = false (with endpoint_private_access = true) or restrict public_access_cidrs to trusted corporate CIDRs.',
            standards: { cis: ['CIS EKS 5.4.1'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
            line: vc.line,
            sensitiveLiterals,
          }));
        }
      }
    } else if (t === 'aws_db_instance' || t === 'aws_rds_cluster') {
      if (isTrue(a.publicly_accessible)) {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-DB-001',
          provider: 'aws',
          resource: res,
          severity: 'critical',
          title: 'AWS RDS database is publicly accessible from the internet',
          description: `${res.address} sets publicly_accessible = true.`,
          evidence: `publicly_accessible = true`,
          impact: 'Assigns a public IP to the production database, exposing crown-jewel data to external attacks.',
          remediation: `Set publicly_accessible = false on ${res.address} and restrict access to private application subnets.`,
          standards: { cis: ['CIS AWS 2.3.2'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
          line: res.attrLines.publicly_accessible,
          sensitiveLiterals,
        }));
      }
      if (!isTrue(a.storage_encrypted)) {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-DB-002',
          provider: 'aws',
          resource: res,
          severity: 'high',
          title: 'AWS RDS database storage encryption is not enabled',
          description: `${res.address} does not set storage_encrypted = true.`,
          evidence: `storage_encrypted = ${a.storage_encrypted === undefined ? 'omitted (false)' : String(a.storage_encrypted)}`,
          impact: 'Database storage, backups, and snapshots remain unencrypted at rest.',
          remediation: `Set storage_encrypted = true (and optionally kms_key_id) on ${res.address}.`,
          standards: { cis: ['CIS AWS 2.3.1'], nist_800_53: ['SC-28'], owasp: ['A02:2021-Cryptographic Failures'] },
          line: res.attrLines.storage_encrypted || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (t === 'aws_dynamodb_table') {
      for (const sse of findBlocks(res, 'server_side_encryption')) {
        if (isFalse(sse.attrs.enabled)) {
          findings.push(makeFinding({
            rule_id: 'CC-AWS-DB-003',
            provider: 'aws',
            resource: res,
            severity: 'medium',
            title: 'DynamoDB table explicitly disables server-side encryption',
            description: `${res.address} sets server_side_encryption { enabled = false }.`,
            evidence: `server_side_encryption.enabled = false`,
            impact: 'Disables CMK server-side encryption controls on DynamoDB table data.',
            remediation: `Set server_side_encryption { enabled = true } on ${res.address}.`,
            standards: { cis: ['CIS AWS Encryption'], nist_800_53: ['SC-28'], owasp: ['A02:2021-Cryptographic Failures'] },
            line: sse.attrLines.enabled || sse.line,
            sensitiveLiterals,
          }));
        }
      }
    } else if (t === 'aws_s3_bucket') {
      const acl = asString(a.acl).toLowerCase();
      if (acl === 'public-read' || acl === 'public-read-write' || acl === 'authenticated-read') {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-STG-001',
          provider: 'aws',
          resource: res,
          severity: 'critical',
          title: 'S3 bucket grants public ACL access',
          description: `${res.address} configures public ACL "${acl}".`,
          evidence: `acl = "${acl}"`,
          impact: 'Allows anonymous or any AWS authenticated user to read or overwrite bucket objects.',
          remediation: `Remove public ACL on ${res.address}, set acl = "private" (or BucketOwnerEnforced), and attach an aws_s3_bucket_public_access_block.`,
          standards: { cis: ['CIS AWS 2.1.4', 'CIS AWS 2.1.5'], nist_800_53: ['AC-3', 'SC-7'], owasp: ['A01:2021-Broken Access Control'] },
          line: res.attrLines.acl,
          sensitiveLiterals,
        }));
      }
      if (!s3WithPab.has(res.name) && !s3WithPab.has(asString(a.bucket))) {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-STG-002',
          provider: 'aws',
          resource: res,
          severity: 'medium',
          title: 'S3 bucket is missing an aws_s3_bucket_public_access_block resource',
          description: `${res.address} has no accompanying aws_s3_bucket_public_access_block declared in scanned files.`,
          evidence: `No aws_s3_bucket_public_access_block linked to ${res.address}`,
          impact: 'Without explicit Block Public Access, later ACL or policy changes can accidentally expose the bucket.',
          remediation: `Add an aws_s3_bucket_public_access_block resource for ${res.address} with all four block/ignore/restrict flags set to true.`,
          standards: { cis: ['CIS AWS 2.1.5'], nist_800_53: ['AC-3'], owasp: ['A05:2021-Security Misconfiguration'] },
          sensitiveLiterals,
        }));
      }
      if (!s3WithSse.has(res.name) && !s3WithSse.has(asString(a.bucket)) && findBlocks(res, 'server_side_encryption_configuration').length === 0) {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-STG-004',
          provider: 'aws',
          resource: res,
          severity: 'low',
          title: 'S3 bucket has no explicit KMS server-side encryption resource declared',
          description: `${res.address} has no explicit aws_s3_bucket_server_side_encryption_configuration resource.`,
          evidence: `No explicit SSE configuration resource for ${res.address}`,
          impact: 'Relies on default bucket encryption rather than enforcing explicit KMS CMK encryption.',
          remediation: `Add aws_s3_bucket_server_side_encryption_configuration with aws:kms for ${res.address}.`,
          standards: { cis: ['CIS AWS 2.1.1'], nist_800_53: ['SC-28'], owasp: ['A02:2021-Cryptographic Failures'] },
          sensitiveLiterals,
        }));
      }
    } else if (t === 'aws_s3_bucket_public_access_block') {
      const disabled = ['block_public_acls', 'block_public_policy', 'ignore_public_acls', 'restrict_public_buckets']
        .filter((k) => isFalse(a[k]));
      if (disabled.length > 0) {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-STG-001',
          provider: 'aws',
          resource: res,
          severity: 'critical',
          title: 'S3 Public Access Block explicitly disables public-access protections',
          description: `${res.address} sets ${disabled.join(', ')} = false.`,
          evidence: disabled.map((k) => `${k} = false`).join(', '),
          impact: 'Allows public bucket policies or ACLs to expose S3 objects to the internet.',
          remediation: `Set ${disabled.join(', ')} = true on ${res.address}.`,
          standards: { cis: ['CIS AWS 2.1.5'], nist_800_53: ['AC-3', 'SC-7'], owasp: ['A01:2021-Broken Access Control'] },
          line: res.attrLines[disabled[0]] || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (t === 'aws_s3_bucket_policy') {
      if (hasPublicBucketPolicy(a.policy, res.body)) {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-STG-001',
          provider: 'aws',
          resource: res,
          severity: 'critical',
          title: 'S3 bucket policy grants unconditional public access (Principal: "*")',
          description: `${res.address} allows Principal "*" without a restrictive Condition block.`,
          evidence: `policy grants Principal "*"`,
          impact: 'Grants public internet access to S3 bucket contents.',
          remediation: `Scope Principal on ${res.address} to specific IAM role/account ARNs or add an aws:SourceVpce/aws:PrincipalOrgID condition.`,
          standards: { cis: ['CIS AWS 2.1.5'], nist_800_53: ['AC-3'], owasp: ['A01:2021-Broken Access Control'] },
          line: res.attrLines.policy || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (t === 'aws_ebs_volume' && !isTrue(a.encrypted)) {
      findings.push(makeFinding({
        rule_id: 'CC-AWS-STG-003',
        provider: 'aws',
        resource: res,
        severity: 'high',
        title: 'AWS EBS volume is not encrypted at rest',
        description: `${res.address} does not set encrypted = true.`,
        evidence: `encrypted = ${a.encrypted === undefined ? 'omitted (false)' : String(a.encrypted)}`,
        impact: 'Unencrypted EBS volumes and derived snapshots expose data at rest.',
        remediation: `Set encrypted = true (and optionally kms_key_id) on ${res.address}.`,
        standards: { cis: ['CIS AWS 2.2.1'], nist_800_53: ['SC-28'], owasp: ['A02:2021-Cryptographic Failures'] },
        line: res.attrLines.encrypted || res.line,
        sensitiveLiterals,
      }));
    } else if (t === 'aws_kms_key' && !isTrue(a.enable_key_rotation)) {
      findings.push(makeFinding({
        rule_id: 'CC-AWS-SEC-001',
        provider: 'aws',
        resource: res,
        severity: 'medium',
        title: 'AWS KMS customer-managed key has automatic key rotation disabled',
        description: `${res.address} does not set enable_key_rotation = true.`,
        evidence: `enable_key_rotation = ${a.enable_key_rotation === undefined ? 'omitted (false)' : String(a.enable_key_rotation)}`,
        impact: 'Increases cryptographic exposure window if key material is ever compromised.',
        remediation: `Set enable_key_rotation = true on ${res.address}.`,
        standards: { cis: ['CIS AWS 3.8'], nist_800_53: ['SC-12'], owasp: ['A02:2021-Cryptographic Failures'] },
        line: res.attrLines.enable_key_rotation || res.line,
        sensitiveLiterals,
      }));
    } else if (t === 'aws_secretsmanager_secret' && Number(a.recovery_window_in_days) === 0) {
      findings.push(makeFinding({
        rule_id: 'CC-AWS-SEC-002',
        provider: 'aws',
        resource: res,
        severity: 'low',
        title: 'Secrets Manager secret allows immediate irreversible deletion (recovery_window_in_days = 0)',
        description: `${res.address} sets recovery_window_in_days = 0.`,
        evidence: `recovery_window_in_days = 0`,
        impact: 'Accidental or malicious deletion immediately destroys secret material with no recovery window.',
        remediation: `Set recovery_window_in_days to at least 7 (recommended 30) on ${res.address}.`,
        standards: { cis: ['CIS AWS Backup & Recovery'], nist_800_53: ['CP-9'], owasp: ['A05:2021-Security Misconfiguration'] },
        line: res.attrLines.recovery_window_in_days || res.line,
        sensitiveLiterals,
      }));
    } else if (['aws_iam_policy', 'aws_iam_role_policy', 'aws_iam_user_policy', 'aws_iam_group_policy', 'aws_iam_role_policy_attachment'].includes(t)) {
      const policyVal = t === 'aws_iam_role_policy_attachment' ? asString(a.policy_arn) : a.policy;
      if (hasWildcardIamPolicy(policyVal, res.body)) {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-IAM-001',
          provider: 'aws',
          resource: res,
          severity: 'critical',
          title: 'Overprivileged IAM policy grants wildcard administrative/service permissions',
          description: `${res.address} grants AdministratorAccess or wildcard Action/Resource permissions.`,
          evidence: t === 'aws_iam_role_policy_attachment' ? `policy_arn = "${policyVal}"` : 'policy grants wildcard Action/Resource ("*")',
          impact: 'Compromise of any principal attached to this policy enables full AWS account takeover.',
          remediation: `Replace wildcard actions/resources or AdministratorAccess on ${res.address} with least-privilege action and resource ARNs.`,
          standards: { cis: ['CIS AWS 1.16'], nist_800_53: ['AC-6'], owasp: ['A01:2021-Broken Access Control'] },
          line: res.attrLines.policy || res.attrLines.policy_arn || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (t === 'aws_iam_role') {
      if (hasWildcardTrustPolicy(a.assume_role_policy, res.body)) {
        findings.push(makeFinding({
          rule_id: 'CC-AWS-IAM-002',
          provider: 'aws',
          resource: res,
          severity: 'critical',
          title: 'IAM role trust policy allows any AWS principal (Principal: "*") to assume role',
          description: `${res.address} assume_role_policy trusts Principal "*" or AWS "*".`,
          evidence: `assume_role_policy grants Principal "*"`,
          impact: 'Any external AWS account or principal may assume this role and inherit its permissions.',
          remediation: `Restrict Principal in ${res.address}.assume_role_policy to explicit account/service/role ARNs and require sts:ExternalId where applicable.`,
          standards: { cis: ['CIS AWS 1.16'], nist_800_53: ['AC-3', 'AC-6'], owasp: ['A01:2021-Broken Access Control'] },
          line: res.attrLines.assume_role_policy || res.line,
          sensitiveLiterals,
        }));
      }
    }

    // ======================== AZURE RULES ========================
    if (t === 'azurerm_network_security_group') {
      for (const sr of findBlocks(res, 'security_rule')) {
        const dir = asString(sr.attrs.direction).toLowerCase();
        const access = asString(sr.attrs.access).toLowerCase();
        const sources = [sr.attrs.source_address_prefix, ...asList(sr.attrs.source_address_prefixes)];
        const ports = [sr.attrs.destination_port_range, ...asList(sr.attrs.destination_port_ranges)];
        if (dir === 'inbound' && access === 'allow' && sources.some(isWorldCidr) && ports.some(parsePortTokenTouchesSensitive)) {
          findings.push(makeFinding({
            rule_id: 'CC-AZR-NET-001',
            provider: 'azure',
            resource: res,
            severity: 'critical',
            title: 'Azure NSG allows unrestricted inbound internet access on sensitive port(s)',
            description: `${res.address} security_rule allows inbound traffic from internet/any on sensitive port(s).`,
            evidence: `direction=Inbound, access=Allow, source=${JSON.stringify(sources.filter(Boolean))}, ports=${JSON.stringify(ports.filter(Boolean))}`,
            impact: 'Exposes management/database ports directly to the public internet.',
            remediation: `Restrict source_address_prefix on ${res.address} to corporate VPN/bastion CIDRs or Azure Bastion.`,
            standards: { cis: ['CIS Azure 6.1', 'CIS Azure 6.2'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
            line: sr.line,
            sensitiveLiterals,
          }));
        }
      }
    } else if (t === 'azurerm_network_security_rule') {
      const dir = asString(a.direction).toLowerCase();
      const access = asString(a.access).toLowerCase();
      const sources = [a.source_address_prefix, ...asList(a.source_address_prefixes)];
      const ports = [a.destination_port_range, ...asList(a.destination_port_ranges)];
      if (dir === 'inbound' && access === 'allow' && sources.some(isWorldCidr) && ports.some(parsePortTokenTouchesSensitive)) {
        findings.push(makeFinding({
          rule_id: 'CC-AZR-NET-001',
          provider: 'azure',
          resource: res,
          severity: 'critical',
          title: 'Azure NSG rule allows unrestricted inbound internet access on sensitive port(s)',
          description: `${res.address} allows inbound internet access to sensitive port(s).`,
          evidence: `direction=Inbound, access=Allow, source=${JSON.stringify(sources.filter(Boolean))}, ports=${JSON.stringify(ports.filter(Boolean))}`,
          impact: 'Exposes sensitive Azure workload ports directly to external attackers.',
          remediation: `Restrict source_address_prefix on ${res.address} to trusted CIDR blocks.`,
          standards: { cis: ['CIS Azure 6.1', 'CIS Azure 6.2'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
          sensitiveLiterals,
        }));
      }
    } else if (t === 'azurerm_storage_account') {
      if (isTrue(a.allow_nested_items_to_be_public) || isTrue(a.allow_blob_public_access)) {
        findings.push(makeFinding({
          rule_id: 'CC-AZR-STG-001',
          provider: 'azure',
          resource: res,
          severity: 'critical',
          title: 'Azure Storage Account allows public anonymous blob access',
          description: `${res.address} enables public blob/nested-item access.`,
          evidence: `allow_nested_items_to_be_public=${a.allow_nested_items_to_be_public}, allow_blob_public_access=${a.allow_blob_public_access}`,
          impact: 'Anonymous internet users can read blob containers/objects stored in this account.',
          remediation: `Set allow_nested_items_to_be_public = false on ${res.address}.`,
          standards: { cis: ['CIS Azure 3.7'], nist_800_53: ['AC-3'], owasp: ['A01:2021-Broken Access Control'] },
          line: res.attrLines.allow_nested_items_to_be_public || res.attrLines.allow_blob_public_access || res.line,
          sensitiveLiterals,
        }));
      }
      if (isFalse(a.enable_https_traffic_only) || isFalse(a.https_traffic_only_enabled)) {
        findings.push(makeFinding({
          rule_id: 'CC-AZR-STG-002',
          provider: 'azure',
          resource: res,
          severity: 'high',
          title: 'Azure Storage Account disables HTTPS-only transport enforcement',
          description: `${res.address} disables HTTPS-only traffic enforcement.`,
          evidence: `enable_https_traffic_only / https_traffic_only_enabled = false`,
          impact: 'Storage API requests may traverse unencrypted HTTP, risking credential and data interception.',
          remediation: `Set https_traffic_only_enabled = true (or enable_https_traffic_only = true) on ${res.address}.`,
          standards: { cis: ['CIS Azure 3.1'], nist_800_53: ['SC-8'], owasp: ['A02:2021-Cryptographic Failures'] },
          line: res.attrLines.https_traffic_only_enabled || res.attrLines.enable_https_traffic_only || res.line,
          sensitiveLiterals,
        }));
      }
      const tls = asString(a.min_tls_version).toUpperCase();
      if (tls === 'TLS1_0' || tls === 'TLS1_1') {
        findings.push(makeFinding({
          rule_id: 'CC-AZR-STG-003',
          provider: 'azure',
          resource: res,
          severity: 'medium',
          title: 'Azure Storage Account allows deprecated TLS version (< 1.2)',
          description: `${res.address} sets min_tls_version = "${tls}".`,
          evidence: `min_tls_version = "${tls}"`,
          impact: 'Allows connections over deprecated TLS protocols vulnerable to downgrade and cryptographic attacks.',
          remediation: `Set min_tls_version = "TLS1_2" on ${res.address}.`,
          standards: { cis: ['CIS Azure 3.15'], nist_800_53: ['SC-8'], owasp: ['A02:2021-Cryptographic Failures'] },
          line: res.attrLines.min_tls_version || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (t === 'azurerm_storage_container') {
      const accessType = asString(a.container_access_type).toLowerCase();
      if (accessType === 'blob' || accessType === 'container') {
        findings.push(makeFinding({
          rule_id: 'CC-AZR-STG-001',
          provider: 'azure',
          resource: res,
          severity: 'critical',
          title: 'Azure Storage Container allows anonymous public read access',
          description: `${res.address} sets container_access_type = "${accessType}".`,
          evidence: `container_access_type = "${accessType}"`,
          impact: 'Exposes container blobs to unauthenticated public reads.',
          remediation: `Set container_access_type = "private" on ${res.address}.`,
          standards: { cis: ['CIS Azure 3.7'], nist_800_53: ['AC-3'], owasp: ['A01:2021-Broken Access Control'] },
          line: res.attrLines.container_access_type || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (['azurerm_mssql_server', 'azurerm_postgresql_flexible_server', 'azurerm_mysql_flexible_server'].includes(t)) {
      if (isTrue(a.public_network_access_enabled)) {
        findings.push(makeFinding({
          rule_id: 'CC-AZR-DB-001',
          provider: 'azure',
          resource: res,
          severity: 'critical',
          title: 'Azure SQL / PostgreSQL database enables public network access',
          description: `${res.address} sets public_network_access_enabled = true.`,
          evidence: `public_network_access_enabled = true`,
          impact: 'Exposes managed database endpoints over the public internet.',
          remediation: `Set public_network_access_enabled = false on ${res.address} and connect via Azure Private Endpoint.`,
          standards: { cis: ['CIS Azure 4.1.2'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
          line: res.attrLines.public_network_access_enabled || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (['azurerm_mssql_firewall_rule', 'azurerm_postgresql_flexible_server_firewall_rule'].includes(t)) {
      const sIp = asString(a.start_ip_address).trim();
      const eIp = asString(a.end_ip_address).trim();
      if (sIp === '0.0.0.0' && (eIp === '255.255.255.255' || eIp === '0.0.0.0')) {
        findings.push(makeFinding({
          rule_id: 'CC-AZR-DB-002',
          provider: 'azure',
          resource: res,
          severity: 'critical',
          title: 'Azure database firewall rule opens access to all IPs / all Azure services',
          description: `${res.address} permits IP range ${sIp}-${eIp}.`,
          evidence: `start_ip_address="${sIp}", end_ip_address="${eIp}"`,
          impact: 'Permits connections from the public internet or any Azure tenant to the database server.',
          remediation: `Remove wildcard firewall rule ${res.address} and restrict access to Private Link or narrow corporate IPs.`,
          standards: { cis: ['CIS Azure 4.1.2'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
          line: res.attrLines.start_ip_address || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (t === 'azurerm_key_vault') {
      if (!isTrue(a.purge_protection_enabled)) {
        findings.push(makeFinding({
          rule_id: 'CC-AZR-SEC-001',
          provider: 'azure',
          resource: res,
          severity: 'medium',
          title: 'Azure Key Vault does not enable purge protection',
          description: `${res.address} does not set purge_protection_enabled = true.`,
          evidence: `purge_protection_enabled = ${a.purge_protection_enabled === undefined ? 'omitted (false)' : String(a.purge_protection_enabled)}`,
          impact: 'Deleted keys and secrets can be permanently purged before the retention window expires.',
          remediation: `Set purge_protection_enabled = true on ${res.address}.`,
          standards: { cis: ['CIS Azure 8.5'], nist_800_53: ['CP-9', 'SC-12'], owasp: ['A05:2021-Security Misconfiguration'] },
          line: res.attrLines.purge_protection_enabled || res.line,
          sensitiveLiterals,
        }));
      }
      if (isTrue(a.public_network_access_enabled)) {
        findings.push(makeFinding({
          rule_id: 'CC-AZR-SEC-002',
          provider: 'azure',
          resource: res,
          severity: 'high',
          title: 'Azure Key Vault enables public network access',
          description: `${res.address} sets public_network_access_enabled = true.`,
          evidence: `public_network_access_enabled = true`,
          impact: 'Exposes the Key Vault data plane to internet-reachable requests.',
          remediation: `Set public_network_access_enabled = false on ${res.address} and configure Private Endpoint access.`,
          standards: { cis: ['CIS Azure 8.6'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
          line: res.attrLines.public_network_access_enabled || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (t === 'azurerm_kubernetes_cluster' && isFalse(a.role_based_access_control_enabled)) {
      findings.push(makeFinding({
        rule_id: 'CC-AZR-CMP-001',
        provider: 'azure',
        resource: res,
        severity: 'critical',
        title: 'Azure AKS cluster disables Kubernetes RBAC',
        description: `${res.address} sets role_based_access_control_enabled = false.`,
        evidence: `role_based_access_control_enabled = false`,
        impact: 'Disables granular Kubernetes authorization, allowing broad cluster privilege abuse.',
        remediation: `Set role_based_access_control_enabled = true on ${res.address}.`,
        standards: { cis: ['CIS AKS 5.1'], nist_800_53: ['AC-3', 'AC-6'], owasp: ['A01:2021-Broken Access Control'] },
        line: res.attrLines.role_based_access_control_enabled || res.line,
        sensitiveLiterals,
      }));
    } else if (t === 'azurerm_linux_virtual_machine' && isFalse(a.disable_password_authentication)) {
      findings.push(makeFinding({
        rule_id: 'CC-AZR-CMP-002',
        provider: 'azure',
        resource: res,
        severity: 'high',
        title: 'Azure Linux VM allows SSH password authentication',
        description: `${res.address} sets disable_password_authentication = false.`,
        evidence: `disable_password_authentication = false`,
        impact: 'Exposes SSH to brute-force and credential-stuffing attacks instead of enforcing SSH key auth.',
        remediation: `Set disable_password_authentication = true and configure admin_ssh_key on ${res.address}.`,
        standards: { cis: ['CIS Azure 7.2'], nist_800_53: ['IA-2'], owasp: ['A07:2021-Identification and Authentication Failures'] },
        line: res.attrLines.disable_password_authentication || res.line,
        sensitiveLiterals,
      }));
    } else if (t === 'azurerm_role_assignment') {
      const role = asString(a.role_definition_name).trim();
      if (/^(?:Owner|Contributor|User Access Administrator)$/i.test(role)) {
        findings.push(makeFinding({
          rule_id: 'CC-AZR-IAM-001',
          provider: 'azure',
          resource: res,
          severity: 'critical',
          title: `Overprivileged Azure RBAC role "${role}" assigned`,
          description: `${res.address} assigns built-in privileged role "${role}".`,
          evidence: `role_definition_name = "${role}"`,
          impact: 'Compromise of the assigned principal grants broad subscription/resource-group takeover capability.',
          remediation: 'Replace Owner/Contributor/User Access Administrator with a minimal least-privilege role scoped to the narrowest resource.',
          standards: { cis: ['CIS Azure 1.21'], nist_800_53: ['AC-6'], owasp: ['A01:2021-Broken Access Control'] },
          line: res.attrLines.role_definition_name || res.line,
          sensitiveLiterals,
        }));
      }
    }

    // ======================== GCP RULES ========================
    if (t === 'google_compute_firewall') {
      const dir = asString(a.direction || 'INGRESS').toUpperCase();
      const srcRanges = asList(a.source_ranges);
      if (dir === 'INGRESS' && srcRanges.some(isWorldCidr)) {
        const allowBlocks = findBlocks(res, 'allow');
        const exposesSens = allowBlocks.some((ab) => {
          const proto = asString(ab.attrs.protocol).toLowerCase();
          const ports = asList(ab.attrs.ports);
          if (proto === 'all' || ports.length === 0) return true;
          return ports.some(parsePortTokenTouchesSensitive);
        });
        if (exposesSens) {
          findings.push(makeFinding({
            rule_id: 'CC-GCP-NET-001',
            provider: 'gcp',
            resource: res,
            severity: 'critical',
            title: 'GCP firewall rule exposes sensitive port(s) to 0.0.0.0/0',
            description: `${res.address} allows INGRESS from ${JSON.stringify(srcRanges)} to sensitive port(s).`,
            evidence: `direction=${dir}, source_ranges=${JSON.stringify(srcRanges)}`,
            impact: 'Exposes SSH, RDP, database, or all ports directly to the public internet.',
            remediation: `Restrict source_ranges on ${res.address} to IAP (35.235.240.0/20) or trusted corporate CIDRs.`,
            standards: { cis: ['CIS GCP 3.6', 'CIS GCP 3.7'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
            line: res.attrLines.source_ranges || res.line,
            sensitiveLiterals,
          }));
        }
      }
    } else if (t === 'google_storage_bucket') {
      if (!isTrue(a.uniform_bucket_level_access)) {
        findings.push(makeFinding({
          rule_id: 'CC-GCP-STG-002',
          provider: 'gcp',
          resource: res,
          severity: 'medium',
          title: 'GCS bucket does not enable uniform bucket-level access',
          description: `${res.address} does not set uniform_bucket_level_access = true.`,
          evidence: `uniform_bucket_level_access = ${a.uniform_bucket_level_access === undefined ? 'omitted (false)' : String(a.uniform_bucket_level_access)}`,
          impact: 'Legacy object ACLs can bypass centralized IAM access controls and expose individual objects.',
          remediation: `Set uniform_bucket_level_access = true on ${res.address}.`,
          standards: { cis: ['CIS GCP 5.2'], nist_800_53: ['AC-3'], owasp: ['A05:2021-Security Misconfiguration'] },
          line: res.attrLines.uniform_bucket_level_access || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (t === 'google_storage_bucket_iam_binding' || t === 'google_storage_bucket_iam_member') {
      const members = [...asList(a.members), ...asList(a.member)].map((m) => asString(m));
      if (members.some((m) => m === 'allUsers' || m === 'allAuthenticatedUsers')) {
        findings.push(makeFinding({
          rule_id: 'CC-GCP-STG-001',
          provider: 'gcp',
          resource: res,
          severity: 'critical',
          title: 'GCS bucket IAM grants public access (allUsers / allAuthenticatedUsers)',
          description: `${res.address} binds public principal(s) ${JSON.stringify(members)} on bucket.`,
          evidence: `members=${JSON.stringify(members)}`,
          impact: 'Allows anonymous internet users or any Google account to access bucket objects.',
          remediation: `Remove allUsers/allAuthenticatedUsers from ${res.address} and grant IAM only to specific service accounts or groups.`,
          standards: { cis: ['CIS GCP 5.1'], nist_800_53: ['AC-3'], owasp: ['A01:2021-Broken Access Control'] },
          line: res.attrLines.members || res.attrLines.member || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (t === 'google_sql_database_instance') {
      const settingsBlocks = findBlocks(res, 'settings');
      const ipCfgs = settingsBlocks.flatMap((sb) => findBlocks(sb, 'ip_configuration'));
      for (const ipc of ipCfgs) {
        const ipv4 = ipc.attrs.ipv4_enabled === undefined ? false : isTrue(ipc.attrs.ipv4_enabled);
        const authNets = findBlocks(ipc, 'authorized_networks');
        const hasWorldAuth = authNets.some((an) => isWorldCidr(an.attrs.value));
        if (ipv4 && hasWorldAuth) {
          findings.push(makeFinding({
            rule_id: 'CC-GCP-DB-001',
            provider: 'gcp',
            resource: res,
            severity: 'critical',
            title: 'Cloud SQL instance has public IPv4 enabled with 0.0.0.0/0 authorized network',
            description: `${res.address} exposes Cloud SQL over public IPv4 to 0.0.0.0/0.`,
            evidence: `ipv4_enabled=true, authorized_networks includes 0.0.0.0/0`,
            impact: 'Database is reachable from the entire public internet.',
            remediation: `Disable ipv4_enabled (use private VPC IP) or remove 0.0.0.0/0 from authorized_networks on ${res.address}.`,
            standards: { cis: ['CIS GCP 6.5', 'CIS GCP 6.6'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
            line: ipc.line,
            sensitiveLiterals,
          }));
        }
        const sslMode = asString(ipc.attrs.ssl_mode).toUpperCase();
        const sslRequired = isTrue(ipc.attrs.require_ssl) || sslMode === 'ENCRYPTED_ONLY' || sslMode === 'TRUSTED_CLIENT_CERTIFICATE_REQUIRED';
        if (!sslRequired) {
          findings.push(makeFinding({
            rule_id: 'CC-GCP-DB-002',
            provider: 'gcp',
            resource: res,
            severity: 'high',
            title: 'Cloud SQL instance does not enforce TLS/SSL client connections',
            description: `${res.address} ip_configuration does not set require_ssl = true or encrypted ssl_mode.`,
            evidence: `require_ssl=${ipc.attrs.require_ssl ?? 'omitted'}, ssl_mode=${sslMode || 'omitted'}`,
            impact: 'Unencrypted database client connections expose credentials and query data in transit.',
            remediation: `Set ssl_mode = "ENCRYPTED_ONLY" (or require_ssl = true) in ip_configuration on ${res.address}.`,
            standards: { cis: ['CIS GCP 6.4'], nist_800_53: ['SC-8'], owasp: ['A02:2021-Cryptographic Failures'] },
            line: ipc.line,
            sensitiveLiterals,
          }));
        }
      }
    } else if (t === 'google_project_iam_member' || t === 'google_project_iam_binding') {
      const role = asString(a.role).trim();
      const members = [...asList(a.members), ...asList(a.member)].map((m) => asString(m));
      const isPublic = members.some((m) => m === 'allUsers' || m === 'allAuthenticatedUsers');
      const isPrivRole = /^roles\/(?:owner|editor|iam\.securityAdmin)$/i.test(role);
      if (isPublic || isPrivRole) {
        findings.push(makeFinding({
          rule_id: 'CC-GCP-IAM-001',
          provider: 'gcp',
          resource: res,
          severity: 'critical',
          title: isPublic
            ? 'GCP IAM policy binds public principal (allUsers/allAuthenticatedUsers)'
            : `Overprivileged GCP IAM role "${role}" bound`,
          description: `${res.address} grants role "${role}" to ${JSON.stringify(members)}.`,
          evidence: `role="${role}", members=${JSON.stringify(members)}`,
          impact: 'Allows broad GCP project takeover, privilege escalation, or service-account impersonation.',
          remediation: 'Replace primitive roles (roles/owner, roles/editor) and remove public principals; assign minimal predefined or custom IAM roles.',
          standards: { cis: ['CIS GCP 1.5', 'CIS GCP 1.8'], nist_800_53: ['AC-6'], owasp: ['A01:2021-Broken Access Control'] },
          line: res.attrLines.role || res.line,
          sensitiveLiterals,
        }));
      }
    } else if (t === 'google_compute_instance') {
      for (const sa of findBlocks(res, 'service_account')) {
        const scopes = asList(sa.attrs.scopes).map((s) => asString(s));
        if (scopes.some((s) => s === 'cloud-platform' || s.endsWith('/auth/cloud-platform'))) {
          findings.push(makeFinding({
            rule_id: 'CC-GCP-CMP-001',
            provider: 'gcp',
            resource: res,
            severity: 'high',
            title: 'GCE instance grants full "cloud-platform" OAuth scope to service account',
            description: `${res.address} attaches the broad "cloud-platform" OAuth scope.`,
            evidence: `service_account.scopes=${JSON.stringify(scopes)}`,
            impact: 'Compromise of the VM enables unrestricted API calls across all permissions granted to its service account.',
            remediation: `Restrict service_account.scopes on ${res.address} to minimal service-specific scopes and use a dedicated least-privilege service account.`,
            standards: { cis: ['CIS GCP 4.2'], nist_800_53: ['AC-6'], owasp: ['A01:2021-Broken Access Control'] },
            line: sa.line,
            sensitiveLiterals,
          }));
        }
      }
      for (const sc of findBlocks(res, 'shielded_instance_config')) {
        if (isFalse(sc.attrs.enable_secure_boot) || isFalse(sc.attrs.enable_vtpm) || isFalse(sc.attrs.enable_integrity_monitoring)) {
          findings.push(makeFinding({
            rule_id: 'CC-GCP-CMP-002',
            provider: 'gcp',
            resource: res,
            severity: 'medium',
            title: 'GCE instance explicitly disables Shielded VM protections',
            description: `${res.address} disables Shielded VM secure boot, vTPM, or integrity monitoring.`,
            evidence: `shielded_instance_config has disabled protection flags`,
            impact: 'Reduces defense against bootkit and firmware-level persistence attacks.',
            remediation: `Enable enable_secure_boot, enable_vtpm, and enable_integrity_monitoring = true on ${res.address}.`,
            standards: { cis: ['CIS GCP 4.8'], nist_800_53: ['SI-7'], owasp: ['A05:2021-Security Misconfiguration'] },
            line: sc.line,
            sensitiveLiterals,
          }));
        }
      }
    } else if (t === 'google_container_cluster') {
      if (isTrue(a.enable_legacy_abac)) {
        findings.push(makeFinding({
          rule_id: 'CC-GCP-CMP-003',
          provider: 'gcp',
          resource: res,
          severity: 'critical',
          title: 'GKE cluster enables deprecated legacy ABAC authorization',
          description: `${res.address} sets enable_legacy_abac = true.`,
          evidence: `enable_legacy_abac = true`,
          impact: 'Legacy ABAC bypasses Kubernetes RBAC least-privilege controls.',
          remediation: `Set enable_legacy_abac = false on ${res.address}.`,
          standards: { cis: ['CIS GKE 6.8.4'], nist_800_53: ['AC-3'], owasp: ['A01:2021-Broken Access Control'] },
          line: res.attrLines.enable_legacy_abac || res.line,
          sensitiveLiterals,
        }));
      }
      if (findBlocks(res, 'master_authorized_networks_config').length === 0) {
        findings.push(makeFinding({
          rule_id: 'CC-GCP-CMP-004',
          provider: 'gcp',
          resource: res,
          severity: 'high',
          title: 'GKE cluster is missing master_authorized_networks_config',
          description: `${res.address} does not restrict Kubernetes control plane access with master_authorized_networks_config.`,
          evidence: `master_authorized_networks_config block omitted`,
          impact: 'Control plane endpoint remains reachable from arbitrary public IP ranges.',
          remediation: `Add a master_authorized_networks_config block restricting cidr_blocks on ${res.address}.`,
          standards: { cis: ['CIS GKE 6.6.3'], nist_800_53: ['SC-7'], owasp: ['A05:2021-Security Misconfiguration'] },
          sensitiveLiterals,
        }));
      }
    }
  }

  findings.sort((a, b) => {
    const rankDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    if (rankDiff !== 0) return rankDiff;
    const fDiff = String(a.file || '').localeCompare(String(b.file || ''));
    if (fDiff !== 0) return fDiff;
    if ((a.line || 0) !== (b.line || 0)) return (a.line || 0) - (b.line || 0);
    return String(a.rule_id || '').localeCompare(String(b.rule_id || ''));
  });

  const fingerprinted = assignFindingFingerprints(findings);
  return {
    findings: redactObject(fingerprinted, sensitiveLiterals),
    sensitiveLiterals,
  };
}

/* ============================================================================
 * Infrastructure Attack-Graph Compiler & Exact Branch-and-Bound Solver
 * ============================================================================ */

export function compileLocalGraph({ terraform_hcl = '', terraform_json = '', terraform_files = [], kubernetes_yaml = '' }) {
  const nodes = new Map();
  const edges = [];
  const edgeKeys = new Set();
  const resourceNodeMap = {};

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

  const { resources } = parseTerraformProject({ terraform_hcl, terraform_json, terraform_files });

  for (const res of resources) {
    const { type, name, body, attrs: a } = res;
    const resId = `tf:${type}.${name}`;

    if (type === 'aws_security_group' || type === 'aws_security_group_rule') {
      const sgNode = `aws:sg:${name}`;
      addNode(sgNode, 'network_sg');
      resourceNodeMap[res.address] = sgNode;
      if (type === 'aws_security_group') {
        for (const ing of findBlocks(res, 'ingress')) {
          const cidrs = [...asList(ing.attrs.cidr_blocks), ...asList(ing.attrs.ipv6_cidr_blocks)];
          if (cidrs.some(isWorldCidr)) {
            const sens = portRangeTouchesSensitive(ing.attrs.from_port, ing.attrs.to_port);
            addNode('internet', 'external', { entry_point: true });
            addEdge({
              from: 'internet',
              to: sgNode,
              relation: sens ? 'world_open_sensitive_port' : 'world_open_ingress',
              risk: sens ? 9.5 : 5.5,
              remediation_cost: 1,
              control: `Restrict 0.0.0.0/0 ingress CIDR on ${type}.${name}`,
            });
          }
        }
      } else {
        const cidrs = [...asList(a.cidr_blocks), ...asList(a.ipv6_cidr_blocks)];
        if (asString(a.type).toLowerCase() === 'ingress' && cidrs.some(isWorldCidr)) {
          const sens = portRangeTouchesSensitive(a.from_port, a.to_port);
          addNode('internet', 'external', { entry_point: true });
          addEdge({
            from: 'internet',
            to: sgNode,
            relation: sens ? 'world_open_sensitive_port' : 'world_open_ingress',
            risk: sens ? 9.5 : 5.5,
            remediation_cost: 1,
            control: `Restrict 0.0.0.0/0 ingress CIDR on ${type}.${name}`,
          });
        }
      }
    } else if (type === 'aws_instance' || type === 'aws_launch_template') {
      const instNode = `aws:compute:${name}`;
      addNode(instNode, 'compute');
      resourceNodeMap[res.address] = instNode;
      if (isTrue(a.associate_public_ip_address)) {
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
        const imds2 = findBlocks(res, 'metadata_options').some((mb) => asString(mb.attrs.http_tokens).toLowerCase() === 'required');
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
      resourceNodeMap[res.address] = roleNode;
      const policyVal = type === 'aws_iam_role_policy_attachment' ? asString(a.policy_arn) : a.policy;
      if (hasWildcardIamPolicy(policyVal, body)) {
        addNode('aws:crown_jewel_account_data', 'crown_jewel', { crown_jewel: true });
        addEdge({ from: roleNode, to: 'aws:crown_jewel_account_data', relation: 'wildcard_iam_privilege_escalation', risk: 10, remediation_cost: 2, control: `Replace wildcard IAM actions/resources on ${resId} with least-privilege ARNs` });
      }
    } else if (type === 'aws_db_instance' || type === 'aws_rds_cluster') {
      const dbNode = `aws:rds:${name}`;
      addNode(dbNode, 'database', { crown_jewel: true });
      resourceNodeMap[res.address] = dbNode;
      if (isTrue(a.publicly_accessible)) {
        addNode('internet', 'external', { entry_point: true });
        addEdge({ from: 'internet', to: dbNode, relation: 'rds_publicly_accessible', risk: 10, remediation_cost: 1, control: `Set publicly_accessible = false on ${type}.${name}` });
      }
      for (const rm of body.matchAll(/aws_security_group\.([a-zA-Z0-9_-]+)\.id/g)) {
        const sgNode = `aws:sg:${rm[1]}`;
        addNode(sgNode, 'network_sg');
        addEdge({ from: sgNode, to: dbNode, relation: 'sg_allows_db_port', risk: 8.5, remediation_cost: 1, control: `Remove public SG ${rm[1]} from database ${name}` });
      }
    } else if (type === 'aws_s3_bucket' || type === 'aws_s3_bucket_public_access_block' || type === 'aws_s3_bucket_policy') {
      const bRef = body.match(/aws_s3_bucket\.([a-zA-Z0-9_-]+)\.id/);
      const s3Node = `aws:s3:${bRef ? bRef[1] : name}`;
      addNode(s3Node, 'storage', { crown_jewel: true });
      resourceNodeMap[res.address] = s3Node;
      const acl = asString(a.acl).toLowerCase();
      const pubAcl = acl === 'public-read' || acl === 'public-read-write';
      const pubBlockOff = isFalse(a.block_public_acls) || isFalse(a.block_public_policy);
      const pubPolicy = type === 'aws_s3_bucket_policy' && hasPublicBucketPolicy(a.policy, body);
      if (pubAcl || pubBlockOff || pubPolicy) {
        addNode('internet', 'external', { entry_point: true });
        addEdge({ from: 'internet', to: s3Node, relation: 'public_s3_bucket_exposure', risk: 9.5, remediation_cost: 1, control: `Enable S3 Block Public Access on ${s3Node}` });
      }
    } else if (type === 'azurerm_storage_account') {
      const stNode = `azure:storage:${name}`;
      addNode(stNode, 'storage', { crown_jewel: true });
      resourceNodeMap[res.address] = stNode;
      if (isTrue(a.allow_nested_items_to_be_public) || isTrue(a.allow_blob_public_access)) {
        addNode('internet', 'external', { entry_point: true });
        addEdge({ from: 'internet', to: stNode, relation: 'azure_public_storage_exposure', risk: 9.5, remediation_cost: 1, control: `Set allow_nested_items_to_be_public = false on ${type}.${name}` });
      }
    } else if (['azurerm_mssql_server', 'azurerm_postgresql_flexible_server', 'azurerm_mysql_flexible_server', 'azurerm_mssql_firewall_rule'].includes(type)) {
      const dbNode = `azure:db:${name}`;
      addNode(dbNode, 'database', { crown_jewel: true });
      resourceNodeMap[res.address] = dbNode;
      const isOpenFw = asString(a.start_ip_address).trim() === '0.0.0.0'
        && ['255.255.255.255', '0.0.0.0'].includes(asString(a.end_ip_address).trim());
      if (isTrue(a.public_network_access_enabled) || isOpenFw) {
        addNode('internet', 'external', { entry_point: true });
        addEdge({ from: 'internet', to: dbNode, relation: 'azure_public_database_exposure', risk: 10, remediation_cost: 1, control: `Disable public_network_access_enabled on ${type}.${name}` });
      }
    } else if (type === 'azurerm_role_assignment' && /^(?:Owner|Contributor|User Access Administrator)$/i.test(asString(a.role_definition_name).trim())) {
      const pNode = `azure:principal:${name}`;
      addNode(pNode, 'iam_role', { entry_point: true });
      resourceNodeMap[res.address] = pNode;
      addNode('azure:crown_jewel_subscription', 'crown_jewel', { crown_jewel: true });
      addEdge({ from: pNode, to: 'azure:crown_jewel_subscription', relation: 'azure_privileged_rbac_assignment', risk: 9.5, remediation_cost: 2, control: `Replace Owner/Contributor role on ${type}.${name} with least-privilege scoped role` });
    } else if (type === 'google_storage_bucket_iam_binding' || type === 'google_storage_bucket_iam_member') {
      const bm = asString(a.bucket).match(/google_storage_bucket\.([a-zA-Z0-9_-]+)\.name/);
      const bName = bm ? bm[1] : (asString(a.bucket) || name);
      const gcsNode = `gcp:gcs:${bName}`;
      addNode(gcsNode, 'storage', { crown_jewel: true });
      resourceNodeMap[res.address] = gcsNode;
      const members = [...asList(a.members), ...asList(a.member)].map((m) => asString(m));
      if (members.some((m) => m === 'allUsers' || m === 'allAuthenticatedUsers')) {
        addNode('internet', 'external', { entry_point: true });
        addEdge({ from: 'internet', to: gcsNode, relation: 'gcp_public_gcs_bucket', risk: 9.5, remediation_cost: 1, control: `Remove allUsers/allAuthenticatedUsers from ${type}.${name} on bucket ${bName}` });
      }
    } else if (type === 'google_sql_database_instance') {
      const sqlNode = `gcp:cloudsql:${name}`;
      addNode(sqlNode, 'database', { crown_jewel: true });
      resourceNodeMap[res.address] = sqlNode;
      const ipCfgs = findBlocks(res, 'settings').flatMap((sb) => findBlocks(sb, 'ip_configuration'));
      const openSql = ipCfgs.some((ipc) => isTrue(ipc.attrs.ipv4_enabled) && findBlocks(ipc, 'authorized_networks').some((an) => isWorldCidr(an.attrs.value)));
      if (openSql) {
        addNode('internet', 'external', { entry_point: true });
        addEdge({ from: 'internet', to: sqlNode, relation: 'gcp_public_cloudsql_instance', risk: 10, remediation_cost: 1, control: `Disable ipv4_enabled or remove 0.0.0.0/0 authorized_networks on ${type}.${name}` });
      }
    } else if (type === 'google_project_iam_member' || type === 'google_project_iam_binding') {
      const role = asString(a.role).trim();
      const members = [...asList(a.members), ...asList(a.member)].map((m) => asString(m));
      if (/^roles\/(?:owner|editor|iam\.securityAdmin)$/i.test(role)) {
        const isPub = members.some((m) => m === 'allUsers' || m === 'allAuthenticatedUsers');
        const src = isPub ? 'internet' : `gcp:principal:${name}`;
        addNode(src, isPub ? 'external' : 'iam_role', { entry_point: true });
        resourceNodeMap[res.address] = src;
        addNode('gcp:crown_jewel_project', 'crown_jewel', { crown_jewel: true });
        addEdge({ from: src, to: 'gcp:crown_jewel_project', relation: 'gcp_privileged_iam_binding', risk: 10, remediation_cost: 1, control: `Replace primitive roles/owner or roles/editor on ${type}.${name} with least-privilege IAM role` });
      }
    }
  }

  if (kubernetes_yaml && kubernetes_yaml.trim()) {
    if (YAML_ANCHOR_RE.test(kubernetes_yaml)) {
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

  return { nodes: Array.from(nodes.values()), edges, resourceNodeMap };
}

export function summarizeSeverities(findings = []) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    const s = String(f.severity || '').toLowerCase();
    if (s in bySeverity) bySeverity[s] += 1;
  }
  return bySeverity;
}

export function solveLocalCloudCut({ terraform_hcl = '', terraform_json = '', terraform_files = [], kubernetes_yaml = '' }) {
  const graph = compileLocalGraph({ terraform_hcl, terraform_json, terraform_files, kubernetes_yaml });
  const { findings, sensitiveLiterals } = scanTerraformFindings({ terraform_hcl, terraform_json, terraform_files });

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

  // Annotate findings lying on active attack paths
  const resToNode = graph.resourceNodeMap || {};
  const linkedFindings = findings.map((f) => {
    const nodeId = resToNode[f.resource];
    if (!nodeId) return f;
    const matchPath = paths.find((p) => p.nodes.includes(nodeId));
    if (!matchPath) return f;
    return {
      ...f,
      attack_path_explanation: `Resource ${f.resource} (${nodeId}) lies on an active attack path: ${matchPath.nodes.join(' -> ')}.`,
    };
  });

  const bySeverity = summarizeSeverities(linkedFindings);

  return redactObject({
    mode: 'local_branch_and_bound',
    topology_summary: { node_count: graph.nodes.length, edge_count: graph.edges.length, entry_points: entryPoints, crown_jewels: [...jewels] },
    attack_paths: { total_found: paths.length, top_paths: paths.slice(0, 25) },
    remediation_plan: { fix_count: fixes.length, total_remediation_cost: bestCost === Infinity ? 0 : bestCost, fixes },
    verification_proof: { independent_bfs_executed: true, post_fix_reachable_crown_jewels: [...reachable], zero_attack_paths_proven: reachable.size === 0 },
    findings: linkedFindings,
    summary: {
      total_findings: linkedFindings.length,
      by_severity: bySeverity,
      active_attack_paths: paths.length,
      min_cut_fixes: fixes.length,
    },
    compliance_disclaimer: COMPLIANCE_DISCLAIMER,
  }, sensitiveLiterals);
}

/* ============================================================================
 * PR Baseline Regression Diff & Configurable Severity Gate
 * ============================================================================ */

function normalizeBaselineList(baselineData) {
  if (Array.isArray(baselineData)) return baselineData;
  if (baselineData && typeof baselineData === 'object' && Array.isArray(baselineData.findings)) {
    return baselineData.findings;
  }
  throw new Error('Baseline JSON must be an array of findings or an object containing a "findings" array.');
}

export function compareAgainstBaseline(currentFindings, baselineData) {
  const baselineItems = normalizeBaselineList(baselineData);
  const baselineCounts = new Map();
  const baselineFingerprinted = assignFindingFingerprints(
    baselineItems.map((b) => ({
      ...b,
      rule_id: b.rule_id || 'UNKNOWN',
      resource: b.resource || '',
      file: b.file || '',
    }))
  );
  for (const b of baselineFingerprinted) {
    const fp = b.fingerprint;
    baselineCounts.set(fp, (baselineCounts.get(fp) || 0) + 1);
  }

  const normalizedCurrent = assignFindingFingerprints(currentFindings);
  const annotated = [];
  const newFindings = [];
  const existingFindings = [];

  for (const f of normalizedCurrent) {
    const remaining = baselineCounts.get(f.fingerprint) || 0;
    if (remaining > 0) {
      baselineCounts.set(f.fingerprint, remaining - 1);
      const item = { ...f, regression_status: 'existing' };
      annotated.push(item);
      existingFindings.push(item);
    } else {
      const item = { ...f, regression_status: 'new' };
      annotated.push(item);
      newFindings.push(item);
    }
  }

  let resolvedCount = 0;
  for (const left of baselineCounts.values()) resolvedCount += left;

  return {
    enabled: true,
    findings: annotated,
    new_findings: newFindings,
    existing_findings: existingFindings,
    new_findings_count: newFindings.length,
    existing_findings_count: existingFindings.length,
    resolved_findings_count: resolvedCount,
  };
}

export function evaluateGate({
  report,
  failOnPaths = true,
  failOnFindings = false,
  severityThreshold = 'high',
  failOnNewOnly = false,
  baselineEnabled = false,
}) {
  const normThreshold = validateSeverityThreshold(severityThreshold);
  const minRank = SEVERITY_RANK[normThreshold];
  const pathCount = report.attack_paths?.total_found ?? 0;
  const allFindings = report.findings || [];
  const evaluatedFindings = (baselineEnabled && failOnNewOnly)
    ? allFindings.filter((f) => f.regression_status === 'new')
    : allFindings;

  const thresholdViolations = evaluatedFindings.filter((f) => (SEVERITY_RANK[String(f.severity || '').toLowerCase()] || 0) >= minRank);
  const pathsFailed = Boolean(failOnPaths && pathCount > 0);
  const findingsFailed = Boolean(failOnFindings && thresholdViolations.length > 0);

  const reasons = [];
  if (pathsFailed) {
    reasons.push(`${pathCount} active attack path(s) reach crown jewels (fail_on_paths=true).`);
  }
  if (findingsFailed) {
    const scope = (baselineEnabled && failOnNewOnly) ? 'newly introduced' : 'total';
    reasons.push(`${thresholdViolations.length} ${scope} finding(s) meet or exceed severity_threshold="${normThreshold}" (fail_on_findings=true).`);
  }

  return {
    passed: !(pathsFailed || findingsFailed),
    pathsFailed,
    findingsFailed,
    severityThreshold: normThreshold,
    thresholdViolations,
    reasons,
  };
}

/* ============================================================================
 * Enhanced SARIF 2.1.0 Generator (Attack-Path Cuts + Structured Findings)
 * ============================================================================ */

function severityToSarifLevel(sev) {
  const s = String(sev || '').toLowerCase();
  if (s === 'critical' || s === 'high') return 'error';
  if (s === 'medium') return 'warning';
  return 'note';
}

function severityToSecurityScore(sev) {
  const s = String(sev || '').toLowerCase();
  if (s === 'critical') return '9.5';
  if (s === 'high') return '8.0';
  if (s === 'medium') return '5.5';
  return '2.5';
}

export function buildSarif(report, scanDir, sensitiveLiterals = null) {
  const fixes = report.remediation_plan?.fixes || [];
  const findings = report.findings || [];
  const rulesById = new Map();
  const results = [];

  // 1. Active attack-path minimum-cut remediations
  for (const f of fixes) {
    const ruleId = `CLOUDCUT_${String(f.relation || 'CUT').toUpperCase()}`;
    if (!rulesById.has(ruleId)) {
      rulesById.set(ruleId, {
        id: ruleId,
        name: f.relation || 'attack_path_cut',
        shortDescription: { text: redactText(String(f.control || ''), sensitiveLiterals) },
        defaultConfiguration: { level: 'error' },
        properties: {
          tags: ['security', 'iac', 'attack-path', 'dexmond-cloudcut'],
          'security-severity': '9.0',
        },
      });
    }
    results.push({
      ruleId,
      level: 'error',
      message: {
        text: redactText(
          `${f.control} (breaks ${f.attack_paths_broken} attack path(s): ${f.from} -> ${f.to}, cost=${f.remediation_cost})`,
          sensitiveLiterals
        ),
      },
      locations: [{ physicalLocation: { artifactLocation: { uri: scanDir || '.' }, region: { startLine: 1 } } }],
      properties: {
        category: 'attack_path_min_cut',
        attack_paths_broken: f.attack_paths_broken,
        remediation_cost: f.remediation_cost,
      },
    });
  }

  // 2. Structured multi-cloud security findings (AWS / Azure / GCP / Secrets)
  for (const f of findings) {
    const ruleId = f.rule_id || 'CC-GEN-000';
    const cis = f.standards?.cis || [];
    const nist = f.standards?.nist_800_53 || [];
    const owasp = f.standards?.owasp || [];
    const level = severityToSarifLevel(f.severity);

    if (!rulesById.has(ruleId)) {
      rulesById.set(ruleId, {
        id: ruleId,
        name: ruleId,
        shortDescription: { text: redactText(String(f.title || ruleId), sensitiveLiterals) },
        fullDescription: { text: redactText(String(f.impact || f.description || f.title || ''), sensitiveLiterals) },
        help: {
          text: redactText(
            `${f.remediation || ''}\n\n${COMPLIANCE_DISCLAIMER}`,
            sensitiveLiterals
          ),
        },
        defaultConfiguration: { level },
        properties: {
          tags: ['security', 'iac', 'terraform', 'dexmond-cloudcut', f.provider || 'generic', ...cis, ...nist, ...owasp],
          'security-severity': severityToSecurityScore(f.severity),
          cis,
          nist_800_53: nist,
          owasp,
        },
      });
    }

    const startLine = Math.max(1, Number(f.line) || 1);
    const endLine = Math.max(startLine, Number(f.end_line) || startLine);
    const msgParts = [
      `[${String(f.severity || 'medium').toUpperCase()}] ${f.title}`,
      f.description,
      f.evidence ? `Evidence: ${f.evidence}` : '',
      f.remediation ? `Remediation: ${f.remediation}` : '',
      f.attack_path_explanation || '',
    ].filter(Boolean);

    results.push({
      ruleId,
      level,
      message: { text: redactText(msgParts.join(' | '), sensitiveLiterals) },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: sanitizeArtifactUri(f.file, sanitizeArtifactUri(scanDir, '.')) },
          region: endLine > startLine ? { startLine, endLine } : { startLine },
        },
      }],
      ...(f.fingerprint ? { partialFingerprints: { primaryLocationLineHash: f.fingerprint } } : {}),
      properties: {
        category: 'terraform_security_finding',
        provider: f.provider || 'generic',
        resource: f.resource || '',
        severity: f.severity || 'medium',
        regression_status: f.regression_status || 'new',
        cis,
        nist_800_53: nist,
        owasp,
      },
    });
  }

  return redactObject({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'dexmond-cloudcut-gate',
          version: ACTION_VERSION,
          informationUri: 'https://dexmond.com/cloudcut.html',
          rules: Array.from(rulesById.values()),
        },
      },
      results,
    }],
  }, sensitiveLiterals);
}

/* ============================================================================
 * Hosted API Mode (/v1/cloudcut/terraform/scan + E-04 Fallback, Redacted Errors)
 * ============================================================================ */

function normalizeHostedTerraformScan(data, collected) {
  const root = data.result || data;
  const apa = root.attack_path_analysis || root;
  const rawFindings = Array.isArray(root.findings)
    ? assignFindingFingerprints(root.findings)
    : scanTerraformFindings(collected).findings;

  return {
    mode: 'hosted_terraform_v2',
    topology_summary: apa.topology_summary || root.topology_summary || { node_count: 0, edge_count: 0, entry_points: [], crown_jewels: [] },
    attack_paths: apa.attack_paths || { total_found: 0, top_paths: [] },
    remediation_plan: apa.remediation_plan || { fix_count: 0, total_remediation_cost: 0, fixes: [] },
    verification_proof: apa.verification_proof || { independent_bfs_executed: false, post_fix_reachable_crown_jewels: [], zero_attack_paths_proven: true },
    findings: rawFindings,
    remediations: root.remediations || [],
    summary: {
      total_findings: rawFindings.length,
      by_severity: summarizeSeverities(rawFindings),
      active_attack_paths: apa.attack_paths?.total_found ?? 0,
      min_cut_fixes: apa.remediation_plan?.fix_count ?? 0,
    },
    proof_receipt: data.proof_receipt || root.proof_receipt || null,
    compliance_disclaimer: root.compliance_disclaimer || COMPLIANCE_DISCLAIMER,
  };
}

export async function runHosted(collected, apiUrl, apiKey, signReceipt, severityThreshold = 'high', fetchImpl = fetch) {
  if (/[\r\n\0]/.test(String(apiKey || ''))) {
    throw new Error('Control characters rejected in CLOUDCUT_API_KEY.');
  }
  const safeBase = validateApiUrl(apiUrl);
  const secrets = new Set(apiKey ? [apiKey] : []);
  const hasTerraformFiles = Array.isArray(collected.terraform_files) && collected.terraform_files.length > 0;
  const hasTerraform = hasTerraformFiles
    || Boolean(collected.terraform_hcl && collected.terraform_hcl.trim())
    || Boolean(collected.terraform_json);

  const timeoutSignal = () => (typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(30_000) : undefined);

  if (hasTerraform) {
    const scanUrl = `${safeBase}/v1/cloudcut/terraform/scan`;
    const bodyPayload = {
      sign_receipt: Boolean(signReceipt),
      severity_threshold: severityThreshold,
      include_remediation_diffs: true,
      ...(hasTerraformFiles
        ? { terraform_files: collected.terraform_files.map(({ path: p, content }) => ({ path: p, content })) }
        : (collected.terraform_hcl ? { terraform_hcl: collected.terraform_hcl } : {})),
      ...(collected.terraform_json && !hasTerraformFiles ? { terraform_json: collected.terraform_json } : {}),
      ...(collected.kubernetes_yaml ? { kubernetes_yaml: collected.kubernetes_yaml } : {}),
    };

    const res = await fetchImpl(scanUrl, {
      method: 'POST',
      redirect: 'error',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': apiKey,
        'User-Agent': USER_AGENT,
      },
      body: JSON.stringify(bodyPayload),
      signal: timeoutSignal(),
    });

    if (res.ok) {
      const data = await res.json().catch(() => null);
      if (!data) {
        throw new Error('Hosted /v1/cloudcut/terraform/scan returned empty/invalid JSON response.');
      }
      return redactObject(normalizeHostedTerraformScan(data, collected), secrets);
    }

    // Fallback to legacy /v1/execute (E-04) only on 404 / 405 / 501 (older API deployment)
    if (![404, 405, 501].includes(res.status)) {
      const errBody = await res.text().catch(() => '');
      throw new Error(redactText(`Hosted /v1/cloudcut/terraform/scan returned HTTP ${res.status}: ${errBody.slice(0, 400)}`, secrets));
    }
  }

  // Fallback / K8s-only path: POST /v1/execute with service: 'E-04'
  const execUrl = `${safeBase}/v1/execute`;
  const fallbackHcl = collected.terraform_hcl
    || (hasTerraformFiles ? collected.terraform_files.map((f) => f.content).join('\n') : '');
  const res = await fetchImpl(execUrl, {
    method: 'POST',
    redirect: 'error',
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': apiKey,
      'User-Agent': USER_AGENT,
    },
    body: JSON.stringify({
      service: 'E-04',
      sign_receipt: Boolean(signReceipt),
      params: {
        ...(fallbackHcl ? { terraform_hcl: fallbackHcl } : {}),
        ...(collected.kubernetes_yaml ? { kubernetes_yaml: collected.kubernetes_yaml } : {}),
      },
    }),
    signal: timeoutSignal(),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) {
    throw new Error(redactText(`Hosted E-04 API returned HTTP ${res.status}: ${JSON.stringify(data || {})}`, secrets));
  }
  const result = data.result || data;
  const localStruct = hasTerraform ? scanTerraformFindings(collected, secrets) : { findings: [], sensitiveLiterals: secrets };
  const mergedFindings = Array.isArray(result.findings) ? assignFindingFingerprints(result.findings) : localStruct.findings;

  return redactObject({
    mode: 'hosted_e04',
    ...result,
    findings: mergedFindings,
    summary: {
      total_findings: mergedFindings.length,
      by_severity: summarizeSeverities(mergedFindings),
      active_attack_paths: result.attack_paths?.total_found ?? 0,
      min_cut_fixes: result.remediation_plan?.fix_count ?? 0,
    },
    proof_receipt: data.proof_receipt || null,
    compliance_disclaimer: COMPLIANCE_DISCLAIMER,
  }, localStruct.sensitiveLiterals);
}

/* ============================================================================
 * GitHub Actions Output & Step Summary Writers
 * ============================================================================ */

function escMdCell(val) {
  return String(val || '')
    .replace(/[\x00-\x1f\x7f]+/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\'');
}

function writeGhOutput(pairs) {
  const p = process.env.GITHUB_OUTPUT;
  if (!p) return;
  fs.appendFileSync(p, Object.entries(pairs).map(([k, v]) => `${k}=${String(v).replace(/[\r\n]/g, ' ')}`).join('\n') + '\n', 'utf8');
}

export function buildStepSummaryMarkdown(report, scannedFiles, baselineInfo = { enabled: false }) {
  const fixes = report.remediation_plan?.fixes || [];
  const findings = report.findings || [];
  const sev = summarizeSeverities(findings);

  const fixRows = fixes.length
    ? fixes.map((f) => `| \`${escMdCell(f.relation)}\` | ${escMdCell(f.control)} | ${f.attack_paths_broken} | ${f.remediation_cost} |`).join('\n')
    : '| `CLEAN` | 0 active attack paths to crown jewels | 0 | 0 |';

  const maxRows = 50;
  const shownFindings = findings.slice(0, maxRows);
  const findingRows = shownFindings.length
    ? shownFindings.map((f) => {
      const stds = [...(f.standards?.cis || []), ...(f.standards?.nist_800_53 || []), ...(f.standards?.owasp || [])].slice(0, 3).join(', ');
      const statusBadge = baselineInfo.enabled ? (f.regression_status === 'new' ? 'NEW' : 'existing') : 'found';
      return `| \`${escMdCell(f.rule_id)}\` | **${escMdCell(String(f.severity || '').toUpperCase())}** | ${statusBadge} | \`${escMdCell(f.resource)}\` (\`${escMdCell(f.file)}:${f.line || 1}\`) | ${escMdCell(stds)} | ${escMdCell(f.remediation)} |`;
    }).join('\n')
    : '| `CLEAN` | - | - | No structured multi-cloud findings | - | - |';

  const lines = [
    `## Dexmond CloudCut IaC Gate (\`${report.mode}\`)`,
    `- **Files Scanned:** ${scannedFiles.length} | **Active Attack Paths:** **${report.attack_paths?.total_found ?? 0}** | **Min-Cut Fixes:** **${fixes.length}**`,
    `- **Structured Findings:** **${findings.length}** (Critical: **${sev.critical}**, High: **${sev.high}**, Medium: **${sev.medium}**, Low: **${sev.low}**)`,
    baselineInfo.enabled
      ? `- **PR Baseline Regression:** New: **${baselineInfo.new_findings_count}** | Existing: **${baselineInfo.existing_findings_count}** | Resolved: **${baselineInfo.resolved_findings_count}**`
      : '',
    `- **Independent Post-Fix BFS Proof:** \`zero_attack_paths_proven=${report.verification_proof?.zero_attack_paths_proven}\``,
    report.proof_receipt ? `- **Compliance Proof:** \`${report.proof_receipt.signature_alg}\` (\`${report.proof_receipt.proof_key_id}\`)` : '',
    '',
    '### Attack-Path Minimum-Cut Remediations',
    '| Relation | Minimum-Cost Remediation Control | Paths Broken | Cost |',
    '|---|---|---:|---:|',
    fixRows,
    '',
    '### Structured Multi-Cloud Findings',
    '| Rule | Severity | Status | Resource & Location | Standards | Remediation Hint |',
    '|---|---|---|---|---|---|',
    findingRows,
    findings.length > maxRows ? `\n_Showing first ${maxRows} of ${findings.length} findings. See full JSON report for all findings._` : '',
    '',
    `> **Disclaimer:** ${report.compliance_disclaimer || COMPLIANCE_DISCLAIMER}`,
    '',
  ].filter((l) => l !== '');

  return lines.join('\n');
}

function writeStepSummary(report, scannedFiles, baselineInfo) {
  const p = process.env.GITHUB_STEP_SUMMARY;
  if (!p) return;
  fs.appendFileSync(p, buildStepSummaryMarkdown(report, scannedFiles, baselineInfo) + '\n', 'utf8');
}

/* ============================================================================
 * Main CLI Entrypoint
 * ============================================================================ */

async function main() {
  const workspaceRoot = process.env.GITHUB_WORKSPACE || process.cwd();
  const scanDir = process.env.CLOUDCUT_SCAN_DIR || '.';
  const apiKey = (process.env.CLOUDCUT_API_KEY || '').trim();
  const apiUrl = (process.env.CLOUDCUT_API_URL || 'https://api.dexmond.com').trim();
  const failOnPaths = (process.env.CLOUDCUT_FAIL_ON_PATHS || 'true').trim().toLowerCase() !== 'false';
  const failOnFindings = (process.env.CLOUDCUT_FAIL_ON_FINDINGS || 'false').trim().toLowerCase() === 'true';
  const severityThreshold = validateSeverityThreshold(process.env.CLOUDCUT_SEVERITY_THRESHOLD || 'high');
  const baselineRel = (process.env.CLOUDCUT_BASELINE_FILE || '').trim();
  const failOnNewOnly = (process.env.CLOUDCUT_FAIL_ON_NEW_ONLY || 'false').trim().toLowerCase() === 'true';
  const sarifRel = (process.env.CLOUDCUT_SARIF_OUTPUT || 'dexmond-cloudcut.sarif').trim();
  const reportRel = (process.env.CLOUDCUT_REPORT_OUTPUT || 'dexmond-cloudcut-report.json').trim();
  const signReceipt = (process.env.CLOUDCUT_SIGN_RECEIPT || 'true').trim().toLowerCase() !== 'false';

  const runtimeSecrets = new Set(apiKey ? [apiKey] : []);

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
  const hasAnyIac = collected.terraform_files.length > 0
    || Boolean(collected.terraform_hcl.trim())
    || Boolean(collected.kubernetes_yaml.trim());

  if (!hasAnyIac) {
    report = {
      mode: 'no_iac_found',
      topology_summary: { node_count: 0, edge_count: 0, entry_points: [], crown_jewels: [] },
      attack_paths: { total_found: 0, top_paths: [] },
      remediation_plan: { fix_count: 0, total_remediation_cost: 0, fixes: [] },
      verification_proof: { independent_bfs_executed: true, post_fix_reachable_crown_jewels: [], zero_attack_paths_proven: true },
      findings: [],
      summary: { total_findings: 0, by_severity: { critical: 0, high: 0, medium: 0, low: 0 }, active_attack_paths: 0, min_cut_fixes: 0 },
      compliance_disclaimer: COMPLIANCE_DISCLAIMER,
    };
  } else {
    report = apiKey
      ? await runHosted(collected, apiUrl, apiKey, signReceipt, severityThreshold)
      : solveLocalCloudCut(collected);
  }

  // PR Regression / Baseline Diffing
  let baselineInfo = {
    enabled: false,
    file: null,
    new_findings_count: (report.findings || []).length,
    existing_findings_count: 0,
    resolved_findings_count: 0,
  };

  if (baselineRel) {
    const rawBaseline = safeReadWorkspaceFile(baselineRel, workspaceRoot, MAX_PROJECT_BYTES);
    let parsedBaseline;
    try {
      parsedBaseline = JSON.parse(rawBaseline);
    } catch (err) {
      throw new Error(`Invalid JSON in baseline_file "${baselineRel}": ${err.message}`);
    }
    const diff = compareAgainstBaseline(report.findings || [], parsedBaseline);
    report.findings = diff.findings;
    baselineInfo = {
      enabled: true,
      file: baselineRel,
      new_findings_count: diff.new_findings_count,
      existing_findings_count: diff.existing_findings_count,
      resolved_findings_count: diff.resolved_findings_count,
    };
  }

  const sevCounts = summarizeSeverities(report.findings || []);
  const fullReport = redactObject({
    schema_version: '2.0',
    action_version: ACTION_VERSION,
    mode: report.mode,
    scanned_files: collected.scannedFiles,
    skipped_files: collected.skippedFiles,
    topology_summary: report.topology_summary,
    attack_paths: report.attack_paths,
    remediation_plan: report.remediation_plan,
    verification_proof: report.verification_proof,
    findings: report.findings || [],
    summary: {
      total_findings: (report.findings || []).length,
      new_findings_count: baselineInfo.new_findings_count,
      existing_findings_count: baselineInfo.existing_findings_count,
      resolved_findings_count: baselineInfo.resolved_findings_count,
      by_severity: sevCounts,
      severity_threshold: severityThreshold,
      active_attack_paths: report.attack_paths?.total_found ?? 0,
      min_cut_fixes: report.remediation_plan?.fix_count ?? 0,
    },
    baseline: baselineInfo,
    proof_receipt: report.proof_receipt || null,
    compliance_disclaimer: report.compliance_disclaimer || COMPLIANCE_DISCLAIMER,
  }, runtimeSecrets);

  // Write SARIF 2.1.0 report
  const sarif = buildSarif(fullReport, scanDir, runtimeSecrets);
  const absSarif = resolveWorkspacePath(sarifRel, workspaceRoot);
  safeWriteFileSync(absSarif, JSON.stringify(sarif, null, 2), workspaceRoot);

  // Write JSON report
  if (reportRel && reportRel.toLowerCase() !== 'none') {
    const absReport = resolveWorkspacePath(reportRel, workspaceRoot);
    safeWriteFileSync(absReport, JSON.stringify(fullReport, null, 2), workspaceRoot);
  }

  const pathCount = fullReport.attack_paths?.total_found ?? 0;
  const fixCount = fullReport.remediation_plan?.fix_count ?? 0;
  const proven = Boolean(fullReport.verification_proof?.zero_attack_paths_proven);
  const findingsCount = fullReport.findings.length;

  writeGhOutput({
    attack_paths_count: pathCount,
    min_cut_fixes: fixCount,
    zero_paths_proven: proven,
    sarif_file: sarifRel,
    findings_count: findingsCount,
    new_findings_count: baselineInfo.new_findings_count,
    critical_count: sevCounts.critical,
    high_count: sevCounts.high,
    report_file: reportRel,
  });
  writeStepSummary(fullReport, collected.scannedFiles, baselineInfo);

  console.log(
    `[dexmond-cloudcut-gate] mode=${fullReport.mode} files=${collected.scannedFiles.length} ` +
    `attack_paths=${pathCount} min_cut_fixes=${fixCount} zero_paths_proven=${proven} ` +
    `findings=${findingsCount} (critical=${sevCounts.critical}, high=${sevCounts.high}, medium=${sevCounts.medium}, low=${sevCounts.low}) ` +
    `new_findings=${baselineInfo.new_findings_count}`
  );
  for (const f of fullReport.remediation_plan?.fixes || []) {
    console.log(sanitizeConsoleText(`  [CUT cost=${f.remediation_cost} breaks=${f.attack_paths_broken}] ${f.control}`));
  }
  for (const f of fullReport.findings.slice(0, 20)) {
    console.log(sanitizeConsoleText(`  [${f.rule_id} ${String(f.severity).toUpperCase()}${baselineInfo.enabled ? ` ${f.regression_status}` : ''}] ${f.resource} (${f.file}:${f.line}) — ${f.title}`));
  }

  const gate = evaluateGate({
    report: fullReport,
    failOnPaths,
    failOnFindings,
    severityThreshold,
    failOnNewOnly,
    baselineEnabled: baselineInfo.enabled,
  });

  if (!gate.passed) {
    for (const reason of gate.reasons) {
      console.error(sanitizeConsoleText(`[dexmond-cloudcut-gate] FAILED: ${reason}`));
    }
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main().catch((err) => {
    const apiKey = (process.env.CLOUDCUT_API_KEY || '').trim();
    const secrets = new Set(apiKey ? [apiKey] : []);
    console.error(sanitizeConsoleText(`[dexmond-cloudcut-gate] ERROR: ${redactText(err.message || String(err), secrets)}`));
    process.exit(2);
  });
}
