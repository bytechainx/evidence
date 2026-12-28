#!/usr/bin/env node
/**
 * [INPUT]: 读取 Project 7 CI 身份、旧 Gate JSON 工件、Policy/Contract 摘要和受保护 Ed25519 私钥。
 * [OUTPUT]: 输出治理 Evidence 集合与签名 governance-receipt/v1 Project Receipt。
 * [POS]: infra/evidence 的 CI-side 治理适配器。缺少受管输入时只输出 BLOCKED 工件。
 * [PROTOCOL]: 变更时更新此头部，然后检查 CLAUDE.md
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const EXIT_PASS = 0;
const EXIT_BLOCKED = 20;
const EXIT_FAIL = 30;
const SHA40 = /^[0-9a-f]{40}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const STATUSES = new Set(["PASS", "FAIL", "BLOCKED", "INCONCLUSIVE", "NOT_APPLICABLE"]);
const ROOT = process.cwd();
const INPUT_DIR = path.resolve(ROOT, process.env.GOVERNANCE_EVIDENCE_INPUT_DIR ?? ".");
const OUTPUT_DIR = path.resolve(ROOT, process.env.GOVERNANCE_EVIDENCE_OUTPUT_DIR ?? "project-evidence");
const REPOSITORY_ID = "bytechainx/evidence";
const PROJECT_ID = "7";

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
}

function sha256(value) {
  return `sha256:${crypto.createHash("sha256").update(value).digest("hex")}`;
}

function safeRelativePath(value) {
  return typeof value === "string"
    && value.length > 0
    && !path.isAbsolute(value)
    && !value.includes("\\")
    && !value.includes("\0")
    && !value.split("/").some((segment) => segment.length === 0 || segment === "." || segment === "..");
}

function required(name) {
  const value = process.env[name]?.trim();
  if (!value) throw Object.assign(new Error(`缺少 ${name}`), { code: "BLOCKED" });
  return value;
}

function requiredDigest(name) {
  const value = required(name);
  if (!DIGEST.test(value)) throw Object.assign(new Error(`${name} 必须是 sha256:<64hex>`), { code: "FAIL" });
  return value;
}

function parsePositiveInteger(name) {
  const value = required(name);
  if (!/^[1-9][0-9]*$/.test(value)) throw Object.assign(new Error(`${name} 必须是正整数`), { code: "FAIL" });
  return value;
}

function allJsonFiles(dir) {
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) throw Object.assign(new Error(`缺少 Evidence 输入目录：${path.relative(ROOT, dir)}`), { code: "BLOCKED" });
  const result = [];
  const visit = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(current, entry.name);
      if (full === OUTPUT_DIR || full.startsWith(`${OUTPUT_DIR}${path.sep}`)) continue;
      if (entry.isDirectory()) visit(full);
      else if (entry.isFile() && entry.name.endsWith(".json")) {
        const relative = path.relative(ROOT, full).split(path.sep).join("/");
        if (/^gate-out-[0-9]+\/subrepo-gate-report\.json$/.test(relative)
          || /^(rust-pilot-gate|rust-v22-gate|rust-v22-verified)\.json$/.test(relative)
          || /^rust-msrv-evidence\/.+\.json$/.test(relative)
          || /^rust-evidence\/.+\.json$/.test(relative)) result.push(full);
      }
    }
  };
  visit(dir);
  const relative = result.map((file) => path.relative(ROOT, file).split(path.sep).join("/"));
  const groups = [
    ["subrepo-evidence-gate", (item) => /^gate-out-[0-9]+\/subrepo-gate-report\.json$/.test(item)],
    ["rust-pilot-evidence-gate", (item) => item === "rust-pilot-gate.json"],
    ["rust-pilot-msrv", (item) => /^rust-msrv-evidence\/.+\.json$/.test(item)],
    ["rust-verify-pilot", (item) => /^rust-evidence\/(rust-fmt|v22)\.json$/.test(item)],
  ];
  const missing = groups.filter(([, matcher]) => !relative.some(matcher)).map(([name]) => name);
  if (missing.length > 0) throw Object.assign(new Error(`缺少必需 Gate 工件：${missing.join(", ")}`), { code: "BLOCKED" });
  return result.sort((a, b) => path.relative(ROOT, a).localeCompare(path.relative(ROOT, b)));
}

function writeBlockingReport(error, findings = []) {
  fs.rmSync(OUTPUT_DIR, { recursive: true, force: true });
  fs.mkdirSync(OUTPUT_DIR, { recursive: true });
  const report = {
    schema_version: 1,
    status: "BLOCKED",
    producer_id: `project-ci/${PROJECT_ID}`,
    repository_id: REPOSITORY_ID,
    findings: [error.message, ...findings],
  };
  fs.writeFileSync(path.join(OUTPUT_DIR, "blocking-report.json"), `${JSON.stringify(report, null, 2)}\n`, "utf8");
  console.error(JSON.stringify(report));
}

function readCandidateIdentity() {
  const projectId = required("CI_PROJECT_ID");
  const projectPath = required("CI_PROJECT_PATH");
  if (projectId !== PROJECT_ID || projectPath !== "infra/evidence") {
    throw Object.assign(new Error("CI 项目身份不是登记的 Project 7 infra/evidence"), { code: "FAIL" });
  }
  const candidateSha = required("CI_COMMIT_SHA");
  if (!SHA40.test(candidateSha)) throw Object.assign(new Error("CI_COMMIT_SHA 必须是 40 位小写 SHA"), { code: "FAIL" });
  const headSha = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  if (headSha !== candidateSha) throw Object.assign(new Error("CI_COMMIT_SHA 与 Git HEAD 不一致"), { code: "FAIL" });
  const treeSha = execFileSync("git", ["show", "-s", "--format=%T", candidateSha], { encoding: "utf8" }).trim();
  if (!SHA40.test(treeSha)) throw Object.assign(new Error("候选 tree SHA 无效"), { code: "FAIL" });
  return { candidateSha, treeSha };
}

function normalizeStatus(raw, relative) {
  const source = raw?.status ?? raw?.verdict;
  if (source === undefined && Array.isArray(raw?.receipts) && raw.receipts.length > 0) {
    return raw.receipts.every((item) => item?.exit_code === 0) ? "PASS" : "FAIL";
  }
  const status = typeof source === "string" ? source.toUpperCase() : "UNKNOWN";
  if (status === "WARN") return "INCONCLUSIVE";
  if (!STATUSES.has(status)) throw Object.assign(new Error(`${relative} 的状态无法映射到 governance-evidence/v1`), { code: "FAIL" });
  return status;
}

function loadEvidence(files, identity, policyDigest, contractDigest, runId, generatedAt, expiresAt) {
  const evidence = [];
  for (const [index, file] of files.entries()) {
    const relative = path.relative(ROOT, file).split(path.sep).join("/");
    if (!safeRelativePath(relative)) throw Object.assign(new Error(`Evidence 路径不安全：${relative}`), { code: "FAIL" });
    let raw;
    try {
      raw = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch (error) {
      throw Object.assign(new Error(`${relative} 不是有效 JSON：${error.message}`), { code: "FAIL" });
    }
    if (raw?.status === undefined && raw?.verdict === undefined && !(Array.isArray(raw?.receipts) && raw.receipts.length > 0)) continue;
    const status = normalizeStatus(raw, relative);
    const fileDigest = sha256(fs.readFileSync(file));
    evidence.push({
      schema: "governance-evidence/v1",
      evidence_id: `project-7-${String(index + 1).padStart(4, "0")}-${fileDigest.slice(-16)}`,
      producer_id: `project-ci/${PROJECT_ID}`,
      repository_id: REPOSITORY_ID,
      check_id: `project-ci/${PROJECT_ID}/${relative}`,
      status,
      candidate_sha: identity.candidateSha,
      tree_sha: identity.treeSha,
      policy_digest: policyDigest,
      contract_digest: contractDigest,
      run_id: runId,
      exit_code: Number.isInteger(raw?.exit_code) ? raw.exit_code : status === "PASS" ? 0 : 1,
      artifacts: [{ path: relative, digest: fileDigest }],
      finished_at: generatedAt,
      generated_at: generatedAt,
      expires_at: expiresAt,
    });
  }
  if (evidence.length === 0) throw Object.assign(new Error("没有包含状态字段的旧 Gate Evidence"), { code: "BLOCKED" });
  return evidence;
}

function main() {
  const requiredNames = [
    "CI_PROJECT_ID", "CI_PROJECT_PATH", "CI_COMMIT_SHA", "CI_PIPELINE_ID", "CI_JOB_ID",
    "GLOBAL_POLICY_PACKAGE_DIGEST", "WORKSPACE_CONTRACT_DIGEST", "PROJECT_RECEIPT_KEY_ID",
    "PROJECT_RECEIPT_TRUSTED_KEY_ID", "PROJECT_RECEIPT_TRUSTED_PUBLIC_KEY_PEM",
    "PROJECT_RECEIPT_SIGNING_PRIVATE_KEY_B64",
  ];
  const missing = requiredNames.filter((name) => !process.env[name]?.trim());
  if (missing.length > 0) throw Object.assign(new Error(`缺少受管前置：${missing.join(", ")}`), { code: "BLOCKED" });
  const identity = readCandidateIdentity();
  const pipelineId = parsePositiveInteger("CI_PIPELINE_ID");
  const jobId = parsePositiveInteger("CI_JOB_ID");
  const policyDigest = requiredDigest("GLOBAL_POLICY_PACKAGE_DIGEST");
  const contractDigest = requiredDigest("WORKSPACE_CONTRACT_DIGEST");
  const keyId = required("PROJECT_RECEIPT_KEY_ID");
  const trustedKeyId = required("PROJECT_RECEIPT_TRUSTED_KEY_ID");
  if (trustedKeyId !== keyId) throw Object.assign(new Error("Receipt Key ID 与受信 Key ID 不一致"), { code: "FAIL" });
  const trustedPublicKey = crypto.createPublicKey(required("PROJECT_RECEIPT_TRUSTED_PUBLIC_KEY_PEM"));
  if (trustedPublicKey.asymmetricKeyType !== "ed25519") throw Object.assign(new Error("受信公钥必须是 Ed25519"), { code: "FAIL" });
  const privateKeyB64 = required("PROJECT_RECEIPT_SIGNING_PRIVATE_KEY_B64");
  const privateKey = crypto.createPrivateKey({ key: Buffer.from(privateKeyB64, "base64"), format: "der", type: "pkcs8" });
  if (privateKey.asymmetricKeyType !== "ed25519") throw Object.assign(new Error("Project Receipt 私钥必须是 Ed25519"), { code: "FAIL" });
  const derivedPublicKey = crypto.createPublicKey(privateKey).export({ type: "spki", format: "der" });
  const configuredPublicKey = trustedPublicKey.export({ type: "spki", format: "der" });
  if (!derivedPublicKey.equals(configuredPublicKey)) throw Object.assign(new Error("签名私钥与受信公钥不匹配"), { code: "FAIL" });
  const now = new Date();
  const generatedAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + 24 * 60 * 60 * 1000).toISOString();
  const runId = `project-ci/${PROJECT_ID}/${pipelineId}/${jobId}`;
  const evidence = loadEvidence(allJsonFiles(INPUT_DIR), identity, policyDigest, contractDigest, runId, generatedAt, expiresAt);
  const blocked = evidence.filter((item) => item.status !== "PASS");
  if (blocked.length > 0) throw Object.assign(new Error(`存在 ${blocked.length} 条非 PASS Evidence，禁止签发正式 Receipt`), { code: "BLOCKED" });
  fs.rmSync(OUTPUT_DIR, { recursive: true, force: true });
  fs.mkdirSync(OUTPUT_DIR, { recursive: true });
  for (const [index, item] of evidence.entries()) {
    fs.writeFileSync(path.join(OUTPUT_DIR, `governance-evidence-${String(index + 1).padStart(4, "0")}.json`), `${JSON.stringify(item, null, 2)}\n`, "utf8");
  }
  const unsigned = {
    schema: "governance-receipt/v1",
    receipt_id: `project-receipt-${PROJECT_ID}-${pipelineId}-${jobId}`,
    scope: "project",
    producer_id: `project-ci/${PROJECT_ID}`,
    repository_id: REPOSITORY_ID,
    candidate_sha: identity.candidateSha,
    tree_sha: identity.treeSha,
    run_id: runId,
    evidence_digest: sha256(canonical(evidence)),
    policy_digest: policyDigest,
    contract_digest: contractDigest,
    generated_at: generatedAt,
    expires_at: expiresAt,
    key_id: keyId,
  };
  const signatureValue = crypto.sign(null, Buffer.from(canonical(unsigned)), privateKey).toString("base64");
  if (!crypto.verify(null, Buffer.from(canonical(unsigned)), trustedPublicKey, Buffer.from(signatureValue, "base64"))) {
    throw Object.assign(new Error("Ed25519 自签回读失败"), { code: "FAIL" });
  }
  const receipt = { ...unsigned, signature: { key_id: keyId, format: "ed25519-canonical-v1", value: signatureValue } };
  fs.writeFileSync(path.join(OUTPUT_DIR, "governance-receipt.json"), `${JSON.stringify(receipt, null, 2)}\n`, "utf8");
  console.log(JSON.stringify({ schema_version: 1, status: "PASS", receipt_id: receipt.receipt_id, evidence_count: evidence.length, candidate_sha: identity.candidateSha, tree_sha: identity.treeSha, file: "project-evidence/governance-receipt.json" }));
}

try {
  main();
} catch (error) {
  const code = error?.code === "FAIL" ? EXIT_FAIL : error?.code === "BLOCKED" ? EXIT_BLOCKED : 1;
  writeBlockingReport(error);
  process.exitCode = code;
}
