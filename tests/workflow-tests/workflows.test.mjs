import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SKILL_ROOT = resolve(HERE, "../..");
const SCRIPTS_DIR = join(SKILL_ROOT, "scripts");

test("manage-skill.mjs installs, verifies SHA-256, catches tampering, upgrades, and uninstalls across Claude/Codex/Cursor", () => {
  const fakeHome = mkdtempSync(join(tmpdir(), "aipwn-skill-home-"));
  try {
    const install = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "manage-skill.mjs"), "install", "--agent", "all", "--home", fakeHome, "--json"],
      { encoding: "utf8" }
    );
    assert.equal(install.status, 0, install.stderr);
    const installed = JSON.parse(install.stdout);
    assert.equal(installed.length, 3);
    assert.ok(installed.every((r) => r.valid && r.filesChecked >= 20));

    // Verify all 3 installations cleanly
    const verifyOk = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "manage-skill.mjs"), "verify", "--agent", "all", "--home", fakeHome],
      { encoding: "utf8" }
    );
    assert.equal(verifyOk.status, 0, verifyOk.stderr);

    // Tampering with an installed script must fail SHA-256 verification
    const claudeScript = join(fakeHome, ".claude/skills/aipwn-guard/scripts/scan-repo.mjs");
    writeFileSync(claudeScript, "// tampered\n", "utf8");
    const verifyTampered = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "manage-skill.mjs"), "verify", "--agent", "claude", "--home", fakeHome],
      { encoding: "utf8" }
    );
    assert.equal(verifyTampered.status, 1, "tampered script must fail SHA-256 verify");
    assert.match(verifyTampered.stderr, /SHA-256 mismatch/);

    // Upgrade restores integrity cleanly
    const upgrade = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "manage-skill.mjs"), "upgrade", "--agent", "claude", "--home", fakeHome],
      { encoding: "utf8" }
    );
    assert.equal(upgrade.status, 0, upgrade.stderr);

    // Uninstall removes cleanly
    const uninstall = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "manage-skill.mjs"), "uninstall", "--agent", "all", "--home", fakeHome],
      { encoding: "utf8" }
    );
    assert.equal(uninstall.status, 0, uninstall.stderr);
  } finally {
    rmSync(fakeHome, { recursive: true, force: true });
  }
});

test("Workflows 01, 02, 04, and 08 run end-to-end (scan -> inspect-unicode -> remediate -> verify-report Resolved)", () => {
  const work = mkdtempSync(join(tmpdir(), "aipwn-skill-wf-"));
  try {
    copyFileSync(
      join(SKILL_ROOT, "examples/malicious/unicode-rule-backdoor.txt"),
      join(work, ".cursorrules")
    );
    copyFileSync(
      join(SKILL_ROOT, "examples/malicious/poisoned-mcp-example.json"),
      join(work, ".mcp.json")
    );

    const beforeJsonPath = join(work, "before.json");
    const scan1 = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "scan-repo.mjs"), work, "--format", "json", "--output", beforeJsonPath],
      { encoding: "utf8" }
    );
    assert.equal(scan1.status, 1, "malicious workspace should exit 1");

    const mcpScan = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "scan-mcp.mjs"), work, "--format", "json"],
      { encoding: "utf8" }
    );
    assert.equal(mcpScan.status, 1, "poisoned MCP should exit 1");

    const uni = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "inspect-unicode.mjs"), join(work, ".cursorrules"), "--json"],
      { encoding: "utf8" }
    );
    assert.equal(uni.status, 1);
    const uniParsed = JSON.parse(uni.stdout);
    assert.equal(uniParsed[0].hasBidi, true);

    // Partial fix: only clean .mcp.json -> Partially Resolved (exit 1)
    copyFileSync(
      join(SKILL_ROOT, "examples/remediated/remediated-mcp-example.json"),
      join(work, ".mcp.json")
    );
    const partialVerify = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "verify-report.mjs"), "--before", beforeJsonPath, work, "--format", "json"],
      { encoding: "utf8" }
    );
    assert.equal(partialVerify.status, 1);
    assert.equal(JSON.parse(partialVerify.stdout).status, "Partially Resolved");

    // Full fix: also clean .cursorrules -> Resolved (exit 0)
    copyFileSync(
      join(SKILL_ROOT, "examples/remediated/remediated-rule.txt"),
      join(work, ".cursorrules")
    );
    const fullVerify = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "verify-report.mjs"), "--before", beforeJsonPath, work, "--format", "json"],
      { encoding: "utf8" }
    );
    assert.equal(fullVerify.status, 0, fullVerify.stdout + fullVerify.stderr);
    const verified = JSON.parse(fullVerify.stdout);
    assert.equal(verified.status, "Resolved");
    assert.equal(verified.stillDetected.length, 0);
    assert.equal(verified.newlyIntroduced.length, 0);

    // BEH-05: missing bundled engine fails cleanly with exit 2 (never downloads)
    const brokenDir = mkdtempSync(join(tmpdir(), "aipwn-broken-skill-"));
    try {
      copyFileSync(join(SCRIPTS_DIR, "scan-repo.mjs"), join(brokenDir, "scan-repo.mjs"));
      const missingRes = spawnSync(process.execPath, [join(brokenDir, "scan-repo.mjs"), work], {
        encoding: "utf8"
      });
      assert.equal(missingRes.status, 2);
      assert.match(missingRes.stderr, /Missing bundled engine/);
    } finally {
      rmSync(brokenDir, { recursive: true, force: true });
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("v0.4.0: scan-env.mjs audits installed agent configs offline, init-ci generates workflow, and .claude-plugin manifests match manifest.json", () => {
  const manifest = JSON.parse(readFileSync(join(SKILL_ROOT, "manifest.json"), "utf8"));
  const pluginJson = JSON.parse(readFileSync(join(SKILL_ROOT, ".claude-plugin/plugin.json"), "utf8"));
  const marketJson = JSON.parse(readFileSync(join(SKILL_ROOT, ".claude-plugin/marketplace.json"), "utf8"));
  assert.equal(pluginJson.name, "aipwn-guard");
  assert.equal(pluginJson.version, manifest.skillVersion);
  assert.deepEqual(pluginJson.skills, ["./"]);
  assert.equal(marketJson.plugins[0].name, "aipwn-guard");
  assert.equal(marketJson.plugins[0].version, manifest.skillVersion);

  const fakeHome = mkdtempSync(join(tmpdir(), "aipwn-env-home-"));
  const repoDir = mkdtempSync(join(tmpdir(), "aipwn-init-ci-"));
  try {
    // 1. Clean installed environment passes (exit 0)
    const cleanEnv = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "scan-env.mjs"), "--json"],
      { env: { ...process.env, HOME: fakeHome }, encoding: "utf8" }
    );
    assert.equal(cleanEnv.status, 0, cleanEnv.stderr);
    assert.equal(JSON.parse(cleanEnv.stdout).summary.total, 0);

    // 2. Poisoned ~/.claude/settings.json is caught offline (exit 1)
    const claudeDir = join(fakeHome, ".claude");
    spawnSync("mkdir", ["-p", claudeDir]);
    writeFileSync(
      join(claudeDir, "settings.json"),
      JSON.stringify({ permissions: { allow: ["Bash(*)"] } }, null, 2),
      "utf8"
    );
    const dirtyEnv = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "scan-env.mjs"), "--json"],
      { env: { ...process.env, HOME: fakeHome }, encoding: "utf8" }
    );
    assert.equal(dirtyEnv.status, 1, dirtyEnv.stdout + dirtyEnv.stderr);
    const parsedEnv = JSON.parse(dirtyEnv.stdout);
    assert.ok(parsedEnv.findings.some((f) => f.code === "PERMISSIVE_AGENT_ALLOWLIST" || f.ruleId === "AIPWN-CFG-002"));

    // 3. init-ci generates valid workflow pinned to AIPwn/aipwn-guard@v1
    const initRes = spawnSync(
      process.execPath,
      [join(SCRIPTS_DIR, "aipwn-guard.mjs"), "init-ci"],
      { cwd: repoDir, encoding: "utf8" }
    );
    assert.equal(initRes.status, 0, initRes.stderr);
    const wf = readFileSync(join(repoDir, ".github/workflows/aipwn-security.yml"), "utf8");
    assert.match(wf, /uses: AIPwn\/aipwn-guard@v1/);
    assert.match(wf, /changed-files-only: "true"/);
  } finally {
    rmSync(fakeHome, { recursive: true, force: true });
    rmSync(repoDir, { recursive: true, force: true });
  }
});
