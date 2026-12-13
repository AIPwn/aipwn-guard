import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "../..");
const SKILL_ROOT = join(REPO_ROOT, "skills/aipwn-guard");
const ENGINE = join(SKILL_ROOT, "scripts/aipwn-guard.mjs");

test("exported rules JSON accurately declares 31 core detection rules + 3 IDE config checks = 34 total", () => {
  const catalog = JSON.parse(readFileSync(join(SKILL_ROOT, "rules/rule-catalog.json"), "utf8"));
  const meta = JSON.parse(readFileSync(join(SKILL_ROOT, "rules/rule-metadata.json"), "utf8"));
  const sev = JSON.parse(readFileSync(join(SKILL_ROOT, "rules/rule-severity.json"), "utf8"));

  assert.equal(catalog.counts.coreDetectionRules, 31);
  assert.equal(catalog.counts.ideConfigChecks, 3);
  assert.equal(catalog.counts.totalChecks, 34);
  assert.equal(catalog.rules.length, 34);
  assert.equal(meta.totalChecks, 34);
  assert.equal(Object.keys(sev.byRuleId).length, 34);
});

test("paired Skill examples pass malicious detection and benign/remediated clean checks", () => {
  const maliciousDir = join(REPO_ROOT, "examples/malicious");
  for (const name of readdirSync(maliciousDir)) {
    const res = spawnSync(process.execPath, [ENGINE, "scan", join(maliciousDir, name), "--format", "json"], {
      encoding: "utf8"
    });
    assert.equal(res.status, 1, `malicious example ${name} must trigger findings`);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.findings.length >= 1);
  }

  for (const folder of ["examples/benign", "examples/remediated"]) {
    const dir = join(REPO_ROOT, folder);
    for (const name of readdirSync(dir)) {
      const res = spawnSync(process.execPath, [ENGINE, "scan", join(dir, name), "--format", "json"], {
        encoding: "utf8"
      });
      assert.equal(res.status, 0, `${folder}/${name} must pass clean: ${res.stdout}`);
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.findings.length, 0);
    }
  }
});
