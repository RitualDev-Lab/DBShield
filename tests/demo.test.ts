import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { runDbShieldDemo } from "../src/demo.js";
import { getTopMonitorSnapshot } from "../src/top-monitor.js";
import { getPackageVersion } from "../src/version.js";

describe("DBShield Live Disaster Prevention Demo", () => {
  it("blocks DROP TABLE & unindexed scan, redacts PII emails, and generates Slack buttons", async () => {
    const res = await runDbShieldDemo({ silent: true });
    assert.equal(res.dropBlocked, true);
    assert.equal(res.fullScanBlocked, true);
    assert.equal(res.piiRedactedText.includes("alice.ceo@acme-corp.com"), false);
    assert.equal(res.piiRedactedText.includes("bob.cfo@acme-corp.com"), false);
    assert.ok(
      res.slackButtonLabels.some((label) => label.includes("Approve")),
      `Expected Slack Approve button, got: ${JSON.stringify(res.slackButtonLabels)}`,
    );
    assert.ok(
      res.slackButtonLabels.some((label) => label.includes("Reject")),
      `Expected Slack Reject button, got: ${JSON.stringify(res.slackButtonLabels)}`,
    );
  });

  it("reads dynamic package.json version and supports demo next-steps and audit --markdown", () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.resolve(import.meta.dirname, "..", "package.json"), "utf8"),
    ) as { version: string };
    assert.equal(getPackageVersion(), pkg.version);
    assert.equal(getTopMonitorSnapshot().version, pkg.version);

    const demoOut = execFileSync(process.execPath, ["dist/cli.js", "demo"], {
      cwd: path.resolve(import.meta.dirname, ".."),
      encoding: "utf8",
    });
    assert.ok(demoOut.includes("npx -y @ritualdev-lab/dbshield audit . --markdown"));
    assert.ok(demoOut.includes("npx -y @ritualdev-lab/dbshield init"));

    const auditMd = execFileSync(
      process.execPath,
      ["dist/cli.js", "audit", "README.md", "--markdown"],
      {
        cwd: path.resolve(import.meta.dirname, ".."),
        encoding: "utf8",
      },
    );
    assert.ok(auditMd.includes("DBShield Static Schema & Migration Audit"));
    assert.ok(auditMd.includes("| Security Score |"));
  });
});
