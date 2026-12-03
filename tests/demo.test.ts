import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { runDbShieldDemo } from "../src/demo.js";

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
});
