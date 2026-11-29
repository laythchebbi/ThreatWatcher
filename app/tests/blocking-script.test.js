// Runs the PowerShell harness (scripts/m365/tests/Harness.ps1) when pwsh is installed, with one
// extra case: a feed signed by the app's own code must verify in PowerShell.
require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const feed = require("../src/services/blocking/feed");

const HARNESS = path.join(__dirname, "../scripts/m365/tests/Harness.ps1");
const pwsh = spawnSync("pwsh", ["-NoProfile", "-Command", "$PSVersionTable.PSVersion.Major"], {
  encoding: "utf8",
});
const hasPwsh = pwsh.status === 0;

test(
  "the PowerShell harness passes, including a feed signed by the app",
  { skip: !hasPwsh && "pwsh not installed" },
  (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tw-nodefeed-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
    const now = new Date("2026-11-29T12:00:00Z");
    const account = "6750bb00bb00bb00bb00bb00";
    const payload = feed.buildPayload({
      account,
      entries: [
        {
          _id: "6750aa00aa00aa00aa00aa01",
          host: "acme-c0rp.com",
          status: "active",
          expiresAt: new Date("2026-12-29T12:00:00Z"),
          domainName: "acme-corp.com",
        },
      ],
      protectedDomains: ["acme-corp.com"],
      now,
    });
    fs.writeFileSync(
      path.join(dir, "feed.json"),
      JSON.stringify(feed.signFeed(payload, privateKey))
    );
    fs.writeFileSync(path.join(dir, "key.json"), JSON.stringify(feed.publicJwk(privateKey)));
    fs.writeFileSync(path.join(dir, "now.txt"), new Date(now.getTime() + 60_000).toISOString());
    fs.writeFileSync(path.join(dir, "account.txt"), account);

    const r = spawnSync(
      "pwsh",
      ["-NoProfile", "-NonInteractive", "-File", HARNESS, "-NodeFixture", dir],
      {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 300_000,
      }
    );
    const out = `${r.stdout}\n${r.stderr}`;
    assert.equal(r.status, 0, out);
    assert.match(out, /ok {3}a feed signed by the app verifies and applies/);
    assert.match(out, /14 passed, 0 failed/);
  }
);

test("the script keeps to syntax Windows PowerShell 5.1 can parse", () => {
  // No 7-only operators: ternary, null-coalescing, pipeline chains, or ConvertFrom-Json -AsHashtable.
  for (const f of [
    "../scripts/m365/Sync-ThreatWatcherBlockList.ps1",
    "../scripts/m365/tests/Harness.ps1",
  ]) {
    const raw = fs.readFileSync(path.join(__dirname, f), "utf8");
    assert.match(raw, /^#Requires -Version 5\.1/m, `${path.basename(f)} declares 5.1`);
    const src = raw
      .split("\n")
      .filter((l) => !/^\s*#/.test(l))
      .join("\n");
    for (const [re, what] of [
      [/\?\?/, "??"],
      [/\s&&\s|\s\|\|\s/, "&& or ||"],
      [/\$\w+\s\?\s[^:]+\s:\s/, "ternary"],
      [/-AsHashtable/, "-AsHashtable"],
      [/\?\./, "?."],
      [/-Parallel\b/, "-Parallel"],
    ])
      assert.doesNotMatch(src, re, `${path.basename(f)} uses ${what}`);
  }
});
