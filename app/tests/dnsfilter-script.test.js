require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const feeds = require("../src/services/dnsfilter/feeds");

// The Windows DNS script's offline harness (stubbed DnsServer cmdlets and web call). Runs
// under PowerShell 7 when `pwsh` is on the PATH; Windows PowerShell 5.1 needs a Windows host:
//   powershell -NoProfile -File app\scripts\windows-dns\tests\Harness.ps1
const HARNESS = path.join(__dirname, "../scripts/windows-dns/tests/Harness.ps1");
const pwsh = spawnSync("pwsh", ["-NoProfile", "-Command", "$PSVersionTable.PSVersion.Major"], {
  encoding: "utf8",
});
const skip = pwsh.status === 0 ? false : "pwsh is not installed";

test("the Windows DNS script passes its harness, including a feed built by Node", { skip }, () => {
  const now = new Date();
  const day = 24 * 3600 * 1000;
  const feed = feeds.windowsFeed({
    account: "65f0c0ffee0000000000beef",
    protectedDomains: ["acme.com"],
    now,
    entries: [
      {
        _id: "e1",
        host: "acme-login.com",
        state: "active",
        activatedAt: now,
        expiresAt: new Date(now.getTime() + 30 * day),
      },
      {
        _id: "e2",
        host: "acme-pay.com",
        state: "active",
        activatedAt: now,
        expiresAt: new Date(now.getTime() + 2 * day),
      },
    ],
  });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tw-dnsfeed-"));
  const file = path.join(dir, "windows.json");
  fs.writeFileSync(file, JSON.stringify(feed));
  const run = spawnSync(
    "pwsh",
    ["-NoProfile", "-NonInteractive", "-File", HARNESS, "-NodeFeedPath", file],
    { encoding: "utf8", timeout: 120_000 }
  );
  fs.rmSync(dir, { recursive: true, force: true });
  const out = `${run.stdout}\n${run.stderr}`;
  assert.equal(run.status, 0, out);
  assert.match(run.stdout, /ok {3}a feed built by the Node app is applied/);
  assert.match(run.stdout, /15 passed, 0 failed/);
});
