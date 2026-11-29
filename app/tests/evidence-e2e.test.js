// End to end with real tools: a local page, the real capture, our TSA client talking to a
// throwaway OpenSSL TSA, then the exact checks the summary tells recipients to run.
require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { withDb } = require("./helpers/db");
const evidence = require("../src/services/evidence/package");
const { capturePage } = require("../src/services/evidence/capture");
const { requestTimestamp } = require("../src/services/evidence/tsa");

const has = (cmd, args) => {
  try {
    execFileSync(cmd, args, { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
};
const sumCmd = has("sha256sum", ["--version"])
  ? ["sha256sum", ["-c"]]
  : has("shasum", ["-v"])
    ? ["shasum", ["-a", "256", "-c"]]
    : null;
const skip = !has("openssl", ["version"])
  ? "no openssl"
  : !has("unzip", ["-v"])
    ? "no unzip"
    : !sumCmd
      ? "no sha256sum"
      : false;

function makeTsa(dir) {
  const run = (args) => execFileSync("openssl", args, { cwd: dir, stdio: "ignore" });
  fs.writeFileSync(
    path.join(dir, "ca.ext"),
    "basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign\n"
  );
  fs.writeFileSync(
    path.join(dir, "tsa.ext"),
    "basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n"
  );
  fs.writeFileSync(
    path.join(dir, "tsa.cnf"),
    "[tsa]\ndefault_tsa=t\n[t]\nserial=./serial\nsigner_digest=sha256\ndefault_policy=1.3.6.1.4.1.99999.1\ndigests=sha256\ness_cert_id_alg=sha256\n"
  );
  fs.writeFileSync(path.join(dir, "serial"), "01\n");
  run([
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    "ca.key",
    "-out",
    "ca.pem",
    "-days",
    "2",
    "-subj",
    "/CN=E2E Root",
    "-addext",
    "basicConstraints=critical,CA:true",
    "-addext",
    "keyUsage=critical,keyCertSign",
  ]);
  run([
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    "tsa.key",
    "-out",
    "tsa.csr",
    "-subj",
    "/CN=E2E TSA",
  ]);
  run([
    "x509",
    "-req",
    "-in",
    "tsa.csr",
    "-CA",
    "ca.pem",
    "-CAkey",
    "ca.key",
    "-CAcreateserial",
    "-days",
    "2",
    "-extfile",
    "tsa.ext",
    "-out",
    "tsa.pem",
  ]);
  // fetch stand-in: hand the query to `openssl ts -reply`, return its reply
  return async (_url, init) => {
    fs.writeFileSync(path.join(dir, "q.tsq"), Buffer.from(init.body));
    run([
      "ts",
      "-reply",
      "-config",
      "tsa.cnf",
      "-queryfile",
      "q.tsq",
      "-inkey",
      "tsa.key",
      "-signer",
      "tsa.pem",
      "-chain",
      "ca.pem",
      "-out",
      "r.tsr",
    ]);
    return new Response(fs.readFileSync(path.join(dir, "r.tsr")), { status: 200 });
  };
}

test("recipients can check the package with sha256sum and openssl alone", { skip }, async (t) => {
  const models = await withDb(t);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tw-e2e-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html" });
    res.end(
      "<html><title>Acme Corp login</title><body><form><input type=password></form></body></html>"
    );
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const port = server.address().port;
  const resolver = { resolve4: async () => ["127.0.0.1"], resolve6: async () => [] };
  const tsaFetch = makeTsa(dir);

  const user = await models.User.create({ email: "p@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme-corp.com", target: 2 });
  const sighting = await models.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-c0rp.test",
    severity: "high",
  });
  const started = await evidence.startPackage({ user, domain, sighting });
  const built = await evidence.buildPackage(started._id, {
    capture: (name) => capturePage(name, { resolver, allowPrivate: true, insecure: true, port }),
    dns: async (name) => ({
      name,
      queriedAt: new Date().toISOString(),
      resolvers: [],
      records: { A: ["127.0.0.1"] },
      errors: {},
    }),
    rdap: async () => ({ error: "http_404" }),
    tsaUrls: ["https://tsa.test/tsr"],
    timestamp: (data, url) => requestTimestamp(data, { url, fetchImpl: tsaFetch, spacingMs: 0 }),
    now: () => new Date(),
  });
  assert.equal(built.status, "ready");
  assert.equal(built.timestamps[0].ok, true, JSON.stringify(built.timestamps[0]));

  const pkg = await evidence.recordDownload(built._id, "p@example.com");
  const zipFile = path.join(dir, "p.zip");
  fs.writeFileSync(zipFile, evidence.packageZip(pkg));
  execFileSync("unzip", ["-q", zipFile, "-d", path.join(dir, "out")]);
  const root = path.join(dir, "out", pkg.folder);

  const sums = execFileSync(sumCmd[0], [...sumCmd[1], "manifest-sha256.txt"], {
    cwd: root,
    encoding: "utf8",
  });
  assert.equal(sums.trim().split("\n").length, 10);
  assert.ok(
    sums
      .trim()
      .split("\n")
      .every((l) => l.endsWith(": OK")),
    sums
  );

  const verified = execFileSync(
    "openssl",
    [
      "ts",
      "-verify",
      "-data",
      "manifest-sha256.txt",
      "-in",
      "timestamps/tsa.test.tsr",
      "-CAfile",
      path.join(dir, "ca.pem"),
      "-untrusted",
      "timestamps/tsa.test-certs.pem",
    ],
    { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
  );
  assert.match(verified, /Verification: OK/);

  const warc = fs.readFileSync(path.join(root, "capture/page.warc"), "latin1");
  assert.match(warc, /WARC-Type: response\r\n/);
  assert.match(warc, /Acme Corp login/);
  assert.match(fs.readFileSync(path.join(root, "summary.en.txt"), "utf8"), /password field: yes/);
});
