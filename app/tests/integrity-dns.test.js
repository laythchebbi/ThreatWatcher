require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { liveNs, lameServers, chainHosts } = require("../src/services/watch/integrity/dnscheck");

const err = (code) => Object.assign(new Error(code), { code });

/** Stub resolver over a { "TYPE name": answer | Error } table. */
function stub(table) {
  const look = (type) => async (name) => {
    const v = table[`${type} ${name}`];
    if (v === undefined) throw err("ENOTFOUND");
    if (v instanceof Error) throw v;
    return v;
  };
  return {
    resolve4: look("A"),
    resolveNs: look("NS"),
    resolveMx: look("MX"),
    resolveTxt: look("TXT"),
    resolveCname: look("CNAME"),
    resolveSoa: look("SOA"),
    resolveCaa: look("CAA"),
  };
}

test("liveNs: sorted lowercase; a failed lookup is not an empty set", async () => {
  const ok = await liveNs("acme-corp.com", {
    resolver: stub({ "NS acme-corp.com": ["NS2.acme-dns.net", "ns1.acme-dns.net."] }),
  });
  assert.deepEqual(ok, { ok: true, ns: ["ns1.acme-dns.net", "ns2.acme-dns.net"] });
  const failed = await liveNs("acme-corp.com", {
    resolver: stub({ "NS acme-corp.com": err("ETIMEOUT") }),
  });
  assert.deepEqual(failed, { ok: false, ns: [] });
});

test("lame: no address, no SOA answer and timeouts are lame; private addresses are skipped", async () => {
  const resolver = stub({
    "A ns1.acme-dns.net": ["198.51.100.1"],
    "A ns2.acme-dns.net": ["198.51.100.2"],
    "A ns3.acme-dns.net": ["198.51.100.3"],
    "A ns-internal.acme-corp.com": ["10.0.0.53"],
  });
  const asked = [];
  const answers = {
    "198.51.100.1": { nsname: "ns1.acme-dns.net", serial: 1 },
    "198.51.100.2": err("EREFUSED"),
    "198.51.100.3": err("ETIMEOUT"),
  };
  const resolverFor = (ip) => ({
    resolveSoa: async (zone) => {
      asked.push(`${ip} ${zone}`);
      const a = answers[ip];
      if (a instanceof Error) throw a;
      return a;
    },
  });
  const lame = await lameServers(
    "acme-corp.com",
    [
      "ns1.acme-dns.net",
      "ns2.acme-dns.net",
      "ns3.acme-dns.net",
      "ns4.gone.example",
      "ns-internal.acme-corp.com",
    ],
    { resolver, resolverFor }
  );
  assert.deepEqual(lame, [
    { host: "ns2.acme-dns.net", reason: "EREFUSED" },
    { host: "ns3.acme-dns.net", reason: "ETIMEOUT" },
    { host: "ns4.gone.example", reason: "no_address" },
  ]);
  assert.ok(!asked.some((a) => a.startsWith("10.")), "never queries a private address");
});

test("chain: SPF includes and redirect followed, a:/mx:/exists: kept, MX, NS and CNAME collected", async () => {
  const resolver = stub({
    "TXT acme-corp.com": [
      ["v=spf1 include:_spf.mailer.example ", "a:relay.oldhost.example/24 -all"],
      ["google-site-verification=abc"],
    ],
    "TXT _spf.mailer.example": [["v=spf1 include:_spf.acme-corp.com redirect=spf.parent.example"]],
    "TXT _spf.acme-corp.com": [["v=spf1 exists:%{i}.ex.example mx:mail.bulk.example -all"]],
    "TXT spf.parent.example": [["v=spf1 ip4:192.0.2.0/24 -all"]],
    "MX acme-corp.com": [{ exchange: "mx1.mailhost.example", priority: 10 }],
    "CNAME www.acme-corp.com": ["acme.cdn.example"],
    "CNAME acme.cdn.example": ["edge.cdn-provider.example"],
    "CNAME autodiscover.acme-corp.com": ["autodiscover.outlook.com"],
  });
  const hosts = await chainHosts("acme-corp.com", { resolver, ns: ["ns1.dns-vendor.example"] });
  const pairs = hosts.map((h) => `${h.via} ${h.host}`).sort();
  assert.deepEqual(pairs, [
    "cname acme.cdn.example",
    "cname autodiscover.outlook.com",
    "cname edge.cdn-provider.example",
    "mx mx1.mailhost.example",
    "ns ns1.dns-vendor.example",
    "spf _spf.acme-corp.com",
    "spf _spf.mailer.example",
    "spf mail.bulk.example",
    "spf relay.oldhost.example",
    "spf spf.parent.example",
  ]);
});

test("chain: SPF loops and the 10-lookup cap stop the walk", async () => {
  const table = { "TXT acme-corp.com": [["v=spf1 include:a.loop.example -all"]] };
  table["TXT a.loop.example"] = [["v=spf1 include:acme-corp.com include:n0.example"]];
  for (let i = 0; i < 20; i++) table[`TXT n${i}.example`] = [[`v=spf1 include:n${i + 1}.example`]];
  const hosts = await chainHosts("acme-corp.com", { resolver: stub(table), ns: [] });
  const spf = hosts.filter((h) => h.via === "spf");
  assert.ok(spf.length <= 11, `capped, got ${spf.length}`);
  assert.equal(new Set(spf.map((h) => h.host)).size, spf.length, "no duplicates");
});
