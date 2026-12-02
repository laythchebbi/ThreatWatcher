require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");

const stream = require("../data/sentinel/dcr-stream.json");
const box = require("../src/services/intel/secret-box");
const feeds = require("../src/services/intel/feeds");
const { syncFeed } = require("../src/services/intel/feed-sync");
const logs = require("../src/services/intel/logs-ingestion");
const upload = require("../src/services/intel/sentinel-stix");
const { ingestOrigin } = require("../src/services/intel/sentinel-config");
const { TLP_AMBER } = require("../src/services/intel/stix");

const T0 = new Date("2026-11-29T12:00:00Z");
const ENDPOINT = "https://tw-dcr-a1b2.canadacentral-1.ingest.monitor.azure.com";
const DCR = "dcr-0123456789abcdef0123456789abcdef";
const WS = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const getToken = async (creds) => `token-for-${creds.scope}`;

function stubFetch(responses) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url: String(url), init, body: init.body ? JSON.parse(init.body) : undefined });
    const r = responses.length ? responses.shift() : { status: 204 };
    if (r instanceof Error) throw r;
    return new Response(r.body === undefined ? null : JSON.stringify(r.body), {
      status: r.status ?? 200,
      headers: { "content-type": "application/json", ...(r.headers || {}) },
    });
  };
  fn.calls = calls;
  return fn;
}

async function setup(models, sentinel = {}) {
  const { User, Domain, Sighting, Event, IntelFeed } = models;
  const u = await User.create({ email: "p@example.com", passwordHash: "x" });
  const d = await Domain.create({ userId: u._id, name: "acme-corp.com", target: 4 });
  const s = await Sighting.create({
    userId: u._id,
    domainId: d._id,
    lookalike: "acme-c0rp.com",
    severity: "high",
    firstSeenAt: new Date("2026-11-20T00:00:00Z"),
  });
  const feed = await feeds.getOrCreate(u._id);
  await IntelFeed.updateOne(
    { _id: feed._id },
    {
      $set: {
        sentinel: {
          tenantId: "11111111-2222-4333-8444-555555555555",
          clientId: "66666666-7777-4888-9999-000000000000",
          secretSealed: box.seal("the-secret"),
          workspaceId: WS,
          ingestEndpoint: ENDPOINT,
          dcrImmutableId: DCR,
          streamName: "Custom-ThreatWatcherEvents",
          eventsEnabled: true,
          indicatorsEnabled: true,
          ...sentinel,
        },
      },
    }
  );
  const ev = (over) =>
    Event.create({
      userId: u._id,
      domainId: d._id,
      sightingId: s._id,
      kind: "new_lookalike",
      severity: "high",
      at: new Date("2026-11-28T00:00:00Z"),
      payload: { lookalike: "acme-c0rp.com" },
      ...over,
    });
  return { u, d, s, ev, reload: () => IntelFeed.findById(feed._id) };
}

test("ingestion endpoint accepts only Azure Monitor ingest hosts", () => {
  assert.equal(ingestOrigin(`${ENDPOINT}/`), ENDPOINT);
  for (const bad of [
    "http://x.canadacentral-1.ingest.monitor.azure.com",
    "https://x.ingest.monitor.azure.com.evil.com",
    "https://evil.com/x.ingest.monitor.azure.com",
    "https://user:pw@x.eastus-1.ingest.monitor.azure.com",
    "https://x.eastus-1.ingest.monitor.azure.com:8443",
    "https://x.eastus-1.ingest.monitor.azure.com/dataCollectionRules",
    "https://x.eastus-1.ingest.monitor.azure.com?a=1",
    "https://127.0.0.1",
    "not a url",
  ]) {
    assert.equal(ingestOrigin(bad), null, bad);
  }
});

test("event rows have exactly the columns the DCR stream declares", async (t) => {
  const models = await withDb(t);
  const { ev, d } = await setup(models);
  const e = await ev();
  const row = logs.eventRow(e, { domain: d, lookalike: "acme-c0rp.com" });
  assert.deepEqual(Object.keys(row).sort(), stream.columns.map((c) => c.name).sort());
  assert.equal(row.TimeGenerated, "2026-11-28T00:00:00.000Z");
  assert.equal(row.ProtectedDomain, "acme-corp.com");
  assert.equal(row.CaseNumber, 4);
  assert.equal(row.Tlp, "TLP:AMBER");
  assert.equal(row.Producer, "Threat Watcher");
  assert.equal(stream.streamName, "Custom-ThreatWatcherEvents");
});

test("a huge payload is capped well under the 64 KB field limit", () => {
  const row = logs.eventRow(
    { _id: "x", at: T0, kind: "k", severity: "low", payload: { blob: "a".repeat(200_000) } },
    {}
  );
  assert.ok(JSON.stringify(row.Details).length < 33_000);
  assert.equal(row.Details.truncated, true);
});

test("batches stay under the byte and row limits", () => {
  const rows = Array.from({ length: 1200 }, (_, i) => ({ i, pad: "x".repeat(2000) }));
  const out = logs.batches(rows, { maxBytes: 900_000, maxRows: 500 });
  assert.equal(out.flat().length, 1200);
  for (const b of out) {
    assert.ok(b.length <= 500);
    assert.ok(Buffer.byteLength(JSON.stringify(b)) <= 900_000);
  }
});

test("events go to the DCR stream with a monitor token and the cursor moves", async (t) => {
  const models = await withDb(t);
  const { ev, reload } = await setup(models);
  const e1 = await ev({ at: new Date("2026-11-28T00:00:00Z") });
  const e2 = await ev({ at: new Date("2026-11-28T01:00:00Z"), kind: "dns_change" });
  await ev({ at: new Date("2026-11-28T02:00:00Z"), severity: "low" });
  await ev({ at: new Date("2026-11-01T00:00:00Z") }); // older than the 7-day first push
  const fetch = stubFetch([{ status: 204 }]);
  const r = await logs.pushEvents(await reload(), { fetch, now: () => T0, getToken });
  assert.equal(r.sent, 2);
  assert.equal(fetch.calls.length, 1);
  const call = fetch.calls[0];
  assert.equal(
    call.url,
    `${ENDPOINT}/dataCollectionRules/${DCR}/streams/Custom-ThreatWatcherEvents?api-version=2023-01-01`
  );
  assert.equal(call.init.method, "POST");
  assert.equal(
    call.init.headers.authorization,
    "Bearer token-for-https://monitor.azure.com/.default"
  );
  assert.equal(call.init.headers["content-type"], "application/json");
  assert.deepEqual(
    call.body.map((r) => r.EventId),
    [String(e1._id), String(e2._id)]
  );
  const after = await reload();
  // The cursor passes the low event too: it is filtered, not pending.
  assert.equal(after.sentinel.eventCursor.at.toISOString(), "2026-11-28T02:00:00.000Z");
  assert.ok(after.sentinel.lastEventsPushAt);
  assert.equal(after.sentinel.eventsError, undefined);
  // Nothing new: no request.
  const again = stubFetch([]);
  assert.equal((await logs.pushEvents(after, { fetch: again, now: () => T0, getToken })).sent, 0);
  assert.equal(again.calls.length, 0);
});

test("a 429 keeps the cursor and records the error", async (t) => {
  const models = await withDb(t);
  const { ev, reload } = await setup(models);
  await ev();
  const fetch = stubFetch([{ status: 429, headers: { "retry-after": "30" }, body: {} }]);
  const r = await logs.pushEvents(await reload(), { fetch, now: () => T0, getToken });
  assert.equal(r.sent, 0);
  const after = await reload();
  assert.equal(after.sentinel.eventCursor?.at, undefined);
  assert.match(after.sentinel.eventsError, /429/);
});

test("events are not pushed when the switch is off or the secret is unreadable", async (t) => {
  const models = await withDb(t);
  const { ev, reload } = await setup(models, { eventsEnabled: false });
  await ev();
  const fetch = stubFetch([]);
  assert.equal((await logs.pushEvents(await reload(), { fetch, getToken })).skipped, "disabled");
  await models.IntelFeed.updateOne(
    {},
    { $set: { "sentinel.eventsEnabled": true, "sentinel.secretSealed": "v1.bad.bad.bad" } }
  );
  assert.equal(
    (await logs.pushEvents(await reload(), { fetch, getToken })).skipped,
    "no_credentials"
  );
  assert.equal(fetch.calls.length, 0);
  assert.match((await reload()).sentinel.eventsError, /secret/i);
});

test("indicators go to the STIX upload API in batches of 100, identity first", async (t) => {
  const models = await withDb(t);
  const { u, d, reload } = await setup(models);
  const many = Array.from({ length: 150 }, (_, i) => ({
    userId: u._id,
    domainId: d._id,
    lookalike: `acme-corp-${i}.com`,
    severity: "medium",
  }));
  await models.Sighting.insertMany(many);
  await syncFeed(await reload(), { now: T0 });
  const fetch = stubFetch([{ status: 200 }, { status: 200 }]);
  const r = await upload.pushIndicators(await reload(), { fetch, getToken });
  assert.equal(r.sent, 152); // identity + 151 indicators; the TLP marking is not uploaded
  assert.equal(fetch.calls.length, 2);
  const [first, second] = fetch.calls;
  assert.equal(
    first.url,
    `https://api.ti.sentinel.azure.com/workspaces/${WS}/threat-intelligence-stix-objects:upload?api-version=2024-02-01-preview`
  );
  assert.equal(
    first.init.headers.authorization,
    "Bearer token-for-https://management.azure.com/.default"
  );
  assert.equal(first.body.sourcesystem, "Threat Watcher");
  assert.equal(first.body.stixobjects.length, 100);
  assert.equal(second.body.stixobjects.length, 52);
  assert.equal(first.body.stixobjects[0].type, "identity");
  const all = [...first.body.stixobjects, ...second.body.stixobjects];
  assert.ok(all.every((o) => o.type === "identity" || o.type === "indicator"));
  assert.ok(all.every((o) => o.object_marking_refs.includes(TLP_AMBER.id)));
  const after = await reload();
  assert.ok(after.sentinel.indicatorCursor.at);
  assert.ok(after.sentinel.lastIndicatorsPushAt);
  // Nothing new since the cursor.
  const again = stubFetch([]);
  assert.equal((await upload.pushIndicators(after, { fetch: again, getToken })).sent, 0);
});

test("a 200 with a validation errors list is recorded and the cursor still moves", async (t) => {
  const models = await withDb(t);
  const { reload } = await setup(models);
  await syncFeed(await reload(), { now: T0 });
  const fetch = stubFetch([
    {
      status: 200,
      body: { errors: [{ recordIndex: 1, errorMessages: ["Error for Property=pattern: bad"] }] },
    },
  ]);
  const r = await upload.pushIndicators(await reload(), { fetch, getToken });
  assert.equal(r.rejected, 1);
  const after = await reload();
  assert.match(after.sentinel.indicatorsError, /1 of 2 objects rejected/);
  assert.match(after.sentinel.indicatorsError, /pattern/);
  assert.ok(after.sentinel.indicatorCursor.at);
});

test("a 401 stops the upload and keeps the cursor", async (t) => {
  const models = await withDb(t);
  const { reload } = await setup(models);
  await syncFeed(await reload(), { now: T0 });
  const fetch = stubFetch([
    { status: 401, body: { error: { code: "InvalidAuthenticationToken" } } },
  ]);
  const r = await upload.pushIndicators(await reload(), { fetch, getToken });
  assert.equal(r.sent, 0);
  const after = await reload();
  assert.equal(after.sentinel.indicatorCursor?.at, undefined);
  assert.match(after.sentinel.indicatorsError, /401/);
});

test("an object that fails local validation is never sent", async (t) => {
  const models = await withDb(t);
  const { u, reload } = await setup(models);
  await syncFeed(await reload(), { now: T0 });
  await models.StixObject.updateOne(
    { userId: u._id, type: "indicator" },
    { $set: { "object.pattern": "[evil]" } }
  );
  const fetch = stubFetch([{ status: 200 }]);
  const r = await upload.pushIndicators(await reload(), { fetch, getToken });
  assert.equal(r.invalid, 1);
  assert.ok(fetch.calls[0].body.stixobjects.every((o) => o.type === "identity"));
});
