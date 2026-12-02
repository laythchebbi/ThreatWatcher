require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { countMail, slices } = require("../src/services/reach/message-trace");

const NOW = Date.parse("2026-11-29T12:00:00Z");
const DAY = 86_400_000;

test("nine 10-day slices cover the last 90 days without passing either limit", () => {
  const s = slices(NOW, 90, 10);
  assert.equal(s.length, 9);
  assert.equal(s.at(-1).end.getTime(), NOW);
  assert.ok(s[0].start.getTime() > NOW - 90 * DAY, "start stays inside 90 days");
  assert.ok(s[0].start.getTime() < NOW - 89.9 * DAY);
  for (const x of s) assert.ok(x.end - x.start <= 10 * DAY);
  for (let i = 1; i < s.length; i++) assert.equal(s[i].start.getTime(), s[i - 1].end.getTime());
});

/** Stub Graph: rows per slice index, paged two at a time. */
function stubGraph(rowsForSlice) {
  const urls = [];
  let sliceNo = -1;
  return {
    urls,
    async get(url) {
      urls.push(url);
      let page = 0;
      if (url.startsWith("/v1.0/admin/exchange/tracing/messageTraces?")) sliceNo++;
      else page = Number(new URL(url).searchParams.get("page"));
      const rows = rowsForSlice(sliceNo);
      const chunk = rows.slice(page * 2, page * 2 + 2);
      const more = rows.length > page * 2 + 2;
      return {
        value: chunk,
        ...(more
          ? {
              "@odata.nextLink": `https://graph.microsoft.com/v1.0/admin/exchange/tracing/messageTraces?page=${page + 1}`,
            }
          : {}),
      };
    },
  };
}

const row = (o) => ({
  id: "t",
  messageId: o.mid,
  senderAddress: o.from,
  recipientAddress: o.to,
  receivedDateTime: o.at,
  subject: "Invoice overdue",
  status: o.status || "delivered",
  fromIP: "203.0.113.9",
  toIP: "",
  size: 100,
});

test("counts inbound mail from the lookalike and its subdomains, recipients, statuses and replies", async () => {
  const data = {
    0: [
      row({
        mid: "<1>",
        from: "billing@acme-c0rp.com",
        to: "ana@acme.com",
        at: "2026-09-05T10:00:00Z",
      }),
      row({
        mid: "<1>",
        from: "billing@acme-c0rp.com",
        to: "bo@acme.com",
        at: "2026-09-05T10:00:00Z",
        status: "quarantined",
      }),
      row({
        mid: "<2>",
        from: "x@evil-acme-c0rp.com",
        to: "ana@acme.com",
        at: "2026-09-06T10:00:00Z",
      }),
    ],
    4: [
      row({
        mid: "<3>",
        from: "it@mail.ACME-C0RP.com",
        to: "Ana@acme.com",
        at: "2026-10-20T08:00:00Z",
        status: "filteredAsSpam",
      }),
      row({
        mid: "<4>",
        from: "ana@acme.com",
        to: "billing@acme-c0rp.com",
        at: "2026-10-21T08:00:00Z",
      }),
      row({
        mid: "<5>",
        from: "noreply@other.com",
        to: "cy@acme.com",
        at: "2026-10-22T08:00:00Z",
        status: "failed",
      }),
      row({
        mid: "<6>",
        from: "pay@acme-c0rp.com",
        to: "cy@acme.com",
        at: "2026-11-01T08:00:00Z",
        status: "failed",
      }),
    ],
  };
  const graph = stubGraph((i) => data[i] || []);
  const out = await countMail(graph, ["acme-c0rp.com", "acrne.com"], { now: () => NOW });

  const first = graph.urls[0];
  const filter = new URL(`https://graph.microsoft.com${first}`).searchParams.get("$filter");
  assert.match(
    filter,
    /^receivedDateTime ge \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ and receivedDateTime le \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/
  );
  assert.match(first, /\$top=5000/);
  assert.equal(graph.urls.filter((u) => u.startsWith("/v1.0/")).length, 9);
  assert.ok(
    graph.urls.some((u) => u.includes("page=1")),
    "next pages followed"
  );

  const a = out.get("acme-c0rp.com");
  assert.deepEqual(
    { ...a, firstAt: a.firstAt.toISOString(), lastAt: a.lastAt.toISOString() },
    {
      windowDays: 90,
      messages: 3,
      recipients: 3,
      delivered: 1,
      quarantined: 1,
      filtered: 1,
      failed: 1,
      outbound: 1,
      firstAt: "2026-09-05T10:00:00.000Z",
      lastAt: "2026-11-01T08:00:00.000Z",
    }
  );
  const none = out.get("acrne.com");
  assert.equal(none.messages, 0);
  assert.equal(none.recipients, 0);
  assert.equal(none.firstAt, null);

  const text = JSON.stringify([...out.values()]);
  for (const leak of ["ana@", "bo@", "cy@", "Invoice", "203.0.113", "<1>"])
    assert.ok(!text.includes(leak), `result holds no ${leak}`);
});

test("an empty domain list makes no call", async () => {
  const graph = stubGraph(() => []);
  const out = await countMail(graph, [], { now: () => NOW });
  assert.equal(out.size, 0);
  assert.equal(graph.urls.length, 0);
});

test("a sweep stops at the page cap instead of reading without end", async () => {
  let calls = 0;
  const graph = {
    async get() {
      calls++;
      return {
        value: [],
        "@odata.nextLink":
          "https://graph.microsoft.com/v1.0/admin/exchange/tracing/messageTraces?page=x",
      };
    },
  };
  await assert.rejects(
    countMail(graph, ["acme-c0rp.com"], { now: () => NOW, maxPages: 5 }),
    (e) => e.code === "too_much_mail"
  );
  assert.equal(calls, 5);
});
