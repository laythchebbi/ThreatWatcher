require("./helpers/env");
const test = require("node:test");
const assert = require("node:assert/strict");

const stix = require("../src/services/intel/stix");
const { validate } = require("../src/services/intel/stix-validate");

const USER = "65a000000000000000000001";
const sighting = (over = {}) => ({
  _id: "65b000000000000000000001",
  lookalike: "acme-c0rp.com",
  firstSeenAt: new Date("2026-11-20T10:00:00Z"),
  severity: "high",
  state: "open",
  dns: { resolves: true, a: ["203.0.113.5"], mx: ["mx.acme-c0rp.com"], ns: [] },
  http: { hasPasswordForm: false },
  rdap: { registrar: "Example Registrar" },
  ...over,
});
const domain = { name: "acme-corp.com", target: 3 };
const at = new Date("2026-11-29T12:00:00Z");

test("uuidv5 matches the RFC 4122 DNS test vector", () => {
  // Python: uuid.uuid5(uuid.NAMESPACE_DNS, "python.org")
  assert.equal(
    stix.uuidv5("6ba7b810-9dad-11d1-80b4-00c04fd430c8", "python.org"),
    "886313e1-3b8a-5372-9b90-0c9aee199e5d"
  );
});

test("project namespace is not the SCO namespace", () => {
  assert.notEqual(stix.NAMESPACE, "00abedb4-aa42-466c-9c01-fed23315a9b7");
});

test("TLP:AMBER marking is the OASIS object verbatim", () => {
  assert.deepEqual(stix.TLP_AMBER, {
    type: "marking-definition",
    spec_version: "2.1",
    id: "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    created: "2017-01-20T00:00:00.000Z",
    definition_type: "tlp",
    name: "TLP:AMBER",
    definition: { tlp: "amber" },
  });
  assert.deepEqual(validate(stix.TLP_AMBER), []);
});

test("producer identity is stable, marked AMBER and valid", () => {
  const a = stix.producerIdentity();
  assert.equal(a.id, stix.producerIdentity().id);
  assert.match(a.id, /^identity--[0-9a-f-]{36}$/);
  assert.equal(a.identity_class, "system");
  assert.deepEqual(a.object_marking_refs, [stix.TLP_AMBER.id]);
  assert.deepEqual(validate(a), []);
});

test("indicator for a lookalike carries pattern, TLP and severity mapping", () => {
  const ind = stix.indicatorFor({
    userId: USER,
    sighting: sighting(),
    domain,
    created: at,
    modified: at,
  });
  assert.equal(ind.type, "indicator");
  assert.equal(ind.spec_version, "2.1");
  assert.equal(ind.pattern, "[domain-name:value = 'acme-c0rp.com']");
  assert.equal(ind.pattern_type, "stix");
  assert.equal(ind.valid_from, "2026-11-20T10:00:00.000Z");
  assert.equal(ind.created, "2026-11-29T12:00:00.000Z");
  assert.deepEqual(ind.indicator_types, ["malicious-activity"]);
  assert.equal(ind.confidence, 70);
  assert.deepEqual(ind.object_marking_refs, [stix.TLP_AMBER.id]);
  assert.equal(ind.created_by_ref, stix.producerIdentity().id);
  assert.ok(ind.labels.includes("lookalike-domain"));
  assert.ok(ind.labels.includes("severity-high"));
  assert.ok(ind.labels.includes("mail-ready"));
  assert.ok(!ind.labels.includes("credential-form"));
  assert.match(ind.description, /acme-corp\.com/);
  assert.equal(ind.valid_until, undefined);
  assert.deepEqual(validate(ind), []);
});

test("indicator id is per customer and per sighting, stable across builds", () => {
  const one = stix.indicatorFor({
    userId: USER,
    sighting: sighting(),
    domain,
    created: at,
    modified: at,
  });
  const two = stix.indicatorFor({
    userId: USER,
    sighting: sighting(),
    domain,
    created: at,
    modified: at,
  });
  const other = stix.indicatorFor({
    userId: "65a000000000000000000002",
    sighting: sighting(),
    domain,
    created: at,
    modified: at,
  });
  assert.equal(one.id, two.id);
  assert.notEqual(one.id, other.id);
});

test("medium severity without a form is anomalous; a password form makes it malicious", () => {
  const med = stix.indicatorFor({
    userId: USER,
    sighting: sighting({ severity: "medium", dns: { mx: [] } }),
    domain,
    created: at,
    modified: at,
  });
  assert.deepEqual(med.indicator_types, ["anomalous-activity"]);
  assert.equal(med.confidence, 50);
  assert.ok(!med.labels.includes("mail-ready"));
  const form = stix.indicatorFor({
    userId: USER,
    sighting: sighting({ severity: "medium", http: { hasPasswordForm: true } }),
    domain,
    created: at,
    modified: at,
  });
  assert.deepEqual(form.indicator_types, ["malicious-activity"]);
  assert.ok(form.labels.includes("credential-form"));
});

test("valid_until is set when given and stays after valid_from", () => {
  const ind = stix.indicatorFor({
    userId: USER,
    sighting: sighting(),
    domain,
    created: at,
    modified: at,
    validUntil: at,
  });
  assert.equal(ind.valid_until, "2026-11-29T12:00:00.000Z");
  assert.deepEqual(validate(ind), []);
});

test("pattern escapes quotes and backslashes", () => {
  assert.equal(stix.domainPattern("a'b\\c.com"), "[domain-name:value = 'a\\'b\\\\c.com']");
});

test("fingerprint ignores created and modified only", () => {
  const base = stix.indicatorFor({
    userId: USER,
    sighting: sighting(),
    domain,
    created: at,
    modified: at,
  });
  const later = {
    ...base,
    modified: "2026-12-01T00:00:00.000Z",
    created: "2026-12-01T00:00:00.000Z",
  };
  assert.equal(stix.fingerprint(base), stix.fingerprint(later));
  assert.notEqual(stix.fingerprint(base), stix.fingerprint({ ...base, confidence: 85 }));
});

test("meetsMin compares severities", () => {
  assert.equal(stix.meetsMin("high", "medium"), true);
  assert.equal(stix.meetsMin("low", "medium"), false);
  assert.equal(stix.meetsMin("medium", "medium"), true);
});

test("validator rejects broken objects", () => {
  const good = stix.indicatorFor({
    userId: USER,
    sighting: sighting(),
    domain,
    created: at,
    modified: at,
  });
  const cases = [
    [{ ...good, id: "indicator--not-a-uuid" }, /id/],
    [{ ...good, id: good.id.replace("indicator", "identity") }, /type/],
    [{ ...good, spec_version: "2.0" }, /spec_version/],
    [{ ...good, created: "2026-11-29T12:00:00Z" }, /created/],
    [{ ...good, modified: "2026-11-29T12:00:00.000+01:00" }, /modified/],
    [{ ...good, modified: "2026-11-01T00:00:00.000Z" }, /modified/],
    [{ ...good, confidence: 101 }, /confidence/],
    [{ ...good, object_marking_refs: [] }, /TLP:AMBER/],
    [{ ...good, pattern: undefined }, /pattern/],
    [{ ...good, pattern: "domain-name:value = 'x.com'" }, /pattern/],
    [{ ...good, pattern_type: undefined }, /pattern_type/],
    [{ ...good, valid_from: undefined }, /valid_from/],
    [{ ...good, valid_until: "2026-11-01T00:00:00.000Z" }, /valid_until/],
    [{ ...good, indicator_types: ["evil"] }, /indicator_types/],
    [{ ...good, labels: "x" }, /labels/],
    [{ ...good, created_by_ref: "nope" }, /created_by_ref/],
    [{ ...good, type: "malware" }, /type/],
    [{ ...stix.producerIdentity(), name: "" }, /name/],
    [{ ...stix.producerIdentity(), identity_class: "robot" }, /identity_class/],
    [{ ...stix.TLP_AMBER, definition: { tlp: "red" } }, /definition/],
  ];
  for (const [obj, re] of cases) {
    const errors = validate(obj);
    assert.ok(errors.length > 0, `expected errors for ${JSON.stringify(obj).slice(0, 80)}`);
    assert.match(errors.join("; "), re);
  }
});
