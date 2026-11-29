require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { defang, supplierAlert, financeContactNotice } = require("../src/services/suppliers/mail");

test("defang breaks the last dot so mail clients do not link the name", () => {
  assert.equal(defang("northwind-paper.com"), "northwind-paper[.]com");
  assert.equal(defang("billing.northwind-paper.co.uk"), "billing.northwind-paper.co[.]uk");
});

test("an alert names the supplier, defangs every domain and tells finance to call back", () => {
  const m = supplierAlert({
    items: [
      {
        supplier: "northwind-paper.com",
        supplierName: "Northwind Paper",
        lookalike: "northwind-paper-billing.com",
        kind: "mx_live",
        severity: "high",
      },
    ],
    more: 0,
    link: "http://localhost:3000/suppliers",
  });
  assert.equal(m.subject, "Supplier lookalike alert: Northwind Paper");
  for (const body of [m.text, m.html]) {
    assert.match(body, /northwind-paper-billing\[\.\]com/);
    assert.doesNotMatch(body, /northwind-paper-billing\.com/);
    assert.match(body, /call the supplier on a number you already have/);
  }
  assert.match(m.text, /HIGH/);
  assert.match(m.text, /http:\/\/localhost:3000\/suppliers/);
});

test("an alert for several suppliers counts them and says how many were left out", () => {
  const item = (supplier) => ({
    supplier,
    lookalike: `x-${supplier}`,
    kind: "dns_live",
    severity: "medium",
  });
  const m = supplierAlert({
    items: [item("a.com"), item("b.com")],
    more: 3,
    link: "http://x/suppliers",
  });
  assert.equal(m.subject, "Supplier lookalike alert: 2 suppliers");
  assert.match(m.text, /And 3 more\./);
});

test("the contact notice says who set the address", () => {
  const m = financeContactNotice({ accountEmail: "it@acme.example", company: "Acme <b>" });
  assert.match(m.text, /it@acme\.example \(Acme <b>\)/);
  assert.match(m.html, /Acme &lt;b&gt;/, "html is escaped");
});
