const { createPdf, wrap } = require("../../lib/pdf");

// Print colours: white page, the Ops Center ink and accent for the band.
const INK = [0.04, 0.07, 0.11]; // #0a121b
const ACCENT = [0.31, 0.76, 0.91]; // #4fc3e8
const TEXT = [0.1, 0.12, 0.16];
const MUTED = [0.38, 0.42, 0.47];
const RULE = [0.82, 0.85, 0.88];
const TILE = [0.95, 0.96, 0.97];
const RED = [0.72, 0.16, 0.13];

const MARGIN = 48;
const ROWS_FIRST_PAGE = 16;
const ROWS_PER_PAGE = 38;

const MONTHS = [
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
];
const longDate = (d) => `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
const yn = (v) => (v ? "yes" : "no");

/** `acme.com-lookalike-scan-2026-11-29.pdf` */
function reportFilename(domain, now = new Date()) {
  return `${domain}-lookalike-scan-${now.toISOString().slice(0, 10)}.pdf`;
}

/**
 * The scan as a PDF. `by` set = white label: the MSP's name and no Threat Watcher name in any
 * byte. Lookalike names only when `verified`.
 * @param {{ scan: any, verified: boolean, by?: string, now?: Date }} opts
 * @returns {Buffer}
 */
function buildReport({ scan, verified, by, now = new Date() }) {
  const brand = by ? `Prepared by ${by}` : "Threat Watcher";
  const doc = createPdf({
    title: `Lookalike domain scan: ${scan.domain}`,
    ...(by ? { creator: by } : { producer: "Threat Watcher", creator: "Threat Watcher" }),
    creationDate: now,
  });
  const W = doc.width;
  const right = W - MARGIN;
  const scannedAt = scan.finishedAt ? new Date(scan.finishedAt) : now;

  const p = doc.page();
  p.rect(0, 0, W, 96, { fill: INK });
  p.rect(0, 96, W, 3, { fill: ACCENT });
  p.text(MARGIN, 42, "LOOKALIKE DOMAIN SCAN", { size: 11, font: "bold", color: ACCENT });
  p.text(MARGIN, 74, scan.domain, { size: 24, font: "bold", color: [1, 1, 1] });
  p.text(MARGIN, 124, brand, { size: 10, font: "bold", color: TEXT });
  p.text(MARGIN, 140, `Scanned ${longDate(scannedAt)}`, { size: 10, color: MUTED });

  const c = scan.counts || {};
  const tiles = [
    ["Lookalikes", String(c.lookalikes ?? 0), "registered names close to yours"],
    ["Live clones", String(c.liveClones ?? 0), "pages that copy your site or login"],
    ["Mail-ready", String(c.mailReady ?? 0), "lookalikes set up to send or receive mail"],
    ["Posture grade", scan.posture?.grade || "?", "your SPF, DMARC and DKIM"],
  ];
  const gap = 10;
  const tw = (right - MARGIN - gap * 3) / 4;
  tiles.forEach(([label, value, hint], i) => {
    const x = MARGIN + i * (tw + gap);
    p.rect(x, 162, tw, 104, { fill: TILE });
    p.text(x + 12, 182, label.toUpperCase(), { size: 8, font: "bold", color: MUTED });
    const alarm = (i === 1 && value !== "0") || (i === 3 && /[DF]/.test(value));
    p.text(x + 12, 224, value, { size: 30, font: "bold", color: alarm ? RED : TEXT });
    wrap(hint, tw - 24, 8).forEach((l, j) =>
      p.text(x + 12, 244 + j * 10, l, { size: 8, color: MUTED })
    );
  });

  let y = 300;
  p.text(MARGIN, y, "Email posture", { size: 13, font: "bold", color: TEXT });
  y += 18;
  const findings = scan.posture?.findings?.length
    ? scan.posture.findings
    : ["SPF, DMARC and DKIM look right. Keep DMARC at p=reject."];
  for (const f of findings) {
    const lines = wrap(f, right - MARGIN - 14, 10);
    p.text(MARGIN, y, "-", { size: 10, color: MUTED });
    lines.forEach((l, j) => p.text(MARGIN + 14, y + j * 14, l, { size: 10, color: TEXT }));
    y += lines.length * 14 + 4;
  }

  y += 16;
  p.line(MARGIN, y, right, y, { color: RULE, width: 0.75 });
  y += 26;
  p.text(MARGIN, y, "Lookalike names", { size: 13, font: "bold", color: TEXT });
  y += 18;

  const details = scan.details || [];
  if (!verified) {
    const note =
      "The names, addresses and pages behind these counts are listed once the domain owner " +
      "proves ownership with a DNS TXT record.";
    wrap(note, right - MARGIN, 10).forEach((l, j) =>
      p.text(MARGIN, y + j * 14, l, { size: 10, color: TEXT })
    );
  } else if (!details.length) {
    p.text(MARGIN, y, "No registered lookalike was found.", { size: 10, color: TEXT });
  } else {
    /** @type {[string, number][]} */
    const cols = [
      ["Name", MARGIN],
      ["Address", MARGIN + 220],
      ["Live", MARGIN + 330],
      ["Clone", MARGIN + 375],
      ["Mail", MARGIN + 425],
    ];
    let page = p;
    let rowsLeft = ROWS_FIRST_PAGE;
    const header = () => {
      cols.forEach(([h, x]) =>
        page.text(x, y, h.toUpperCase(), { size: 8, font: "bold", color: MUTED })
      );
      y += 6;
      page.line(MARGIN, y, right, y, { color: RULE, width: 0.5 });
      y += 14;
    };
    header();
    for (const d of details) {
      if (rowsLeft === 0) {
        page = doc.page();
        y = MARGIN + 10;
        rowsLeft = ROWS_PER_PAGE;
        header();
      }
      const name = d.name.length > 38 ? `${d.name.slice(0, 37)}.` : d.name;
      page.text(cols[0][1], y, name, {
        size: 9,
        font: d.clone ? "bold" : "regular",
        color: d.clone ? RED : TEXT,
      });
      page.text(cols[1][1], y, (d.a || [])[0] || "", { size: 9, color: TEXT });
      page.text(cols[2][1], y, yn(d.live), { size: 9, color: TEXT });
      page.text(cols[3][1], y, yn(d.clone), { size: 9, color: d.clone ? RED : TEXT });
      page.text(cols[4][1], y, yn(d.mailReady), { size: 9, color: TEXT });
      y += 17;
      rowsLeft -= 1;
    }
  }

  // Footers once the page count is known.
  const total = doc.pageCount();
  const footer = `Snapshot of public DNS and web pages for ${scan.domain}, ${longDate(scannedAt)}. Counts change as names are registered and taken down.`;
  for (let i = 0; i < total; i++) {
    const pg = doc.pageAt(i);
    pg.line(MARGIN, 800, right, 800, { color: RULE, width: 0.5 });
    wrap(footer, right - MARGIN - 70, 7.5).forEach((l, j) =>
      pg.text(MARGIN, 814 + j * 10, l, { size: 7.5, color: MUTED })
    );
    pg.text(right - 52, 814, `Page ${i + 1} of ${total}`, { size: 7.5, color: MUTED });
  }
  return doc.toBuffer();
}

module.exports = { buildReport, reportFilename };
