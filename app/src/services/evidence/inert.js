const cheerio = require("cheerio");

/**
 * A copy of a captured page that is safe to open: no scripts, frames, plug-ins, remote loads,
 * redirects, form posts or link navigation. A CSP meta tag of default-src 'none' backs that up
 * in case something slips past the stripping. This stands in for a screenshot (see the spec).
 */

const CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; " +
  "form-action 'none'; base-uri 'none'; frame-src 'none'";
const REMOVE =
  "script, noscript, iframe, frame, frameset, object, embed, applet, base, link, portal, meta[http-equiv], " +
  // SVG animation can set href on a link after the stripping pass
  "animate, set, animateMotion, animateTransform, animatemotion, animatetransform";
const URL_ATTRS = [
  "src",
  "srcset",
  "data",
  "poster",
  "background",
  "action",
  "formaction",
  "ping",
  "xlink:href",
];
const NAV_ATTRS = ["href"];

const esc = (s) =>
  String(s).replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]
  );

/**
 * @param {string} html
 * @param {{ sourceUrl: string, capturedAt: Date }} meta
 */
function makeInert(html, { sourceUrl, capturedAt }) {
  const $ = cheerio.load(html);
  $(REMOVE).remove();
  $("*").each((_, el) => {
    const attribs = /** @type {any} */ (el).attribs || {};
    for (const name of Object.keys(attribs)) {
      const lower = name.toLowerCase();
      const value = attribs[name];
      if (lower.startsWith("on")) $(el).removeAttr(name);
      else if (URL_ATTRS.includes(lower)) {
        $(el).removeAttr(name);
        if (!/^\s*javascript:/i.test(value)) $(el).attr(`data-${lower.replace(":", "-")}`, value);
      } else if (NAV_ATTRS.includes(lower)) {
        $(el).removeAttr(name);
        if (!/^\s*javascript:/i.test(value)) $(el).attr("data-href", value);
      } else if (/javascript:/i.test(value)) $(el).removeAttr(name);
    }
  });
  const stamp = capturedAt.toISOString().replace(/\.\d{3}Z$/, "Z");
  $("head").prepend(
    `<meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${CSP}">` +
      `<meta name="referrer" content="no-referrer">`
  );
  const banner =
    `<div style="all:initial;display:block;font:13px/1.4 monospace;background:#fff3cd;color:#000;padding:8px;border-bottom:2px solid #000">` +
    `Inert copy of ${esc(sourceUrl)} captured ${esc(stamp)}. Scripts, frames, links and remote content are disabled; images and styles from other files are missing.` +
    `</div>`;
  // A frameset page has no body; after </head> a browser opens one for the banner itself.
  if ($("body").length) $("body").prepend(banner);
  else $("html").append(banner);

  return $.html();
}

/** Title and visible text, for readers without a WARC viewer. */
function pageText(html) {
  const $ = cheerio.load(html);
  const title = $("title").first().text().replace(/\s+/g, " ").trim();
  $("script, style, noscript, template, svg, iframe, [hidden]").remove();
  const text = $("body").text().replace(/\s+/g, " ").trim();
  return `Title: ${title}\n\n${text}\n`;
}

module.exports = { makeInert, pageText, CSP };
