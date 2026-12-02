// White-label branding for an MSP (spec 2026-11-29-msp-console-design.md §5).
const { z } = require("zod");

const DEFAULT_NAME = "Threat Watcher";

// The surfaces an accent sits on, copied from styles.css :root (tests/msp-brand.test.js
// fails if they drift).
const SURFACES = { bg0: "#05080d", bg1: "#0a121b", accentFg: "#04121a" };

function luminance(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const lin = (c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

/** WCAG contrast ratio of two #rrggbb colours. */
function contrast(a, b) {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

/** Same rules as tests/contrast.test.js applies to the default accent. */
function accentProblem(hex) {
  if (contrast(hex, SURFACES.bg1) < 4.5) return "is too dark against the panels";
  if (contrast(hex, SURFACES.bg0) < 3) return "is too dark against the page";
  if (contrast(SURFACES.accentFg, hex) < 4.5) return "leaves button text unreadable";
  return null;
}

const blankToUndefined = (v) => (typeof v === "string" && v.trim() === "" ? undefined : v);

const brandingBody = z.object({
  productName: z
    .string()
    .trim()
    .min(2, "The product name is 2 to 40 characters.")
    .max(40, "The product name is 2 to 40 characters."),
  accent: z.preprocess(
    blankToUndefined,
    z
      .string()
      .trim()
      .toLowerCase()
      .regex(/^#[0-9a-f]{6}$/, "The accent colour is a hex value such as #4fc3e8.")
      .superRefine((v, ctx) => {
        const p = accentProblem(v);
        if (p) ctx.addIssue({ code: "custom", message: `That accent ${p} (contrast too low).` });
      })
      .optional()
  ),
  supportEmail: z.preprocess(
    blankToUndefined,
    z.email("The support address is not an email address.").trim().toLowerCase().max(120).optional()
  ),
});

/** rgba() of a hex colour, for the soft accent background. */
function soft(hex, alpha) {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

/**
 * View locals for an organisation's brand. Values were validated on save; they are checked
 * again here because they end up inside a <style> element.
 * @returns {{ productName: string, accent: string|null, accentSoft: string|null, supportEmail: string|null }}
 */
function brandFor(org) {
  const b = (org && org.branding) || {};
  const accent = typeof b.accent === "string" && /^#[0-9a-f]{6}$/.test(b.accent) ? b.accent : null;
  return {
    productName: b.productName || DEFAULT_NAME,
    accent,
    accentSoft: accent ? soft(accent, 0.14) : null,
    supportEmail: b.supportEmail || null,
  };
}

module.exports = { brandingBody, brandFor, contrast, accentProblem, SURFACES, DEFAULT_NAME };
