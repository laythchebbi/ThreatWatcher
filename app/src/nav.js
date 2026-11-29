/** Sidebar entries. `soon` marks pages not built yet. */
const NAV = [
  { section: "Watch" },
  { id: "dashboard", label: "Dashboard", href: "/" },
  { id: "domains", label: "Domains", href: "/domains" },
  { id: "triage", label: "Triage", href: "/triage" },
  { id: "suppliers", label: "Suppliers", href: "/suppliers" },
  { id: "darkweb", label: "Dark web", href: "/dark-web" },
  { id: "codewatch", label: "Code & packages", href: "/code-watch" },
  { id: "aiwatch", label: "AI answers", href: "/ai-watch" },
  { id: "takedowns", label: "Takedowns", href: "/takedowns" },
  { id: "briefings", label: "Staff briefings", href: "/briefings" },
  { id: "blocking", label: "Blocking", href: "/blocking" },
  { id: "dnsfilters", label: "DNS filters", href: "/dns-filters" },
  { id: "tenant", label: "M365 tenant", href: "/tenant" },
  { section: "Account" },
  { id: "connectors", label: "Connectors", href: "/settings/connectors" },
  { id: "compliance", label: "Audit export", href: "/compliance" },
  { id: "settings", label: "Settings", href: "/settings/profile" },
  { id: "msp", label: "MSP console", href: "/msp" },
];

module.exports = { NAV };
