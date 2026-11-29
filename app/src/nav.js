/** Sidebar entries. `soon` marks pages not built yet. */
const NAV = [
  { section: "Watch" },
  { id: "dashboard", label: "Dashboard", href: "/" },
  { id: "domains", label: "Domains", href: "/domains" },
  { id: "darkweb", label: "Dark web", href: "/dark-web" },
  { section: "Account" },
  { id: "connectors", label: "Connectors", href: "/settings/connectors" },
  { id: "compliance", label: "Audit export", href: "/compliance" },
  { id: "settings", label: "Settings", href: "/settings/profile" },
];

module.exports = { NAV };
