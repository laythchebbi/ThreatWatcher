/** Sidebar entries. `soon` marks pages not built yet. */
const NAV = [
  { section: "Watch" },
  { id: "dashboard", label: "Dashboard", href: "/" },
  { id: "domains", label: "Domains", href: "/domains" },
  { id: "darkweb", label: "Dark web", href: "/dark-web" },
  { id: "codewatch", label: "Code & packages", href: "/code-watch" },
  { section: "Account" },
  { id: "connectors", label: "Connectors", href: "/settings/connectors" },
  { id: "settings", label: "Settings", href: "/settings/profile" },
];

module.exports = { NAV };
