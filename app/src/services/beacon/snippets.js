// The three snippets a customer can put on their own login pages.
// referrerpolicy="origin" overrides a page-level no-referrer policy a clone may add, and
// sends only the origin, never the login page's path or query.

/**
 * @param {string} baseUrl e.g. https://tw.example.com
 * @param {string} token
 * @returns {{ img: string, link: string, css: string }}
 */
function snippets(baseUrl, token) {
  const base = `${String(baseUrl).replace(/\/+$/, "")}/s/${token}`;
  return {
    img: `<img src="${base}.gif" alt="" width="1" height="1" referrerpolicy="origin" aria-hidden="true">`,
    link: `<link rel="stylesheet" href="${base}.css" referrerpolicy="origin">`,
    css: `@import url("${base}.css");`,
  };
}

module.exports = { snippets };
