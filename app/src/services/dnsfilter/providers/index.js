/** The vendor APIs we push to, in page order. The RPZ and Windows feeds are pulled instead. */
const API = {
  cloudflare: require("./cloudflare"),
  umbrella: require("./umbrella"),
  nextdns: require("./nextdns"),
};

module.exports = { API, KINDS: Object.keys(API) };
