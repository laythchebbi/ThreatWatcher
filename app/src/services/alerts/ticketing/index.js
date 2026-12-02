/**
 * Ticketing and paging connector kinds (feature 22). Plan 2's `format.js`, `send.js`,
 * `connectors.js` and Send test call into this registry for these kinds; see the integration
 * note in docs/superpowers/plans/2026-11-29-ticketing-paging.md.
 */
const jira = require("./jira");
const servicenow = require("./servicenow");
const pagerduty = require("./pagerduty");

const KINDS = ["jira", "servicenow", "pagerduty"];
const MODULES = { jira, servicenow, pagerduty };

function isTicketKind(kind) {
  return KINDS.includes(kind);
}

function mod(kind) {
  if (!isTicketKind(kind)) throw new Error(`unknown ticketing kind: ${String(kind)}`);
  return MODULES[kind];
}

/** @returns {import("./common").Validation} */
function validate(kind, input) {
  return mod(kind).validate(input);
}

function format(kind, input, connector) {
  return mod(kind).format(input, connector);
}

/**
 * @param {{ kind: string }} connector
 * @param {{ tickets?: any[], test?: boolean }} message
 * @param {{ post: import("./common").Post }} deps
 */
function send(connector, message, deps) {
  return mod(connector.kind).send(connector, message, deps);
}

function check(connector, deps) {
  return mod(connector.kind).check(connector, deps);
}

function describe(connector) {
  return mod(connector.kind).describe(connector);
}

module.exports = {
  KINDS,
  isTicketKind,
  validate,
  format,
  send,
  check,
  describe,
  jira,
  servicenow,
  pagerduty,
};
