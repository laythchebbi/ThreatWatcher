/** Plain-language names for the integrity event kinds (merged into view-helpers). */
const INTEGRITY_EVENT_LABELS = {
  own_expiring: "Your domain is expiring",
  own_pending_delete: "Your domain is in redemption",
  own_transfer_unlocked: "Transfer lock removed",
  own_registrar_changed: "Registrar changed",
  own_ns_changed: "Name servers changed",
  own_dnssec_off: "DNSSEC turned off",
  own_lame_delegation: "Name server not answering",
  own_cert_unauthorized: "Certificate outside your CAA",
  own_chain_registrable: "Registrable domain in your DNS",
  retired_reregistered: "Retired domain re-registered",
};

module.exports = { INTEGRITY_EVENT_LABELS };
