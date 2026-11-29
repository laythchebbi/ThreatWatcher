/** A provider call failed. `fatal` means stop asking this provider for the rest of the run. */
class ProviderError extends Error {
  /** @param {string} message @param {{ fatal: boolean, status?: number }} opts */
  constructor(message, { fatal, status }) {
    super(message);
    this.name = "ProviderError";
    this.fatal = fatal;
    this.status = status;
  }
}

module.exports = { ProviderError };
