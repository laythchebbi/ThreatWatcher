const logger = require("../../logger");
const { aiWatchConfig } = require("./config");
const { enabledProviders } = require("./providers");
const { createAiWatchScheduler } = require("./scheduler");

/** Start the weekly AI watch when at least one provider key is set; otherwise stay off. */
function startAiWatch() {
  const cfg = aiWatchConfig();
  const providers = enabledProviders(cfg);
  if (!providers.length) {
    logger.info("ai watch off: no ANTHROPIC_API_KEY or OPENAI_API_KEY");
    return null;
  }
  const scheduler = createAiWatchScheduler({
    providers,
    capUsd: cfg.AI_WATCH_MAX_USD_PER_RUN,
    intervalDays: cfg.AI_WATCH_INTERVAL_DAYS,
  });
  scheduler.start();
  logger.info(
    { providers: providers.map((p) => p.model), capUsd: cfg.AI_WATCH_MAX_USD_PER_RUN },
    "ai watch on"
  );
  return scheduler;
}

module.exports = { startAiWatch };
