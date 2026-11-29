const { createAnthropicProvider } = require("./anthropic");
const { createOpenAiProvider } = require("./openai");
const { ProviderError } = require("./error");

/**
 * The providers that have a key. Adding one means a file with `ask()` and a line here.
 * @param {import("../config").AiWatchConfig} cfg
 * @param {{ fetchImpl?: typeof fetch, anthropicClient?: any }} [deps]
 * @returns {import("./anthropic").Provider[]}
 */
function enabledProviders(cfg, { fetchImpl, anthropicClient } = {}) {
  const out = [];
  if (cfg.ANTHROPIC_API_KEY) {
    out.push(
      createAnthropicProvider({
        apiKey: cfg.ANTHROPIC_API_KEY,
        model: cfg.AI_WATCH_ANTHROPIC_MODEL,
        price: cfg.AI_WATCH_ANTHROPIC_PRICE,
        client: anthropicClient,
      })
    );
  }
  if (cfg.OPENAI_API_KEY) {
    out.push(
      createOpenAiProvider({
        apiKey: cfg.OPENAI_API_KEY,
        model: cfg.AI_WATCH_OPENAI_MODEL,
        price: cfg.AI_WATCH_OPENAI_PRICE,
        ...(fetchImpl ? { fetchImpl } : {}),
      })
    );
  }
  return out;
}

module.exports = { enabledProviders, ProviderError };
