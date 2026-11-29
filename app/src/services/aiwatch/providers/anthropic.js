const Anthropic = require("@anthropic-ai/sdk").default;
const { ProviderError } = require("./error");

// Room for adaptive thinking plus a short answer (claude-api skill: thinking counts toward max_tokens).
const MAX_OUTPUT_TOKENS = 1024;

/**
 * @typedef {{ text: string, inputTokens: number, outputTokens: number, stop: string }} Answer
 * @typedef {{ id: string, model: string, price: { inputPerMTok: number, outputPerMTok: number },
 *   maxOutputTokens: number, ask: (question: string) => Promise<Answer> }} Provider
 */

/**
 * Claude through the official SDK. One user turn, no system prompt, effort "low", no sampling
 * parameters (they return 400 on Claude Haiku 5.5). The SDK retries 408/409/429/5xx twice.
 * @param {{ apiKey: string, model: string, price: Provider["price"], client?: any }} opts
 * @returns {Provider}
 */
function createAnthropicProvider({ apiKey, model, price, client }) {
  const sdk = client || new Anthropic({ apiKey, timeout: 60_000, maxRetries: 2 });
  return {
    id: "anthropic",
    model,
    price,
    maxOutputTokens: MAX_OUTPUT_TOKENS,
    async ask(question) {
      let res;
      try {
        res = await sdk.messages.create({
          model,
          max_tokens: MAX_OUTPUT_TOKENS,
          output_config: { effort: "low" },
          messages: [{ role: "user", content: question }],
        });
      } catch (err) {
        throw toProviderError(err);
      }
      // Read blocks by type: Haiku 5.5 can start with thinking blocks. A refusal has no text.
      const text = res.content
        .filter((b) => b.type === "text")
        .map((b) => b.text)
        .join("\n");
      return {
        text,
        inputTokens: res.usage?.input_tokens || 0,
        outputTokens: res.usage?.output_tokens || 0,
        stop: String(res.stop_reason || "unknown"),
      };
    },
  };
}

function toProviderError(err) {
  if (
    err instanceof Anthropic.AuthenticationError ||
    err instanceof Anthropic.PermissionDeniedError ||
    err instanceof Anthropic.NotFoundError ||
    err instanceof Anthropic.BadRequestError ||
    err instanceof Anthropic.RateLimitError
  ) {
    return new ProviderError(`anthropic ${err.status}`, { fatal: true, status: err.status });
  }
  if (err instanceof Anthropic.APIError) {
    return new ProviderError(`anthropic ${err.status || "error"}`, {
      fatal: false,
      status: err.status,
    });
  }
  return new ProviderError("anthropic unreachable", { fatal: false });
}

module.exports = { createAnthropicProvider, MAX_OUTPUT_TOKENS };
