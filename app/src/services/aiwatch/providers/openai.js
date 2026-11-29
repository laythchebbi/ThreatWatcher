const { ProviderError } = require("./error");

// Reasoning models spend output tokens before the answer, so the cap is larger than Claude's.
const MAX_OUTPUT_TOKENS = 2048;
const ENDPOINT = "https://api.openai.com/v1/responses";
const FATAL = new Set([400, 401, 403, 404, 429]);

/**
 * OpenAI through the Responses API with plain fetch (no SDK dependency). `store: false` keeps the
 * exchange out of OpenAI's stored responses.
 * @param {{ apiKey: string, model: string, price: { inputPerMTok: number, outputPerMTok: number },
 *   fetchImpl?: typeof fetch }} opts
 * @returns {import("./anthropic").Provider}
 */
function createOpenAiProvider({ apiKey, model, price, fetchImpl = fetch }) {
  const reasoning = /^(gpt-5|o\d)/.test(model);
  return {
    id: "openai",
    model,
    price,
    maxOutputTokens: MAX_OUTPUT_TOKENS,
    async ask(question) {
      const body = {
        model,
        input: question,
        max_output_tokens: MAX_OUTPUT_TOKENS,
        store: false,
        ...(reasoning ? { reasoning: { effort: "low" } } : {}),
      };
      let res;
      try {
        res = await fetchImpl(ENDPOINT, {
          method: "POST",
          headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(60_000),
        });
      } catch {
        throw new ProviderError("openai unreachable", { fatal: false });
      }
      if (!res.ok) {
        // The body is not echoed: it can quote the request, and nothing in it is needed.
        throw new ProviderError(`openai ${res.status}`, {
          fatal: FATAL.has(res.status),
          status: res.status,
        });
      }
      const data = /** @type {any} */ (await res.json());
      const text = (data.output || [])
        .filter((item) => item.type === "message")
        .flatMap((item) => item.content || [])
        .filter((c) => c.type === "output_text")
        .map((c) => String(c.text || ""))
        .join("\n");
      const stop =
        data.status === "incomplete"
          ? `incomplete:${data.incomplete_details?.reason || "unknown"}`
          : String(data.status || "unknown");
      return {
        text,
        inputTokens: Number(data.usage?.input_tokens) || 0,
        outputTokens: Number(data.usage?.output_tokens) || 0,
        stop,
      };
    },
  };
}

module.exports = { createOpenAiProvider, MAX_OUTPUT_TOKENS };
