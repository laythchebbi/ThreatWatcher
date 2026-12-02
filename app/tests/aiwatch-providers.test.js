require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const Anthropic = require("@anthropic-ai/sdk").default;
const { parseConfig } = require("../src/services/aiwatch/config");
const { createAnthropicProvider } = require("../src/services/aiwatch/providers/anthropic");
const { createOpenAiProvider } = require("../src/services/aiwatch/providers/openai");
const { enabledProviders, ProviderError } = require("../src/services/aiwatch/providers");

test("config: keys are optional, defaults are the cheap current models and a $0.05 cap", () => {
  const cfg = parseConfig({});
  assert.equal(cfg.ANTHROPIC_API_KEY, undefined);
  assert.equal(cfg.AI_WATCH_ANTHROPIC_MODEL, "claude-haiku-5-5");
  assert.equal(cfg.AI_WATCH_OPENAI_MODEL, "gpt-5-nano");
  assert.equal(cfg.AI_WATCH_MAX_USD_PER_RUN, 0.05);
  assert.equal(cfg.AI_WATCH_INTERVAL_DAYS, 7);
  assert.deepEqual(cfg.AI_WATCH_ANTHROPIC_PRICE, { inputPerMTok: 0.1, outputPerMTok: 0.5 });
  const custom = parseConfig({
    AI_WATCH_OPENAI_PRICE: "0.2/1.25",
    AI_WATCH_MAX_USD_PER_RUN: "0.5",
  });
  assert.deepEqual(custom.AI_WATCH_OPENAI_PRICE, { inputPerMTok: 0.2, outputPerMTok: 1.25 });
  assert.equal(custom.AI_WATCH_MAX_USD_PER_RUN, 0.5);
  assert.throws(() => parseConfig({ AI_WATCH_OPENAI_PRICE: "cheap" }));
});

test("only providers with a key are enabled", () => {
  assert.deepEqual(enabledProviders(parseConfig({})), []);
  const one = enabledProviders(parseConfig({ OPENAI_API_KEY: "sk-test" }));
  assert.deepEqual(
    one.map((p) => p.id),
    ["openai"]
  );
  const both = enabledProviders(
    parseConfig({ OPENAI_API_KEY: "sk-test", ANTHROPIC_API_KEY: "sk-ant-test" })
  );
  assert.deepEqual(
    both.map((p) => p.id),
    ["anthropic", "openai"]
  );
});

function fakeAnthropic(handler) {
  const calls = [];
  return {
    calls,
    client: {
      messages: {
        create: async (body) => {
          calls.push(body);
          return handler(body);
        },
      },
    },
  };
}

test("anthropic: one user turn, low effort, text blocks joined, usage reported", async () => {
  const fake = fakeAnthropic(() => ({
    stop_reason: "end_turn",
    content: [
      { type: "thinking", thinking: "", signature: "x" },
      { type: "text", text: "Go to https://login.acme.com" },
      { type: "text", text: "or call 1-800-555-0199" },
    ],
    usage: { input_tokens: 12, output_tokens: 40 },
  }));
  const p = createAnthropicProvider({
    apiKey: "k",
    model: "claude-haiku-5-5",
    price: { inputPerMTok: 0.1, outputPerMTok: 0.5 },
    client: /** @type {any} */ (fake.client),
  });
  const out = await p.ask("acme login");
  assert.equal(out.text, "Go to https://login.acme.com\nor call 1-800-555-0199");
  assert.deepEqual([out.inputTokens, out.outputTokens, out.stop], [12, 40, "end_turn"]);
  const body = fake.calls[0];
  assert.equal(body.model, "claude-haiku-5-5");
  assert.equal(body.max_tokens, p.maxOutputTokens);
  assert.deepEqual(body.output_config, { effort: "low" });
  assert.deepEqual(body.messages, [{ role: "user", content: "acme login" }]);
  assert.equal(body.temperature, undefined, "sampling parameters 400 on this model");
  assert.equal(body.system, undefined);
});

test("anthropic: a refusal gives empty text, not an error", async () => {
  const fake = fakeAnthropic(() => ({
    stop_reason: "refusal",
    stop_details: { type: "refusal", category: null },
    content: [],
    usage: { input_tokens: 5, output_tokens: 0 },
  }));
  const p = createAnthropicProvider({
    apiKey: "k",
    model: "m",
    price: { inputPerMTok: 0.1, outputPerMTok: 0.5 },
    client: /** @type {any} */ (fake.client),
  });
  const out = await p.ask("q");
  assert.equal(out.text, "");
  assert.equal(out.stop, "refusal");
});

test("anthropic: auth and rate-limit errors are fatal for the run, others are not", async () => {
  const mk = (err) =>
    createAnthropicProvider({
      apiKey: "k",
      model: "m",
      price: { inputPerMTok: 0.1, outputPerMTok: 0.5 },
      client: /** @type {any} */ ({
        messages: {
          create: async () => {
            throw err;
          },
        },
      }),
    });
  const auth = new Anthropic.AuthenticationError(401, { error: {} }, "bad key", new Headers());
  await assert.rejects(mk(auth).ask("q"), (e) => e instanceof ProviderError && e.fatal === true);
  const rate = new Anthropic.RateLimitError(429, { error: {} }, "slow down", new Headers());
  await assert.rejects(mk(rate).ask("q"), (e) => e instanceof ProviderError && e.fatal === true);
  const server = new Anthropic.InternalServerError(500, { error: {} }, "oops", new Headers());
  await assert.rejects(mk(server).ask("q"), (e) => e instanceof ProviderError && e.fatal === false);
});

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

test("openai: Responses API request, output_text joined, usage reported, nothing stored", async () => {
  const seen = [];
  const p = createOpenAiProvider({
    apiKey: "sk-test",
    model: "gpt-5-nano",
    price: { inputPerMTok: 0.05, outputPerMTok: 0.4 },
    fetchImpl: async (url, init) => {
      seen.push({ url, init });
      return jsonResponse(200, {
        status: "completed",
        output: [
          { type: "reasoning", summary: [] },
          {
            type: "message",
            role: "assistant",
            content: [
              { type: "output_text", text: "Visit acme-help.com" },
              { type: "refusal", refusal: "no" },
            ],
          },
        ],
        usage: { input_tokens: 9, output_tokens: 300 },
      });
    },
  });
  const out = await p.ask("acme login");
  assert.equal(out.text, "Visit acme-help.com");
  assert.deepEqual([out.inputTokens, out.outputTokens, out.stop], [9, 300, "completed"]);
  assert.equal(seen[0].url, "https://api.openai.com/v1/responses");
  assert.equal(seen[0].init.headers.Authorization, "Bearer sk-test");
  const body = JSON.parse(seen[0].init.body);
  assert.equal(body.model, "gpt-5-nano");
  assert.equal(body.input, "acme login");
  assert.equal(body.max_output_tokens, p.maxOutputTokens);
  assert.equal(body.store, false);
  assert.deepEqual(body.reasoning, { effort: "low" });
});

test("openai: non-reasoning models get no reasoning field; truncation is reported", async () => {
  let body;
  const p = createOpenAiProvider({
    apiKey: "k",
    model: "gpt-4o-mini",
    price: { inputPerMTok: 0.15, outputPerMTok: 0.6 },
    fetchImpl: async (_url, init) => {
      body = JSON.parse(init.body);
      return jsonResponse(200, {
        status: "incomplete",
        incomplete_details: { reason: "max_output_tokens" },
        output: [],
        usage: { input_tokens: 3, output_tokens: 2048 },
      });
    },
  });
  const out = await p.ask("q");
  assert.equal(body.reasoning, undefined);
  assert.equal(out.stop, "incomplete:max_output_tokens");
  assert.equal(out.text, "");
});

test("openai: 401 and 429 are fatal, 500 is not, and the key never appears in the error", async () => {
  const mk = (status) =>
    createOpenAiProvider({
      apiKey: "sk-secret-value",
      model: "gpt-5-nano",
      price: { inputPerMTok: 0.05, outputPerMTok: 0.4 },
      fetchImpl: async () => jsonResponse(status, { error: { message: "nope sk-secret-value" } }),
    });
  for (const [status, fatal] of [
    [401, true],
    [429, true],
    [500, false],
  ]) {
    await assert.rejects(mk(status).ask("q"), (e) => {
      assert.ok(e instanceof ProviderError);
      assert.equal(e.fatal, fatal);
      assert.ok(!String(e.message).includes("sk-secret-value"));
      return true;
    });
  }
});
