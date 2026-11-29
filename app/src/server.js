const { env } = require("./config");
const logger = require("./logger");
const db = require("./db");
const { createApp } = require("./app");
const mlBridge = require("./services/ml-bridge");
const { runCycle } = require("./services/watch/cycle");
const { createScheduler } = require("./services/watch/scheduler");
const warninglists = require("./services/watch/warninglists");
const blockingConfig = require("./services/blocking/config");
const { createBlockScheduler } = require("./services/blocking/jobs");

async function start() {
  await db.connect();
  await mlBridge.start();

  const scheduler = createScheduler({
    runCycle,
    deps: {
      worker: mlBridge,
      lists: warninglists.load(),
      apiKey: env.CERTSPOTTER_API_KEY,
    },
  });
  scheduler.start();

  // Fail at boot, not on the first request, if BLOCK_* or the feed key file is wrong.
  blockingConfig.get();
  require("./services/blocking/feed").signingKey();
  const blocking = createBlockScheduler();
  blocking.start();

  const server = createApp().listen(env.PORT, () => {
    logger.info({ port: env.PORT, env: env.NODE_ENV }, "app listening");
  });

  const shutdown = (signal) => {
    logger.info({ signal }, "shutting down");
    server.close(async () => {
      await scheduler.stop().catch(() => {});
      await blocking.stop().catch(() => {});
      await mlBridge.stop().catch(() => {});
      await db.disconnect().catch(() => {});
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

start().catch((err) => {
  logger.fatal({ err }, "startup failed");
  process.exit(1);
});
