const { env } = require("./config");
const logger = require("./logger");
const db = require("./db");
const { createApp } = require("./app");
const mlBridge = require("./services/ml-bridge");
const { runCycle } = require("./services/watch/cycle");
const { createScheduler } = require("./services/watch/scheduler");
const warninglists = require("./services/watch/warninglists");
const { createSupplierAlertJob } = require("./services/suppliers/alerts");
const { createPeopleScheduler } = require("./services/people/scheduler");
const { runPersonWatch } = require("./services/people/watch");
const { createCodeWatchScheduler } = require("./services/codewatch/scheduler");
const { startAiWatch } = require("./services/aiwatch/boot");
const { createTakedownTicker } = require("./services/takedown/ticker");
const { createReportScheduler } = require("./services/reports/scheduler");
const blockingConfig = require("./services/blocking/config");
const { createBlockScheduler } = require("./services/blocking/jobs");
const dnsFilterJobs = require("./services/dnsfilter/jobs");
const tenant = require("./services/tenant");
const { runTenantChecks } = require("./services/tenant/run");
const { createTenantScheduler } = require("./services/tenant/scheduler");
const { createIntelJob } = require("./services/intel/job");
const models = require("./models");
const { ensureBuiltinSources, createSourceScheduler } = require("./services/darkweb/job");
const { runOnionMigration } = require("./services/darkweb/migrate");

async function start() {
  await db.connect();
  // One-off data setup runs here, before any scheduler starts.
  const migrated = await runOnionMigration({ models });
  if (Object.values(migrated).some(Boolean)) logger.info(migrated, "onion references migrated");
  await ensureBuiltinSources({ models, enabled: env.RANSOMLOOK_ENABLED });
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
  // Dark web sources: RansomLook, Telegram, web and onion readers, matched right after each read.
  const sources = createSourceScheduler({ deps: { models } });
  sources.start();
  const supplierAlerts = createSupplierAlertJob();
  supplierAlerts.start();
  const people = createPeopleScheduler({
    runPersonWatch,
    deps: { apiKey: env.CERTSPOTTER_API_KEY },
  });
  people.start();
  // Code-host and package watch: opt-in per account, one account at a time, daily.
  const codeWatch = createCodeWatchScheduler({ deps: { fetchImpl: fetch } });
  codeWatch.start();
  const aiWatch = startAiWatch();
  const takedowns = createTakedownTicker();
  takedowns.start();
  const reports = createReportScheduler();
  reports.start();

  // Fail at boot, not on the first request, if BLOCK_* or the feed key file is wrong.
  blockingConfig.get();
  require("./services/blocking/feed").signingKey();
  const blocking = createBlockScheduler();
  blocking.start();
  const dnsFilters = dnsFilterJobs.createScheduler();
  dnsFilters.start();

  const tenantScheduler = createTenantScheduler({
    run: runTenantChecks,
    graphFor: tenant.graphFor,
  });
  if (tenant.isConfigured()) tenantScheduler.start();
  // Sentinel delivery (feature #12); idle unless a feed switches a push on.
  const intelJob = createIntelJob();
  intelJob.start();

  const server = createApp().listen(env.PORT, () => {
    logger.info({ port: env.PORT, env: env.NODE_ENV }, "app listening");
  });

  const shutdown = (signal) => {
    logger.info({ signal }, "shutting down");
    server.close(async () => {
      await scheduler.stop().catch(() => {});
      await sources.stop().catch(() => {});
      await supplierAlerts.stop().catch(() => {});
      await people.stop().catch(() => {});
      await codeWatch.stop().catch(() => {});
      await aiWatch?.stop().catch(() => {});
      await takedowns.stop().catch(() => {});
      await reports.stop().catch(() => {});
      await blocking.stop().catch(() => {});
      await dnsFilters.stop().catch(() => {});
      await tenantScheduler.stop().catch(() => {});
      await intelJob.stop().catch(() => {});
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
