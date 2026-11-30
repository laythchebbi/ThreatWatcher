const path = require("path");
const express = require("express");
const helmet = require("helmet").default;
const compression = require("compression");
const { pinoHttp } = require("pino-http");
const expressLayouts = require("express-ejs-layouts");

const { env, isProd } = require("./config");
const logger = require("./logger");
const requestId = require("./middleware/request-id");
const errors = require("./middleware/errors");
const { readSession } = require("./middleware/session");
const { isAdmin, requireAdmin } = require("./middleware/admin");
const { requireAuth } = require("./middleware/session");
const { originCheck } = require("./middleware/origin-check");
const authRoutes = require("./routes/auth");
const dashboardRoutes = require("./routes/dashboard");
const domainRoutes = require("./routes/domains");
const darkwebRoutes = require("./routes/darkweb");
const beaconRoutes = require("./routes/beacon");
const { NAV } = require("./nav");
const { registerAdvisorSource } = require("./services/aiwatch/advisor-source");

/** Build the Express app. Only server.js calls listen(); tests listen on port 0. */
function createApp() {
  registerAdvisorSource();
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", env.TRUST_PROXY);
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: true,
        directives: {
          "default-src": ["'self'"],
          "script-src": ["'self'", "'unsafe-inline'"],
          "style-src": ["'self'", "'unsafe-inline'"],
          "font-src": ["'self'"],
          "img-src": ["'self'", "data:"],
          "connect-src": ["'self'"],
        },
      },
      // no-referrer makes browsers send `Origin: null` on form POSTs, which originCheck rejects.
      referrerPolicy: { policy: "same-origin" },
    })
  );
  app.use(compression());
  app.use(express.json({ limit: "256kb" }));
  app.use(express.urlencoded({ extended: false }));
  app.use(requestId);
  // DNS-filter feeds carry their token in the path, so they sit ahead of the request logger.
  app.use("/dns-filters/feed", require("./routes/dnsfilters").feed);
  app.use(pinoHttp({ logger, customProps: (req) => ({ reqId: req.id }) }));

  app.set("views", path.join(__dirname, "views"));
  app.set("view engine", "ejs");
  app.use(expressLayouts);
  app.set("layout", "layout");
  app.set("layout extractScripts", true);
  app.set("layout extractStyles", true);
  app.use(
    "/static",
    express.static(path.join(__dirname, "public"), { maxAge: isProd ? "7d" : "0" })
  );

  app.get("/health", (_req, res) => res.json({ ok: true }));
  // TAXII 2.1 feed: token auth, no session cookie (feature #12).
  app.use("/taxii2", require("./routes/taxii"));

  app.locals.nav = NAV;
  Object.assign(app.locals, require("./lib/view-helpers"));
  // Clone beacon asset: public, before the session so no cookie is read or set.
  app.use(beaconRoutes.publicRouter);
  // Bearer tokens only; mounted before the session cookie is read.
  app.use("/mcp", require("./mcp/router"));
  app.use(readSession);
  // MSP console: may swap req.user to a client workspace (req.actor stays the person).
  const mspMiddleware = require("./middleware/msp");
  app.use(mspMiddleware.mspContext);
  app.use((req, res, next) => {
    res.locals.user = req.user;
    res.locals.isAdmin = isAdmin(req.user);
    next();
  });
  app.use(originCheck(env.BASE_URL));
  app.use(mspMiddleware.mspGuard);
  app.use(authRoutes);
  app.use(dashboardRoutes);
  app.use("/domains", require("./routes/integrity"));
  app.use("/domains", require("./routes/evidence"));
  app.use("/domains", domainRoutes);
  app.use("/settings/beacon", beaconRoutes.settingsRouter);
  app.use("/domains", require("./routes/advisor"));
  app.use("/domains", require("./routes/dossier"));
  app.use("/settings/reports", require("./routes/reports"));
  app.use("/settings/feeds", require("./routes/feeds"));
  app.use("/settings/api-tokens", require("./routes/api-tokens"));
  app.use("/settings", require("./routes/settings"));
  app.use("/settings/people", require("./routes/people"));
  app.use("/settings/check", require("./routes/check-settings"));
  app.use("/check", require("./routes/check"));
  app.use("/dark-web", darkwebRoutes);
  app.use("/triage", require("./routes/triage"));
  app.use(require("./routes/suppliers"));
  app.use("/code-watch", require("./routes/code-watch"));
  app.use("/ai-watch", require("./routes/aiwatch"));
  app.use("/scan", require("./routes/free-scan"));
  app.use("/takedowns", require("./routes/takedowns"));
  app.use("/briefings", require("./routes/briefing"));
  app.use("/compliance", require("./routes/compliance"));
  app.use("/blocking", require("./routes/blocking"));
  app.use("/dns-filters", require("./routes/dnsfilters").router);
  // Operator pages (Task 12 adds the routes); a non-admin sees the normal 404.
  app.use("/admin", requireAuth, requireAdmin);
  app.use(require("./routes/reach"));
  app.use("/tenant", require("./routes/tenant"));
  app.use("/msp", require("./routes/msp"));

  app.use(errors.notFound);
  app.use(errors.handler);
  return app;
}

module.exports = { createApp };
