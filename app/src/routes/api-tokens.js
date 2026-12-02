const { Router } = require("express");
const { env } = require("../config");
const { requireAuth } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const tokens = require("../services/api-tokens");

/** Settings → API tokens (mounted at /settings/api-tokens). */
const router = Router();
router.use(requireAuth);

const endpoint = () => `${env.BASE_URL}/mcp`;
const clientConfig = () =>
  JSON.stringify(
    {
      mcpServers: {
        "threat-watcher": {
          type: "http",
          url: endpoint(),
          headers: { Authorization: "Bearer <your token>" },
        },
      },
    },
    null,
    2
  );

const ERRORS = {
  bad_name: "Name the token (up to 60 characters).",
  bad_expiry: "Choose an expiry from the list.",
  limit: `You already have ${tokens.MAX_TOKENS} tokens. Revoke one first.`,
};

async function page(req, res, status, extra = {}) {
  res.status(status).render("settings/api-tokens", {
    title: "Settings",
    active: "settings",
    crumbs: ["Account", "Settings", "API tokens"],
    section: "api-tokens",
    endpoint: endpoint(),
    clientConfig: clientConfig(),
    maxTokens: tokens.MAX_TOKENS,
    tokens: await tokens.listTokens(req.user),
    created: null,
    error: null,
    notice: null,
    ...extra,
  });
}

router.get("/", async (req, res, next) => {
  try {
    await page(req, res, 200, { notice: req.query.revoked ? "Token revoked." : null });
  } catch (err) {
    next(err);
  }
});

const createLimit = rateLimit({
  max: 20,
  windowMs: 60 * 60 * 1000,
  key: (req) => `user:${req.user._id}:api-token`,
});

router.post("/", createLimit, async (req, res, next) => {
  try {
    const r = await tokens.createToken(req.user, {
      name: typeof req.body.name === "string" ? req.body.name : "",
      expiresInDays: Number(req.body.expiresInDays),
    });
    if (r.result !== "created") return await page(req, res, 400, { error: ERRORS[r.result] });
    // Rendered, not redirected: the plain token must never sit in a URL or the history.
    res.set("Cache-Control", "no-store");
    return await page(req, res, 201, {
      created: { name: String(req.body.name).trim(), token: r.token },
    });
  } catch (err) {
    return next(err);
  }
});

router.post("/:id/revoke", async (req, res, next) => {
  try {
    if (!(await tokens.revokeToken(req.user, req.params.id))) {
      return await page(req, res, 404, { error: "That token does not exist." });
    }
    return res.redirect("/settings/api-tokens?revoked=1");
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
