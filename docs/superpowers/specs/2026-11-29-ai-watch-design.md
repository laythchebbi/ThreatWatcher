# AI-assistant brand watch (feature #13) — design

Date: 2026-11-29. Row 13 of `2026-11-29-feature-research.md`. Branch `claude/f13-ai-watch-7ede31`, cut
from `features-base`. The owner approved the row as written; the calls below are this session's.

## What it does

Once a week per protected domain, ask each configured LLM API a short list of questions a member of
the public would type ("acme corp login", "acme corp support phone number", ...). From each answer,
extract hosts and phone numbers, and nothing else. Then, per host:

| Host is ...                                                               | Verdict        | Result                                                      |
| ------------------------------------------------------------------------- | -------------- | ----------------------------------------------------------- |
| the protected domain, a subdomain of it, or another of the user's domains | `owned`        | listed on the page only                                     |
| on the vendored list of common platforms (google.com, apple.com, ...)     | `common`       | listed on the page only                                     |
| registered and none of the above                                          | `sighting`     | a `Sighting` (new or flagged) and an `ai_answer_host` event |
| not registered (DNS NXDOMAIN on the registrable name and RDAP 404)        | `unregistered` | an `AdvisorCandidate` row for feature #14                   |
| registration could not be decided                                         | `unknown`      | listed on the page; tried again next week                   |

Phone numbers are normalised (`+` and digits) and listed per domain. A number the user has not marked
as theirs, and that no earlier run returned, raises an `ai_answer_phone` event (not on the first run).

## Calls made here

- **Providers.** A provider interface (`id`, `model`, `price`, `ask(question)` returning text and token
  usage). Two providers: Anthropic through the official SDK (`@anthropic-ai/sdk` 1.8.0, as the claude-api
  skill requires for JavaScript) on `claude-haiku-5-5` ($0.10 / $0.50 per MTok for prompts up to 100K,
  effort `low`, `max_tokens` 1024), and OpenAI through `fetch` on the Responses API with `gpt-5-nano`
  ($0.05 / $0.40 per MTok on the pricing page read 2026-11-29, `max_output_tokens` 2048,
  `reasoning.effort` `low`, `store: false`). A provider without its key is off; with no key at all the
  job does not start. Models and prices are overridable in env because both drift.
- **Config lives in its own module** (`services/aiwatch/config.js`, zod over `process.env`) so the shared
  `config.js` is untouched. Keys: `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `AI_WATCH_ANTHROPIC_MODEL`,
  `AI_WATCH_OPENAI_MODEL`, `AI_WATCH_MAX_USD_PER_RUN` (default 0.05), `AI_WATCH_INTERVAL_DAYS` (7).
- **Cost cap per run** (one run = one domain's weekly pass over every provider). Before each call the
  worst case (estimated input tokens plus the full output cap, at the provider's price) must fit under
  what is left; otherwise the run stops asking and is marked `capped`. Actual usage from the response is
  charged afterwards. Default questions cost about $0.01 a run on the default models.
- **No free text kept or interpreted.** Only extraction runs on the answer. The run stores the question,
  provider, model, stop reason, token counts, cost, the SHA-256 and length of the answer, and the
  extracted hosts and numbers. The answer text itself is dropped.
- **No Google AI Overviews scraping** (do-not-build list). Only documented APIs.
- **Questions** come from the domain label (hyphens as spaces) and up to one brand term: login, login
  page URL, support phone number, customer service contact. At most 8 questions per provider per run.
- **Common platforms** are not sightings: an answer that says "use the app from apps.apple.com" is not a
  brand threat. The list is `app/data/aiwatch-common-hosts.json`, matched on the registrable name.
- **Registrable name** is the last two labels, or three under a short list of two-part suffixes
  (`co.uk`, `com.au`, ...). There is no public-suffix library in the tree and adding one for this is not
  worth it; a wrong guess makes the check ask about a shorter name, which is registered, so the error
  falls on the safe side (`sighting`, never a false `unregistered`).
- **Sightings use the full host** like certificate names do. New ones get `aiWatch` facts
  (`firstSeenAt`, `lastSeenAt`, `providers`, `questions`), `state: open`, and severity `high` for login or
  password questions, `medium` otherwise. An existing sighting gets the `aiWatch` facts and no event
  unless it had none before.
- **The watch cycle resolves AI sightings.** The cycle only resolves its own candidates, so a sighting
  from outside would never get DNS facts. `cycle.js` adds names of sightings that carry `aiWatch` to its
  DNS candidates; from there the normal pipeline (RDAP, page fetch, diff, events) takes over. These
  names skip the wildcard filter: an assistant named the exact host, so a wildcard parent zone does
  not make it a guess.
- **Cleanup.** Account deletion removes the three new collections (`services/account.js`). Deleting a
  domain does not touch `routes/domains.js`; the AI watch scheduler drops states, runs and advisor
  rows of domains that no longer exist on its next tick. Runs expire after 400 days (TTL index).
- **Advisor interface for #14.** Model `AdvisorCandidate` (`userId`, `domainId`, `name`, `sources[]`,
  `firstSeenAt`, `lastSeenAt`, `seenCount`, `detail`), unique on `domainId + name`, written through
  `services/advisor/intake.js` `recordUnregistered({ userId, domainId, name, source, detail, now })`.
  `source` is `"ai-answer"` here; #14 can add `"permutation"`. No ranking or UI for the advisor here.
- **Scheduling.** `AiWatchState` per domain (`nextRunAt`, `runningSince`, `lastRunAt`, `knownPhones`).
  A tick every 5 minutes creates missing states, claims one due domain at a time (claims older than 30
  minutes are retaken) and runs it. "Run now" on the page sets `nextRunAt` to now, at most once a day.
- **Supplier domains** (feature #8 adds `Domain.kind`) are skipped and do not count as owned; the
  `kind: { $ne: "supplier" }` filter is a no-op until that field exists.
- **UI.** A page `/ai-watch` ("AI answers" in the Watch nav): per domain, the last run (time, providers,
  cost against the cap, capped or not), the hosts with their verdict, the numbers with known/new, a Run
  now button and a known-numbers form.

## Not verified

- No provider was called live (the brief forbids it). Request and response shapes come from the
  claude-api skill (Anthropic) and the OpenAI API reference and pricing pages read on 2026-11-29; the
  `reasoning.effort` value for `gpt-5-nano` and the Responses `usage` field names were not confirmed on
  the reference page, which was truncated. Tests use stubs.
- How often assistants actually name unowned hosts for small brands is not measured here.
