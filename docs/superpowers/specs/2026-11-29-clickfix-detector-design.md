# ClickFix page detector (feature 17)

Date: 2026-11-29. Row 17 of `2026-11-29-feature-research.md`. Branch `claude/f17-clickfix-c6fcb7`.

## Problem

A ClickFix page (also sold as a fake CAPTCHA or "verify you are human" check) puts a command
on the visitor's clipboard and tells them to press Win+R, Ctrl+V and Enter. The visitor runs
the attacker's PowerShell or mshta line themselves. The page has no credential form, so
`page_mimics_login` (password field plus brand term) never fires and Plan 4's form detection
would miss it too.

## What it does

`app/src/services/watch/clickfix.js` exports `detectClickfix(html)`. It reads the HTML that
`fetchPage` already downloaded (256 KB cap) and never runs the page's JavaScript. It looks at
two groups of facts.

Copy (the page loads a command for the visitor):

- `copy_api`: `navigator.clipboard.writeText`, `document.execCommand("copy")`,
  `clipboardData.setData` in an inline script or an `on*` handler attribute.
- `command`: a shell command in a place that is not rendered prose: inline script text, `on*`
  and `data-*` attribute values, `value` attributes, `<textarea>` and hidden elements. Patterns:
  `powershell` / `pwsh`, `mshta`, `iex` / `Invoke-Expression`, `iwr` / `Invoke-WebRequest`,
  `-EncodedCommand` / `-enc`, `cmd /c`, `certutil -urlcache`, `bitsadmin /transfer`,
  `rundll32`, `regsvr32 /i:`, `msiexec /i http`, `wscript` / `cscript`, `curl … | sh`,
  `osascript`, `base64 -d | sh`, and the `# … I am not a robot … Verification ID` comment
  ClickFix kits append so the Run box shows something harmless.

Lure (the page tells the visitor to run it), searched in all text, hidden elements and script
strings included, because kits keep the instruction modal hidden until the fake checkbox is
clicked:

- strong: Win+R (also "Windows key + R", the ⊞ glyph), Win+X, "Run dialog/box", open
  Terminal / PowerShell / Command Prompt, Ctrl+V or Cmd+V, Cmd+Space, File Explorer address
  bar (the FileFix variant). English and French wording.
- weak: "verify you are human", "I'm not a robot", "CAPTCHA", "verification steps",
  "human verification", "paste", and the French equivalents.

A page is flagged when copy and lure meet:

| copy          | lure   | flagged                                                  |
| ------------- | ------ | -------------------------------------------------------- |
| any           | strong | yes                                                      |
| command       | weak   | yes                                                      |
| copy_api only | weak   | no (a real reCAPTCHA next to a "copy coupon" button)     |
| none          | any    | no (a help page that explains Win+R without loading one) |

The result is `{ found, signals, evidence }`. `signals` lists the matched groups
(`copy_api`, `command`, `lure_keys`, `lure_captcha`). `evidence` holds up to two snippets of
at most 160 characters each, the command and the lure sentence, with control characters
stripped. EJS escapes it on output.

## Wiring

- `http.js` `analyse()` adds `clickfix: detectClickfix(html)` to the page facts (raw HTML,
  before scripts are stripped).
- `Sighting.http.clickfix` stores `{ found, signals, evidence }` (new field, nothing renamed).
- `diff.js` raises a new event kind `page_clickfix` the first time a sighting's page is
  flagged, with `payload.clickfix = { signals, evidence }`. Like `page_mimics_login`, it fires
  once and comes back only after the page stops being flagged and is flagged again.
- `severity.js` base severity `critical`. The kind joins `ALWAYS_LOUD`: never tagged as
  baseline, never lowered for an old registration. Parked-name lowering does not apply.
- `view-helpers.js` label "Paste-and-run lure (ClickFix)"; `domain.ejs` shows a `clickfix` line
  with the first evidence snippet.

## Limits (say these in the UI copy and the report)

- Inline scripts only. A kit that loads its payload from an external `.js` file, builds the
  command from char codes at run time, or serves the lure only to Windows user agents is missed.
  Our fetcher sends the ThreatWatcher user agent, and some kits cloak against it.
- The 256 KB body cap applies; a lure past the cap is not seen.
- Static text matching can be fooled by a legitimate IT help page on a lookalike domain that
  both shows a PowerShell line in a script and tells staff to press Win+R. On a lookalike of
  the customer's brand that is rare, and an analyst can dismiss it.

## Calls made here

- Severity `critical`, same as a login copy: the visitor runs malware with one paste.
- No new dependency; cheerio is already used by `http.js`.
- No Microsoft API is involved, so nothing needed checking on Microsoft Learn.
- Rendered text for the lure search is built from text nodes with a line break at each block
  element, so `<kbd>Win</kbd> + <kbd>R</kbd>` still reads as one instruction and a line does
  not run into the next element's text.
- A sighting dismissed at `critical` stays dismissed when `page_clickfix` fires, because the
  existing rule reopens only on a higher severity. Same behaviour as `page_mimics_login`.
- `npm audit` on `features-base` failed on a mongoose high advisory unrelated to this feature.
  The branch carries the f01 session's commit (mongoose 8.24.11 in `app/` and `backend/`) so
  every feature branch lands on the same version.
