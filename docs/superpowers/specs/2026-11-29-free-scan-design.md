# Free domain scan — design (feature #11)

Row 11 of `2026-11-29-feature-research.md`: a public, rate-limited scan that gives counts of
lookalikes, live clones, mail-ready lookalikes and a posture grade. Details only after the
visitor proves ownership with a DNS TXT record. A white-label PDF for MSPs. Approved as the
row describes; the calls below were made in this session.

## What the visitor sees

1. `GET /scan`: one field, "Domain to scan". No sign-in.
2. `POST /scan` validates the name, checks it is public, then queues a scan (or reuses the
   cached one) and redirects to `GET /scan/<domain>`.
3. `GET /scan/<domain>`: while the scan runs, a status line and a 5-second meta refresh
   (no script, so the CSP stays as it is). When done: four tiles.
   - **Lookalikes**: permutations of the name that resolve (A record), wildcard TLDs removed.
   - **Live clones**: lookalikes whose page answers 2xx and either shows a password form with
     the brand name, or whose visible text is at least 50% similar to the real site.
   - **Mail-ready**: lookalikes with an MX record or an SPF record that authorises a sender
     (`v=spf1 -all` alone says the name sends no mail, so it does not count). Feature #1 adds the deeper
     signals (provider includes, DKIM, Microsoft 365 tenant); this count uses what the base
     already collects plus one TXT lookup per resolving name.
   - **Posture grade**: A to F from the existing `checkPosture` (SPF, DMARC, DKIM).
4. Below the tiles: "See the names" with the TXT instructions, and the PDF form.

No lookalike name, address or page title is shown or put in a PDF before verification.

## Ownership through DNS TXT

- `POST /scan/<domain>/claim` creates a claim: a random 128-bit token stored in
  `free_scan_claims`, and the claim id saved in the visitor's sealed session cookie
  (`session.freeScanClaims`, at most 5 domains, oldest dropped). The page then shows the
  record to add at the apex: `threat-watcher-verify=<token>`.
- `POST /scan/<domain>/claim/check` reads TXT at the apex and marks the claim verified when one
  string equals the record exactly. The token is public once it is in DNS; the secret is the
  session cookie, so someone who reads the TXT record cannot see the details.
- A verified claim shows details for 7 days, then the visitor verifies again. Unverified claims
  expire after 2 days (TTL index).
- Details: name, A addresses, MX, live, clone, mail-ready, HTTP status, page title.

Apex TXT was picked over a `_threat-watcher` label because most registrar panels make the apex
the easy case and Google and Microsoft use the same pattern.

## White-label PDF

`GET /scan/<domain>/report.pdf?by=<name>`.

- `by` empty: the PDF says "Threat Watcher" in the title line.
- `by` set (MSP name, 1 to 60 printable Latin-1 characters): the PDF says "Prepared by
  <name>" and carries no Threat Watcher name anywhere, metadata included (`/Producer` and
  `/Creator` are the MSP name or absent).
- Counts and grade always; posture findings always (public DNS anyway); the lookalike table
  only when the session holds a verified claim for the domain.

The PDF comes from a small writer in `app/src/lib/pdf.js` (Helvetica and Helvetica-Bold, the
standard 14 fonts, WinAnsi, no compression), not a new dependency: thirty sessions share one
lockfile, and a dependency for a one-page document is not worth the merge cost. Feature #6
(scheduled reports) may replace it with a real library later. Characters outside Latin-1 print
as `?`.

## Abuse controls

The endpoint is public and every fresh scan sends a few hundred DNS queries and up to 20 page
fetches, so:

| Control                | Value                                                                                  |
| ---------------------- | -------------------------------------------------------------------------------------- |
| Per-IP scan requests   | 10 per hour (cache hits count too)                                                     |
| Per-IP fresh scans     | 3 per hour                                                                             |
| Global fresh scans     | 30 per hour                                                                            |
| Running at once        | 2; queue of 10; beyond that "busy, try later" (503)                                    |
| Per-IP claim and check | 10 claims and 30 checks per hour                                                       |
| Per-IP PDF             | 30 per hour                                                                            |
| Cache                  | one result per domain for 24 h (`free_scans`, TTL index); a failed scan for 10 minutes |
| Candidates             | at most 300 names to DNS, highest similarity first, combosquats included               |
| Page fetches           | at most 20, 4 at a time, through `fetchPage` (SSRF guard, pinned DNS, 256 KB cap)      |
| Whole scan             | 90-second deadline, then `failed`                                                      |
| Names refused          | IP literals, single labels, over 253 characters, bad labels, reserved TLDs             |
|                        | (`localhost`, `local`, `internal`, `intranet`, `lan`, `home`, `corp`, `private`,       |
|                        | `test`, `example`, `invalid`, `onion`, `arpa`, `localdomain`, `alt`), the `example.*`  |
|                        | second levels, more than 3 labels, a numeric TLD                                       |
| Name must be public    | the domain must resolve (A, AAAA, MX or NS) and none of its A/AAAA may be private      |

Limits are constants in `services/free-scan/limits.js` and in-memory, like `rate-limit.js`
(one process, spec 7.2). Per-IP keys use `req.ip`, so `TRUST_PROXY` must be set behind nginx.
The permutation step calls the local worker only; when it fails the scan uses combosquats and
does not fall back to dnstwister.report, so the public page never relays traffic to a third
party. Candidates under a reserved TLD are dropped before DNS.

## Pieces

- `app/src/models/freeScan.js`, `app/src/models/freeScanClaim.js` (new collections; registered
  in `models/index.js`).
- `app/src/services/free-scan/`: `domain.js` (normalise + refuse), `limits.js` (windows,
  queue), `scan.js` (the job), `claims.js` (TXT), `report.js` (PDF content).
- `app/src/lib/pdf.js`: the PDF writer.
- `app/src/routes/free-scan.js` mounted at `/scan` in `app.js`.
- `app/src/views/free-scan/{_frame,_end,index,result}.ejs`, Ops Center tokens, no sidebar.

## Shared files touched

- `app/src/app.js`: one `app.use("/scan", …)` line.
- `app/src/models/index.js`: two model lines.

## Not done here

- No link to `/scan` from the sign-in page or nav; the owner decides where to advertise it.
- No CAPTCHA; the limits above are the only gate. Add one if the page is abused.
- Counts are a one-off snapshot with no watch, events or email.
- Two requests for the same uncached domain in the same instant can both queue a scan; the
  second overwrites the first's row. Harmless (same result), so no lock.
- The scanned name is refused when it points at carrier-grade NAT (100.64.0.0/10) as well as
  private ranges. The shared `isPrivateIp` in `watch/http.js` (used by `fetchPage` for every
  lookalike page) does not cover 100.64.0.0/10; left alone here because the watch cycle owns
  that file. Worth adding there.
- The posture finding "set your selector on this page" points at the signed-in domain page,
  so the public page and the PDF drop that phrase.
