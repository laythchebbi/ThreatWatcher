# Evidence package — design (2026-11-29)

Feature #10 of `2026-11-29-feature-research.md`. Each incident (a sighting: one lookalike of one
protected domain) can be turned into a zip that a registrar abuse desk, ICANN Compliance, a
UDRP/CDRP panel or the police can read and check without Threat Watcher.

## What the user does

On a domain page each lookalike row gets an **Evidence** link. It opens
`/domains/:id/sightings/:sid/evidence`, which lists that sighting's packages and has a
**Capture evidence now** button. The capture runs in the background (a few seconds to about a
minute); the page refreshes itself while a package is building. A ready package has a
**Download .zip** link. Every download is written to the package's custody log first.

## What is in the zip

```
evidence-<lookalike>-<YYYYMMDDTHHMMSSZ>/
  summary.en.txt               what was seen, when, how to verify it, limits (English)
  summary.fr.txt               the same in French (Quebec spelling)
  capture/page.warc            WARC/1.1: warcinfo, then request + response for every hop
  capture/page-view.html       the captured HTML made inert (no scripts, frames, remote loads)
  capture/page-text.txt        title and visible text of the final page
  records/dns.json             A, AAAA, CNAME, MX, NS, TXT, CAA, SOA at capture time
  records/rdap.json            the raw RDAP answer (rdap.org bootstrap, final URL kept)
  records/certificates.json    the TLS chain seen during the capture + the CT record we hold
  records/sighting.json        Threat Watcher's history: first seen, signals, severity, events
  manifest-sha256.txt          sha256sum format, covers every file above
  timestamps/<tsa>.tsr         RFC 3161 reply (TimeStampResp) over manifest-sha256.txt, one per TSA
  timestamps/<tsa>-certs.pem   the certificates the token carries
  custody-log.txt              hash-chained log: request, every artifact, seal, timestamps, downloads
```

`sha256sum -c manifest-sha256.txt` checks every evidence file; `openssl ts -verify -data
manifest-sha256.txt -in timestamps/<tsa>.tsr -CAfile <TSA root>` proves the manifest existed at the
token's time. The custody log is outside the manifest because it grows on every download; each
line carries the SHA-256 of the line before, and the seal line quotes the manifest hash and the
TSA time, so a changed or removed line breaks the chain.

Evidence files are stored once at capture (MongoDB, collection `evidencepackages`) and never
rebuilt. A download re-zips the same bytes with the current custody log, so the manifest and
token stay valid for every copy.

## Decisions

1. **No headless browser, no screenshot.** Rendering a hostile phishing page in Chromium on the
   server runs attacker JavaScript in a large engine, and every sub-request the page makes would
   leave the SSRF guard (the guard pins one connection; a browser opens dozens, to any host, with
   its own resolver). It would also add about 170 MB and a sandbox to the deployment. Instead the
   package carries the WARC (any WARC viewer such as ReplayWeb.page replays it offline),
   `page-view.html` (the same HTML with scripts, frames, forms and remote loads removed, plus a
   CSP meta tag of `default-src 'none'`), and the page text. A screenshot can come later from an
   isolated renderer worker, or the analyst attaches their own; the summary says none is included.
2. **The capture reuses the SSRF guard, not `fetchPage`.** `fetchPage` decodes bodies and keeps
   three headers, which is right for scoring but useless for a WARC. `capture.js` calls the same
   `guardHost` (now exported from `http.js`) on every hop, pins the socket to the vetted address
   with a `lookup` override, checks `socket.remoteAddress` against it, and records the raw bytes
   read from the socket (so chunked framing and headers are as sent). It uses Node `http`/`https`
   with `Accept-Encoding: identity`, `Connection: close`, at most 5 redirects, 2 MB per response
   and 6 MB per capture. Certificate errors do not stop a capture (phishing sites often have bad
   certificates); the chain is recorded either way.
3. **TSA.** Checked 2026-11-29 on the operators' pages: FreeTSA (`https://freetsa.org/tsr`) states
   it is free, allows commercial use, needs no account and asks for at most one request per second
   per IP. DigiCert's page (last modified 2026-09-19) gives `http://timestamp.digicert.com` but
   states no terms, so it stays unverified. Sectigo (`http://timestamp.sectigo.com`) asks for 15 s
   between scripted requests and states no price. None of them is an eIDAS qualified TSA.
   `EVIDENCE_TSA_URLS` (comma list) defaults to FreeTSA only; adding DigiCert gives a second,
   independent token whose root is in the common trust stores. FreeTSA's root is its own CA, so
   the summary names where to get it. Requests are spaced 1.1 s per TSA URL. An empty list skips
   timestamping and the summary says so.
4. **RFC 3161 without a new dependency.** `der.js` is a small DER reader and writer; `tsa.js`
   builds the `TimeStampReq` (SHA-256, 64-bit nonce, certReq true), parses the response, checks
   status, message imprint and nonce, then verifies the CMS signature with Node `crypto` against
   the embedded certificate (messageDigest attribute, signedAttrs re-encoded as a SET, signer
   certificate with the timeStamping EKU). Whether the chain reaches a root in Node's Mozilla
   store is recorded, not required. Not checked in-app: the ESS signing-certificate attribute and
   revocation; `openssl ts -verify` does the first.
   The `.tsr` file is the whole TimeStampResp, not the bare token: `openssl ts -verify -in` and
   `openssl ts -reply -in` read the reply (the end-to-end test caught this).
5. **Zip without a new dependency.** `zip.js` writes a standard zip (deflate via `zlib`, CRC via
   `zlib.crc32`, UTF-8 names, DOS time in UTC plus the extended-timestamp field). Tests read it
   back with an independent reader and with `unzip -t` when present.
6. **Limits.** Verified accounts only; one build in flight per sighting and two per user;
   builds older than 10 minutes still marked building are shown as failed. Packages are deleted
   with their domain and with the account.
7. **Summary text** is plain and factual, dated in UTC, and ends with "This package records what
   was observed. It is not legal advice." It names the case number, the protected domain and who
   requested the capture.

## Out of scope

Screenshots; sub-resources (images, CSS, scripts) of the page; a second vantage point to beat
cloaking; uploading analyst files into a package; mapping to UDRP elements (feature #24 builds on
this package).

## Files

New: `app/src/services/evidence/{der,tsa,warc,capture,dns-snapshot,rdap-raw,custody,zip,inert,summary,package}.js`,
`app/src/models/evidencePackage.js`, `app/src/routes/evidence.js`, `app/src/views/evidence.ejs`,
tests under `app/tests/evidence-*.test.js` (`evidence-e2e.test.js` runs `sha256sum -c` and
`openssl ts -verify` on an unzipped package; it skips without OpenSSL), `app/tests/helpers/unzip.js`, `app/scripts/make-tsa-fixture.sh` and fixtures in
`app/tests/fixtures/tsa/`.

Shared files touched (one or two lines each): `app/src/app.js` (mount), `app/src/config.js`
(`EVIDENCE_TSA_URLS`), `app/.env.example`, `app/src/services/watch/http.js` (export `guardHost`,
`USER_AGENT`), `app/src/views/domain.ejs` (Evidence link), `app/src/routes/domains.js` (delete
packages with the domain), `app/src/services/account.js` (delete packages with the account).
