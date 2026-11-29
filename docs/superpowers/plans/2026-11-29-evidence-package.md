# Evidence package — plan (2026-11-29)

Spec: `docs/superpowers/specs/2026-11-29-evidence-package-design.md`. TDD: each task writes its
test first, sees it fail, then the code. No live network in tests: local HTTP(S) servers on
127.0.0.1, stub resolvers, a stub TSA, and TSA fixtures generated offline with OpenSSL.

1. **DER + RFC 3161** (`der.js`, `tsa.js`, `tests/evidence-tsa.test.js`,
   `scripts/make-tsa-fixture.sh`, `tests/fixtures/tsa/`). Request encodes the hash and nonce
   (`openssl ts -query -in` reads it); a fixture response from an OpenSSL TSA parses, verifies,
   and fails on a changed hash, nonce or signature; a rejection status is reported.
   `requestTimestamp` posts `application/timestamp-query` through an injected fetch.
2. **Zip** (`zip.js`, `tests/evidence-zip.test.js`). Round trip through a test reader, UTF-8
   names, empty files, `unzip -t` when present.
3. **WARC** (`warc.js`, `tests/evidence-warc.test.js`). Record layout, Content-Length,
   block and payload digests, request/response pairing.
4. **Capture** (`capture.js`, `tests/evidence-capture.test.js`). Raw bytes as the server sent
   them (chunked kept), request head as sent, redirects with the guard on each hop, private
   redirect refused, size caps, HTTPS chain recorded with a self-signed certificate made by
   OpenSSL at test time (skipped without OpenSSL).
5. **Records** (`dns-snapshot.js`, `rdap-raw.js`, `inert.js`, `custody.js`,
   `tests/evidence-records.test.js`). DNS per type with errors kept, raw RDAP with size cap,
   inert HTML strips scripts, handlers, frames, meta refresh and remote URLs; custody chain
   verifies and breaks when a line changes.
6. **Summary + builder** (`summary.js`, `package.js`, `models/evidencePackage.js`,
   `tests/evidence-package.test.js`). Builder stores files, manifest over them, token over the
   manifest, custody entries in order; TSA failure still seals; zip on download includes the
   download entry; manifest lines match the stored bytes.
7. **Routes + view** (`routes/evidence.js`, `views/evidence.ejs`, link in `domain.ejs`,
   `tests/evidence-routes.test.js`). Owner-only (404 for others), verified-only build, in-flight
   limits, download headers (`application/zip`, attachment name), stale builds shown failed,
   deletion with domain and account.
8. **Gates**: lint, typecheck, test, audit (0 high/critical). Commit with explicit paths.
