# OpenAuthority-Web

The website for [OpenAuthority](https://openauthority.dev): an experimental, least-privilege trust store for
certificate authorities. Every CA is limited to verified domains by mandatory name constraints, re-verified through
DNS (and RDAP for IP ranges), and recorded in an append-only RFC 6962 transparency log.

The API, the transparency log and the monitor live in
[CaramelFox-Networks/OpenAuthority](https://github.com/CaramelFox-Networks/OpenAuthority). This repository is only
the static site that presents them.

## What the site does

All calls go to the stable, documented API at `/api/v2` (OpenAPI document at `/api/v2/openapi.json`).

| Page | What it shows | API it uses (`/api/v2/…`) |
|---|---|---|
| Home | What OpenAuthority is, beside a live status panel: CAs, the latest release, the log and its checkpoint, the signing keys and the scheduled jobs | `transparency/tree-head`, `certificates`, `release/summary`, `public-key`, `health` |
| Enroll CA | Upload a CA; fingerprint and DNS TXT record computed in the browser; optional DNS check against two public resolvers; a full pre-check of every upload check, with fixes; re-enrollment of reissued certificates | `precheck`, `upload`, `validate-domain`, Cloudflare and Google DNS-over-HTTPS |
| Trust Store | Every active and probationary CA with badges, as a table or as cards (remembered per browser; `?view=` links one); filters for status, IP scope, DNSSEC and purpose, and sorting (`#certificates?status=&ip=&dnssec=&purpose=&sort=`) | `certificates`, `release/summary`, `evidence/<sha256>`, `audit-log?ca_id=` |
| CA | `#ca/<id>`: a page per CA with its checks, probation progress, DNSSEC, history, name constraints, identity, inclusion proof and domain feeds | `certificate/<id>`, `release/summary`, `evidence/<sha256>` |
| Transparency | A section menu; service status of the scheduled jobs; signed tree head; checkpoints with Rekor, RFC 3161, signed notes and consistency proofs; a consistency-proof tool; the tlog mirror; domain feeds; log entries filterable by CA and type (`#audit?ca=&type=`) | `health`, `transparency/*`, `public-key`, `audit-log`, `feeds/*` |
| Evidence | `#evidence/<sha256>`: a readable view of the DNS or RDAP evidence behind a check, retried queries included. The SHA-256 is checked in the browser, DNS answers and the DNSSEC chain are decoded from the recorded wire bytes (`js/dnswire.js`), and the raw JSON is one click away | `evidence/<sha256>` |
| Install | The current signed release; how strict the trust store is; the verify-and-install client for Linux, macOS and Windows, with its command following that choice; downloads in every format; how to verify a release by hand. `#export` still leads here | `export?format=…&ip_scope=…&dnssec=…&purpose=…` |
| Docs | Links to the protocol specification, policies, client, monitor and runbooks; the v2 API: OpenAPI, schemas, rate limits, examples (`#developers`, also `#docs`) | none |
| FAQ, About | How it works, badges, IP policy, trust purposes, re-enrollment, feeds; answers link as `#faq?q=<id>` | none |

The footer shows a service status dot from `health`, and the header has a light/dark/system theme switch
(remembered per browser; `js/theme-init.js` applies it before the page renders).

Badges are derived from the certificate API (`ip_scope`, `key`, `last_success_at`, `consecutive_failures`) and the
signed release (`dnssec`, excluded CAs). Each appears only when its data is present. The release is read from
`release/summary`, a light view of the signed release without PEMs or evidence (with `export?format=json` as a
fallback); per-domain DNSSEC detail comes from each CA's check evidence when a CA is not fully proven.

## How it's built

No framework and no build step: the files in this repository are served as they are.

```
index.html          page shell: header, home page, a CA's page, footer;
                    a modulepreload link for every module (a test checks the list)
404.html            served by Cloudflare Pages, with status 404, for any path without a file
                    (at any depth, so its URLs are absolute)
.well-known/        security.txt (RFC 9116); a test fails within 30 days of its Expires date
partials/*.html     the other tabs, fetched as partials/<name> on first visit (and prefetched
                    when idle); Cloudflare Pages serves them without the .html
js/main.js          entry point, loaded with <script type="module">
js/theme-init.js    classic script in <head> that applies the saved theme early
js/*.js             one module per area (router, events, certificates, transparency,
                    export, enroll, ca, badges, dnssec, log, api, util, ...)
styles.css          all styles; light and dark themes follow the system setting
assets/             icons and the social-sharing image
_headers            Cloudflare Pages response headers: security headers and caching
functions/api/      Pages Function that forwards /api/* to the API Worker (previews)
tests/              Playwright tests, a mock API and its fixtures
```

Routing is hash-based (`#certificates`, `#ca/42`, `#audit?ca=2&type=failures`). Everything the API returns is
escaped before it is rendered (`esc()` in `js/util.js`); keep it that way, since certificate fields come from
uploaded certificates.

## Running it locally

Requires Node.js 22.

```bash
npm install
npm start            # http://localhost:4173 with a mock API (tests/server.mjs)
```

The mock API follows the response shapes in the OpenAuthority source and serves the headers from `_headers`, so the
Content-Security-Policy is enforced locally too. Its data (`tests/fixtures.mjs`) covers every badge and includes
hostile strings to prove escaping. `tests/evidence/` holds evidence documents byte for byte (named by their
SHA-256), two of them saved from the live API.

To try the site against the live API instead, serve the repository with any static server that forwards `/api/*`
to `https://openauthority.dev`.

## Tests

```bash
npx playwright install chromium   # once
npm test
```

The suite (`tests/site.spec.mjs`, `tests/features.spec.mjs`, `tests/evidence.spec.mjs`, `tests/contract.spec.mjs`) checks every view at 320, 375 and 1280 px for errors, CSP violations and sideways
scrolling, and runs axe for WCAG 2 A/AA in light and dark mode. It also covers routing and the CA page, the Trust Store layouts and filters, the home status panel,
badges, log filters, retry after a failed load, live relative times, the Install controls and client command, the Enroll fingerprint and
DNS check, the no-JavaScript fallback, the 404 page and `security.txt`. GitHub Actions runs it on every pull request
(`.github/workflows/test.yml`). Actions are pinned to commit SHAs, and Dependabot (`.github/dependabot.yml`) proposes
updates to them and to the npm packages once a release has been public for two weeks.

### API contract

`tests/schemas/` holds the backend's published JSON Schemas. The mock API is validated against them in the normal
test run (`tests/contract.spec.mjs`), and `npm run contract` (`tests/contract-live.mjs`) validates the **live** API
against the schemas it publishes, checks the fields and headers the site relies on, and fails if the vendored
schemas are out of date. `.github/workflows/contract.yml` runs it daily. When it reports a stale schema, copy the new
one from `https://openauthority.dev/api/v2/schemas/` into `tests/schemas/` and update the mock to match.

## Deployment

The site is deployed on Cloudflare Pages straight from this repository; there is nothing to build. On
openauthority.dev, `/api/*` is routed to the API Worker. `_headers` sets:

- a Content-Security-Policy with no inline scripts or styles, connecting only to the site itself and the two
  DNS-over-HTTPS resolvers the Enroll page uses (so don't add inline `<script>`, `style=""` attributes or new
  third-party hosts without updating it);
- clickjacking protection, a Permissions-Policy and COOP;
- `Cache-Control: no-cache` on the page, scripts, styles and partials, so after a deploy every visitor gets
  matching versions (unchanged files still come back as a quick 304). The Cloudflare zone's **Browser Cache TTL**
  must be set to "Respect Existing Headers", or it overrides this with its own max-age.

## License

GNU Affero General Public License v3.0 or later. Copyright (C) 2026 CaramelFox Networks LLC.
