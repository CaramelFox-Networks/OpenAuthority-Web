# OpenAuthority-Web

The website for [OpenAuthority](https://openauthority.dev): an experimental, least-privilege trust store for
certificate authorities. Every CA is limited to verified domains by mandatory name constraints, re-verified through
DNS (and RDAP for IP ranges), and recorded in an append-only RFC 6962 transparency log.

The API, the transparency log and the monitor live in
[CaramelFox-Networks/OpenAuthority](https://github.com/CaramelFox-Networks/OpenAuthority). This repository is only
the static site that presents them.

## What the site does

| Page | What it shows | API it uses |
|---|---|---|
| Home | What OpenAuthority is; live log size, last checkpoint, CA count | `/api/transparency/tree-head`, `/api/certificates` |
| Enroll CA | Upload a CA; the SHA-512 fingerprint and DNS TXT record are computed in the browser; optional DNS check against two public resolvers | `/api/upload`, `/api/validate-domain`, Cloudflare and Google DNS-over-HTTPS |
| Trust Store | Every active and probationary CA with at-a-glance badges; a dialog per CA (`#ca/<id>`) | `/api/certificates`, `/api/certificate/<id>`, `/api/evidence/<sha256>`, `/api/audit?ca_id=` |
| Transparency | Signed tree head, checkpoints with Rekor and RFC 3161 anchors, log entries filterable by CA and type, integrity check | `/api/transparency/*`, `/api/audit`, `/api/audit/verify` |
| Export | The current signed release; choose how strict the export is; downloads in every format | `/api/export?format=…&ip_scope=…&dnssec=…&purpose=…` |
| FAQ, About | How it works, the badges, IP-address policy, trust purposes, documentation links | none |

Badges are derived from the certificate API (`ip_scope`, `key`, `last_success_at`, `consecutive_failures`) and the
signed release (`dnssec`, excluded CAs). Each appears only when its data is present.

## How it's built

No framework and no build step: the files in this repository are served as they are.

```
index.html          page shell: header, home page, footer, certificate dialog
partials/*.html     the other tabs, fetched on first visit (and prefetched when idle)
js/main.js          entry point, loaded with <script type="module">
js/*.js             one module per area (router, events, certificates, transparency,
                    export, enroll, dialog, badges, dnssec, log, api, util, ...)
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
hostile strings to prove escaping.

To try the site against the live API instead, serve the repository with any static server that forwards `/api/*`
to `https://openauthority.dev`.

## Tests

```bash
npx playwright install chromium   # once
npm test
```

The suite (`tests/site.spec.mjs`) checks every view at 320, 375 and 1280 px for errors, CSP violations and sideways
scrolling, and runs axe for WCAG 2 A/AA in light and dark mode. It also covers routing and the certificate dialog,
badges, log filters, retry after a failed load, live relative times, the export controls, the Enroll fingerprint and
DNS check, and the no-JavaScript fallback. GitHub Actions runs it on every pull request
(`.github/workflows/test.yml`).

## Deployment

The site is deployed on Cloudflare Pages straight from this repository; there is nothing to build. On
openauthority.dev, `/api/*` is routed to the API Worker. `_headers` sets:

- a Content-Security-Policy with no inline scripts or styles, connecting only to the site itself and the two
  DNS-over-HTTPS resolvers the Enroll page uses (so don't add inline `<script>`, `style=""` attributes or new
  third-party hosts without updating it);
- clickjacking protection, a Permissions-Policy and COOP;
- `Cache-Control: no-cache` on the page, scripts, styles and partials, so after a deploy every visitor gets
  matching versions (unchanged files still come back as a quick 304).

## License

GNU Affero General Public License v3.0 or later. Copyright (C) 2026 CaramelFox Networks LLC.
