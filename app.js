/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

// DOM helpers
const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];

// Policy constants, mirroring src/config/constants.ts in the API
const PROBATION_DAYS = 7;
const PROBATION_CHECKS = 28;
const MAX_CONSECUTIVE_FAILURES = 3;
const MAX_CERT_BYTES = 64 * 1024;

// ============================================
// SAFE RENDERING HELPERS
// ============================================

// Escape any value before it is interpolated into an HTML string.
// Everything that comes from the API (including data taken from uploaded
// certificates) must go through this.
const HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => HTML_ESCAPES[c]);

// Reduce a value to characters that are safe inside a class name.
const cssToken = v => String(v ?? '').toLowerCase().replace(/[^a-z0-9-]/g, '');

// Only allow http(s) links; anything else (javascript:, data:, ...) becomes '#'.
function safeUrl(u) {
  try {
    const url = new URL(u, window.location.href);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : '#';
  } catch {
    return '#';
  }
}

const fmtDate = d => esc(new Date(d).toLocaleDateString());
const fmtDateTime = d => esc(new Date(d).toLocaleString());
const num = v => Number(v) || 0;
const fmtNum = v => esc(num(v).toLocaleString());
const shortHash = (h, n = 12) => esc(String(h ?? '').substring(0, n)) + (String(h ?? '').length > n ? '…' : '');

function relTime(d) {
  const t = new Date(d).getTime();
  if (!Number.isFinite(t)) return '';
  const s = Math.round((Date.now() - t) / 1000);
  const future = s < 0;
  const a = Math.abs(s);
  let text;
  if (a < 60) return future ? 'in under a minute' : 'just now';
  if (a < 3600) text = `${Math.round(a / 60)} min`;
  else if (a < 86400) text = `${Math.round(a / 3600)} h`;
  else { const days = Math.round(a / 86400); text = `${days} day${days === 1 ? '' : 's'}`; }
  return future ? `in ${text}` : `${text} ago`;
}

const timeHtml = d => `<time datetime="${esc(d)}" title="${fmtDateTime(d)}">${esc(relTime(d))}</time>`;

const spinnerHtml = text => `<div class="loading"><div class="spinner"></div>${esc(text)}</div>`;
const errorHtml = text => `<div class="message message-error"><svg class="icon" aria-hidden="true"><use href="#i-x"/></svg><span>${esc(text)}</span></div>`;
const passFailHtml = ok => ok
  ? '<span class="result result-pass">✓ Passed</span>'
  : '<span class="result result-fail">✗ Failed</span>';

// A failure message with a "Try again" button; the click handler maps `key` to its loader
const failHtml = (text, key) =>
  `<div class="empty-state"><p>${esc(text)}</p>${key ? `<button type="button" class="btn btn-secondary btn-sm" data-retry="${esc(key)}">Try again</button>` : ''}</div>`;

const copyBtnHtml = (value, label) =>
  `<button type="button" class="copy-btn" data-copy="${esc(value)}" aria-label="Copy ${esc(label)}">Copy</button>`;

function constraintTagsHtml(c) {
  return (c.name_constraints_dns || []).map(d => `<span class="constraint-tag">DNS: ${esc(d)}</span>`).join('') +
    (c.name_constraints_ip || []).map(ip => `<span class="constraint-tag">IP: ${esc(ip)}</span>`).join('') +
    // Permitted rfc822Name constraints; each falls under a permitted DNS name, so DNS verification covers it
    (c.name_constraints_email || []).map(e => `<span class="constraint-tag" title="Email (rfc822Name) constraint, covered by the DNS verification of its domain">Email: ${esc(e)}</span>`).join('');
}

// ============================================
// LOG ENTRIES
// ============================================

const EVENT_TYPES = {
  dns: { label: 'DNS check', check: true },
  whois: { label: 'RDAP check', check: true },
  certificate_added: { label: 'Enrolled', tone: 'good' },
  certificate_promoted: { label: 'Promoted to active', tone: 'good' },
  certificate_reinstated: { label: 'Reinstated', tone: 'good' },
  certificate_revoked: { label: 'Revoked', tone: 'bad' },
  certificate_expired: { label: 'Expired', tone: 'bad' },
  constraints_reevaluated: { label: 'Constraints re-evaluated', tone: 'neutral' },
  external_anchor: { label: 'External anchor', tone: 'neutral' }
};

const eventInfo = type => EVENT_TYPES[type] || { label: String(type ?? 'Event').replace(/_/g, ' '), tone: 'neutral' };

// Check entries reference their raw DNS/RDAP evidence as "[evidence sha256:<hash>]"
const EVIDENCE_REF = /\s*\[evidence sha256:([0-9a-f]{64})\]/;
const evidenceHash = details => EVIDENCE_REF.exec(String(details ?? ''))?.[1] || null;
const stripEvidence = details => String(details ?? '').replace(EVIDENCE_REF, '').trim();

// Event column: checks are plain text, lifecycle events get a coloured badge
function eventLabelHtml(l) {
  const info = eventInfo(l.check_type);
  if (info.check) return esc(info.label);
  return `<span class="event-badge tone-${cssToken(info.tone)}">${esc(info.label)}</span>`;
}

// Result column: only checks pass or fail
function eventResultHtml(l) {
  return eventInfo(l.check_type).check ? passFailHtml(l.success) : '<span class="c-tertiary">—</span>';
}

function entryNoteHtml(l) {
  // Successful checks only say "Verified"; failures and lifecycle events explain themselves
  const info = eventInfo(l.check_type);
  if (info.check && l.success) return '';
  const note = stripEvidence(l.details);
  return note ? `<div class="cell-note">${esc(note)}</div>` : '';
}

// Lifecycle events target the CA's subject DN, which the CA column / dialog title already show
function entryTargetHtml(l) {
  const info = eventInfo(l.check_type);
  const target = String(l.target ?? '');
  const showTarget = info.check || !/\bCN=|\bO=/.test(target);
  return (showTarget ? `<span class="mono-sm">${esc(target)}</span>` : '') + entryNoteHtml(l);
}

function entryLinksHtml(l) {
  const links = [];
  const ev = evidenceHash(l.details);
  if (ev) links.push(`<a href="/api/evidence/${ev}" target="_blank" rel="noopener" title="Raw DNS/RDAP response, SHA-256 ${ev}">Evidence</a>`);
  if (l.id !== undefined && l.id !== null) {
    const pos = l.tree_position !== undefined && l.tree_position !== null ? `#${num(l.tree_position)}` : 'Proof';
    links.push(`<a href="/api/transparency/proof/${num(l.id)}" target="_blank" rel="noopener" title="Inclusion proof for this log entry">${pos}</a>`);
  }
  return links.length ? `<span class="entry-links">${links.join('')}</span>` : '—';
}

// ============================================
// DNSSEC
// ============================================
// The API records DNSSEC at check time in each DNS check's evidence
// (dnssec.status: proven | unsigned | unsupported | invalid), and since release
// format 3 the signed trust store release states each included CA's status:
//   dnssec: { status: proven | partial | none, domains: [{ domain, status }] }
// taken from the latest *successful* check of each domain ("not recorded" for
// evidence from before check-time validation).
//
// The release is the source of truth for the CAs it includes. CAs outside it
// (probationary ones, or any CA while the release predates format 3) are worked
// out from the evidence with the same rule. Evidence is immutable, so it is
// cached by hash.

const evidenceCache = new Map(); // sha256 -> Promise<object|null>
const caDnssecCache = new Map(); // CA id -> Promise<summary>
let releaseInfoPromise = null;  // Promise<{ releaseId, map: Map<caId, dnssec> }>

function fetchEvidence(hash) {
  if (!evidenceCache.has(hash)) {
    const p = fetch(`/api/evidence/${hash}`)
      .then(r => (r.ok ? r.json() : null))
      .catch(() => null);
    evidenceCache.set(hash, p);
  }
  return evidenceCache.get(hash);
}

function releaseInfo() {
  if (!releaseInfoPromise) {
    releaseInfoPromise = fetch('/api/export?format=json')
      .then(r => (r.ok ? r.json() : null))
      .then(d => {
        const map = new Map();       // CA id -> dnssec, since release format 3
        const included = new Set();  // CA ids in the release
        const excluded = new Map();  // CA id -> reason an active CA was left out
        for (const c of d?.manifest?.certificates || []) {
          included.add(String(c.ca_id));
          if (c?.dnssec?.status) map.set(String(c.ca_id), c.dnssec);
        }
        for (const x of d?._meta?.excluded || d?.release?.excluded || []) {
          excluded.set(String(x.ca_id), x.reason || '');
        }
        return {
          loaded: !!d?.manifest,
          releaseId: d?.release?.id ?? d?.manifest?.release_id ?? null,
          releaseFormat: num(d?.manifest?.release_format),
          certs: d?.manifest?.certificates || [],
          map, included, excluded
        };
      })
      .catch(() => ({ loaded: false, releaseId: null, releaseFormat: 0, certs: [], map: new Map(), included: new Set(), excluded: new Map() }));
  }
  return releaseInfoPromise;
}

const DNSSEC_STATES = {
  proven: { label: 'Signed answer validated to the root', tone: 'good' },
  unsigned: { label: 'Zone not signed: resolver agreement only', tone: 'neutral' },
  unsupported: { label: 'Signed with an algorithm that can’t be checked here', tone: 'neutral' },
  invalid: { label: 'Signatures did not validate', tone: 'bad' },
  'not recorded': { label: 'Checked before DNSSEC was validated at check time', tone: 'neutral' }
};
const dnssecState = status => DNSSEC_STATES[status] || { label: String(status), tone: 'neutral' };

const overallDnssec = domains => {
  const proven = domains.filter(d => d.status === 'proven').length;
  return proven && proven === domains.length ? 'proven' : proven ? 'partial' : 'none';
};

// Same rule as the release: the latest successful DNS check of each domain
async function dnssecFromLog(entries) {
  const latest = new Map();
  for (const l of entries) { // newest first
    if (l.check_type === 'dns' && l.success && !latest.has(l.target)) latest.set(l.target, l);
  }
  const domains = await Promise.all([...latest.values()].map(async l => {
    const hash = evidenceHash(l.details);
    const ev = hash ? await fetchEvidence(hash) : null;
    return {
      domain: l.target,
      status: typeof ev?.dnssec?.status === 'string' ? ev.dnssec.status : 'not recorded',
      detail: ev?.dnssec?.detail || '',
      checkedAt: l.checked_at,
      evidence: hash
    };
  }));
  domains.sort((a, b) => (a.domain < b.domain ? -1 : 1));
  return domains;
}

function summarize(domains, source, release) {
  return {
    status: release?.status || overallDnssec(domains),
    domains,
    proven: domains.filter(d => d.status === 'proven').length,
    total: domains.length,
    source
  };
}

// DNSSEC status of a CA. `logs` (newest first) can be passed when already loaded.
function caDnssec(caId, logs) {
  const key = String(num(caId));
  if (!logs && caDnssecCache.has(key)) return caDnssecCache.get(key);
  const p = (async () => {
    const { releaseId, map } = await releaseInfo();
    const fromRelease = map.get(key);
    if (fromRelease && !logs) {
      const domains = (fromRelease.domains || []).map(d => ({ domain: d.domain, status: d.status }));
      return { ...summarize(domains, 'release', fromRelease), releaseId };
    }
    let entries = logs;
    if (!entries) {
      const res = await fetch(`/api/audit?ca_id=${num(caId)}&limit=50`);
      if (!res.ok) throw new Error(`Request failed (${res.status})`);
      entries = (await res.json()).logs || [];
    }
    let domains = await dnssecFromLog(entries);
    // No successful checks in the loaded history: fall back to the release's own list
    if (fromRelease && !domains.length) {
      domains = (fromRelease.domains || []).map(d => ({ domain: d.domain, status: d.status }));
    }
    // In the dialog: per-domain detail from the evidence, overall status from the signed release when it has one
    return fromRelease
      ? { ...summarize(domains, 'release', fromRelease), releaseId }
      : summarize(domains, 'evidence');
  })();
  if (!logs) {
    caDnssecCache.set(key, p);
    p.catch(() => caDnssecCache.delete(key));
  }
  return p;
}

// ============================================
// CA BADGES
// ============================================
// Tones: good (a positive property), neutral (worth knowing), warn (needs
// attention), bad (a problem). Each badge appears only when its data is
// present, so older API responses simply show fewer badges.

const EXPIRY_WARNING_DAYS = 90;
const STALE_HOURS = 48;          // VERIFICATION_STALENESS_HOURS in the API
const DAY_MS = 86400000;

function badgeHtml(tone, label, title, icon) {
  return `<span class="ca-badge tone-${cssToken(tone)}" title="${esc(title)}">${icon ? `<svg class="icon-sm" aria-hidden="true"><use href="#${icon}"/></svg>` : ''}${esc(label)}</span>`;
}

function dnssecBadgeHtml(s) {
  if (!s || !s.total) return '';
  const from = s.source === 'release' ? 'the signed trust store release' : 'the check evidence';
  if (s.status === 'proven') {
    return badgeHtml('good', 'DNSSEC', `Every domain's latest successful DNS check was a DNSSEC-signed answer validated to the root (from ${from})`, 'i-shield-check');
  }
  if (s.status === 'partial') {
    return badgeHtml('neutral', `DNSSEC · ${s.proven}/${s.total}`, `${s.proven} of ${s.total} domains had a DNSSEC-validated answer at their latest successful check (from ${from})`, 'i-shield-check');
  }
  // Only claim "no DNSSEC" when every domain's evidence actually recorded an unsigned zone
  if (s.domains.every(d => d.status === 'unsigned' || d.status === 'unsupported')) {
    return badgeHtml('neutral', 'No DNSSEC', 'No domain is DNSSEC-signed, so checks rely on two independent resolvers agreeing');
  }
  return '';
}

const keyLabel = k => !k ? '' : k.type === 'EC' ? `EC ${k.curve || ''}`.trim()
  : k.bits ? `${k.type} ${k.bits}` : k.type;
const sigHash = k => (/(md5|sha1|sha-?1|sha256|sha384|sha512)/i.exec(k?.signature_algorithm || '')?.[1] || '').toUpperCase().replace('SHA', 'SHA-').replace('SHA--', 'SHA-');

function weakKeyReason(k) {
  if (!k) return '';
  const reasons = [];
  if ((k.type === 'RSA' || k.type === 'RSA-PSS') && k.bits && k.bits < 2048) reasons.push(`a ${k.bits}-bit RSA key (under 2048 bits)`);
  if (/md5|sha1/i.test(k.signature_algorithm || '')) reasons.push(`a ${k.signature_algorithm} signature`);
  return reasons.join(' and ');
}

// Active CA with no successful check for STALE_HOURS (needs last_success_at from the API)
function isStale(c) {
  if (!('last_success_at' in c) || c.status !== 'active') return false;
  const last = c.last_success_at ? new Date(c.last_success_at).getTime() : NaN;
  return !Number.isFinite(last) || Date.now() - last > STALE_HOURS * 3600e3;
}

// Badges that come straight from the certificate API (shown immediately)
function healthBadges(c) {
  const out = [];
  const now = Date.now();

  if (c.ip_scope === 'unconstrained') {
    out.push(badgeHtml('warn', 'IP: any', 'This CA lists no IP ranges and doesn’t exclude IP addresses, so it can sign for any IP address. See the FAQ for why this is accepted.'));
  } else if (c.ip_scope === 'permitted') {
    out.push(badgeHtml('good', 'IP: RDAP-verified', 'This CA may issue only for its listed IP ranges, each verified through RDAP'));
  }

  const failures = num(c.consecutive_failures);
  if (c.consecutive_failures !== undefined && failures > 0) {
    out.push(badgeHtml('bad', `Failing checks ${failures}/${MAX_CONSECUTIVE_FAILURES}`,
      `The last ${failures} check${failures === 1 ? '' : 's'} failed. The CA is revoked after ${MAX_CONSECUTIVE_FAILURES} consecutive failures.`));
  }

  if (isStale(c)) {
    out.push(badgeHtml('warn', 'Stale', c.last_success_at
      ? `No successful check for over ${STALE_HOURS} hours (last ${new Date(c.last_success_at).toLocaleString()}), so it drops out of new trust store releases`
      : 'No successful check on record, so it isn’t included in trust store releases'));
  }

  const expires = new Date(c.not_after).getTime();
  if (Number.isFinite(expires)) {
    const days = Math.ceil((expires - now) / DAY_MS);
    if (days <= 0) out.push(badgeHtml('bad', 'Expired', `The certificate expired on ${new Date(c.not_after).toLocaleDateString()}`));
    else if (days <= EXPIRY_WARNING_DAYS) out.push(badgeHtml('warn', 'Expires soon', `The certificate expires in ${days} day${days === 1 ? '' : 's'} (${new Date(c.not_after).toLocaleDateString()})`));
  }

  const weak = weakKeyReason(c.key);
  if (weak) out.push(badgeHtml('bad', 'Weak key', `This CA uses ${weak}`));

  return out;
}

// Badges that need the trust store release (filled in when it has loaded)
function releaseBadges(c, s, release) {
  const out = [dnssecBadgeHtml(s)];
  const id = String(num(c.id));
  if (c.status === 'active' && release?.loaded && !release.included.has(id) && !isStale(c)) {
    const reason = release.excluded.get(id);
    out.push(badgeHtml('warn', 'Not in release', reason
      ? `Left out of trust store release${release.releaseId ? ` #${release.releaseId}` : ''}: ${reason}`
      : `Not in the current trust store release${release.releaseId ? ` (#${release.releaseId})` : ''}. Releases are rebuilt after each checkpoint.`));
  }
  return out.filter(Boolean);
}

function dnssecSectionHtml(s) {
  if (!s.total) return '<p class="text-sm c-secondary">This CA has no successful DNS checks yet.</p>';
  const pending = s.domains.filter(d => d.status === 'not recorded').length;
  const intro = s.status !== 'proven' && pending === s.total - s.proven && pending
    ? `<p class="dnssec-summary">${s.proven ? `${s.proven} of ${s.total} domains are DNSSEC-validated. ` : ''}${pending === 1 && s.total === 1 ? 'Its latest successful check' : `The latest successful check of ${pending === s.total ? 'each domain' : `the other ${pending}`}`} ran before DNSSEC was validated at check time, so no DNSSEC status is recorded yet. The next check will record one.</p>`
    : s.status === 'proven'
    ? `<p class="dnssec-summary ok">✓ ${s.total === 1 ? 'Its domain is' : `All ${s.total} domains are`} DNSSEC-signed, and the latest successful check validated each signed answer to the root. These checks are provable, not just reported.</p>`
    : `<p class="dnssec-summary">${s.proven ? `${s.proven} of ${s.total} domains are DNSSEC-validated.` : 'No domain had a DNSSEC-validated answer at its latest successful check.'} Checks on unsigned zones rely on two independent resolvers agreeing; signing the zone makes them provable.</p>`;
  const source = s.source === 'release'
    ? `<p class="kv-note mb-05">Overall status as stated in the signed trust store release${s.releaseId ? ` #${esc(s.releaseId)}` : ''}; the monitor checks it against the evidence.</p>`
    : '<p class="kv-note mb-05">No signed release states this CA’s DNSSEC status yet, so this is read from the check evidence.</p>';
  const rows = s.domains.map(d => {
    const st = dnssecState(d.status);
    const meta = [
      d.detail ? esc(d.detail) : '',
      d.checkedAt ? `checked ${timeHtml(d.checkedAt)}` : '',
      d.evidence ? `<a href="/api/evidence/${d.evidence}" target="_blank" rel="noopener">Evidence</a>` : ''
    ].filter(Boolean).join(' · ');
    return `<div class="dnssec-row">
      <div class="dnssec-row-main"><code>${esc(d.domain)}</code><span class="event-badge tone-${cssToken(st.tone)}">${esc(st.label)}</span></div>
      ${meta ? `<div class="kv-note">${meta}</div>` : ''}
    </div>`;
  }).join('');
  return `${intro}${source}<div class="dnssec-list">${rows}</div>`;
}

// ============================================
// REQUESTS
// ============================================

// One in-flight request per key: starting a new one aborts the previous,
// so a slow, stale response can never overwrite a newer one.
const controllers = {};

function abortRequest(key) {
  controllers[key]?.abort();
  delete controllers[key];
}

const isAbort = e => e?.name === 'AbortError';

function startRequest(key) {
  controllers[key]?.abort();
  const ctrl = new AbortController();
  controllers[key] = ctrl;
  return ctrl;
}

function finishRequest(key, ctrl) {
  if (ctrl.signal.aborted) throw new DOMException('Aborted', 'AbortError');
  if (controllers[key] === ctrl) delete controllers[key];
}

async function fetchJSON(key, url, { allowErrorStatus = false } = {}) {
  const ctrl = startRequest(key);
  const res = await fetch(url, { signal: ctrl.signal });
  let data = null;
  try { data = await res.json(); } catch (e) { if (isAbort(e)) throw e; }
  finishRequest(key, ctrl);

  if (!res.ok && !(allowErrorStatus && data)) {
    const err = new Error(data?.error || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  if (!data) throw new Error('Invalid response from server');
  return data;
}

// While a list refreshes, keep the current rows on screen (dimmed) instead
// of collapsing them to a spinner. The spinner is only used on first load.
function setBusy(el, busy, loadingText = 'Loading...') {
  if (busy) {
    el.setAttribute('aria-busy', 'true');
    if (el.dataset.rendered) el.classList.add('is-busy');
    else el.innerHTML = spinnerHtml(loadingText);
  } else {
    el.removeAttribute('aria-busy');
    el.classList.remove('is-busy');
    el.dataset.rendered = '1';
  }
}

const whenIdle = cb => (window.requestIdleCallback || (f => setTimeout(f, 1200)))(cb);

// ============================================
// STATE
// ============================================

let certPage = 1, certTotalPages = 1, certSearch = '';
let auditPage = 1, auditTotalPages = 1;
let checkpointPage = 1;
const loadedPartials = new Set(['home']);

// Tab titles for SEO/UX
const tabTitles = {
  home: 'OpenAuthority',
  upload: 'Enroll CA | OpenAuthority',
  certificates: 'Trust Store | OpenAuthority',
  audit: 'Transparency | OpenAuthority',
  export: 'Export | OpenAuthority',
  faq: 'FAQ | OpenAuthority',
  about: 'About | OpenAuthority'
};

// Valid tabs for routing
const validTabs = ['home', 'upload', 'certificates', 'audit', 'export', 'faq', 'about'];

// Platform detection
function detectPlatform() {
  const ua = navigator.userAgent.toLowerCase();
  if (/iphone|ipad|ipod/.test(ua)) return 'ios';
  if (/macintosh|mac os x/.test(ua) && 'ontouchend' in document) return 'ios';
  if (/macintosh|mac os x/.test(ua)) return 'macos';
  if (/android/.test(ua)) return 'android';
  if (/windows/.test(ua)) return 'windows';
  if (/linux/.test(ua)) return 'linux';
  return 'unknown';
}

function highlightRecommendedDownload() {
  $$('.download-card').forEach(c => {
    c.classList.remove('recommended');
    c.querySelector('.badge')?.remove();
  });

  const platform = detectPlatform();
  let id, name;

  switch (platform) {
    case 'ios':
    case 'macos':
      id = 'dl-mobileconfig';
      name = 'your device';
      break;
    case 'android':
      id = 'dl-zip';
      name = 'Android';
      break;
    case 'windows':
      id = 'dl-zip';
      name = 'Windows';
      break;
    case 'linux':
      id = 'dl-p11kit';
      name = 'Linux';
      break;
    default:
      return;
  }

  const card = $('#' + id);
  if (card) {
    card.classList.add('recommended');
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = 'Recommended';
    card.insertBefore(badge, card.firstChild);
  }

  const txt = $('#recommendedText');
  if (txt) txt.textContent = `We detected ${name}. The recommended format is highlighted.`;
}

// ============================================
// PARTIALS (lazy-loaded, prefetched in the background)
// ============================================

const partialCache = new Map();   // name -> Promise<string>
const partialLoads = new Map();   // name -> Promise<boolean> (in-progress inserts)

function fetchPartial(name) {
  if (!partialCache.has(name)) {
    const p = fetch(`partials/${name}.html`).then(res => {
      if (!res.ok) throw new Error('Failed to load');
      return res.text();
    });
    // Let a failed fetch be retried later
    p.catch(() => partialCache.delete(name));
    partialCache.set(name, p);
  }
  return partialCache.get(name);
}

function prefetchPartial(name) {
  if (validTabs.includes(name) && !loadedPartials.has(name)) {
    fetchPartial(name).catch(() => {});
  }
}

function prefetchAllPartials() {
  validTabs.forEach(prefetchPartial);
}

function loadPartial(name) {
  if (loadedPartials.has(name)) return Promise.resolve(true);
  if (partialLoads.has(name)) return partialLoads.get(name);

  const container = $('#' + name);
  if (!container) return Promise.resolve(false);

  container.innerHTML = spinnerHtml('Loading...');

  const load = fetchPartial(name)
    .then(html => {
      container.innerHTML = html;
      loadedPartials.add(name);
      initPartial(name);
      return true;
    })
    .catch(() => {
      container.innerHTML = failHtml('Failed to load this page.', `partial:${name}`);
      return false;
    })
    .finally(() => partialLoads.delete(name));

  partialLoads.set(name, load);
  return load;
}

// Initialize partial-specific functionality
function initPartial(name) {
  switch (name) {
    case 'upload':
      initUpload();
      break;
    case 'certificates':
      if ($('#certSearch')) $('#certSearch').value = certSearch;
      loadCertificates();
      break;
    case 'audit':
      initLogFilters();
      loadTreeHead();
      loadCheckpoints();
      loadAuditLog();
      break;
    case 'export':
      highlightRecommendedDownload();
      loadReleaseInfo();
      initExportFilter();
      break;
  }
}

// ============================================
// ROUTING (Hash-based)
// ============================================
// #<tab> shows a tab; #ca/<id> shows the Trust Store with that CA's details open.

// A tab may carry parameters after "?", e.g. #audit?ca=2&type=failures
function parseHash() {
  const raw = window.location.hash.slice(1);
  const [hash, query = ''] = raw.split('?');
  const ca = /^ca\/(\d+)$/.exec(hash);
  if (ca) return { tab: 'certificates', caId: ca[1], params: new URLSearchParams() };
  return { tab: validTabs.includes(hash) ? hash : 'home', caId: null, params: new URLSearchParams(query) };
}

const getTabFromHash = () => parseHash().tab;

async function routeFromHash({ restoreScrollY = null } = {}) {
  const { tab, caId } = parseHash();
  if (caId) {
    if (!$('#certificates')?.classList.contains('active')) {
      await switchTab('certificates', { keepHash: true, restoreScrollY });
    }
    showCertModal(caId);
  } else {
    await switchTab(tab, { restoreScrollY });
    if (tab === 'audit' && loadedPartials.has('audit')) syncLogFilterFromHash();
  }
}

function initRouter() {
  // Handle browser back/forward buttons: return to where the user was on
  // that tab. The browser's own restoration runs before the tab is visible
  // (when the page is still too short), so it is done by hand instead.
  if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
  window.addEventListener('hashchange', () => {
    routeFromHash({ restoreScrollY: history.state?.scrollY ?? 0 });
  });
  routeFromHash();
}

// Tab switching with routing
async function switchTab(tabName, { restoreScrollY = null, keepHash = false } = {}) {
  // Validate tab name
  if (!validTabs.includes(tabName)) {
    tabName = 'home';
  }

  // Update URL hash (without triggering hashchange if already correct)
  const targetHash = tabName === 'home' ? '' : tabName;
  const currentHash = window.location.hash.slice(1);

  if (!keepHash && currentHash.split('?')[0] !== targetHash) {
    // Use replaceState to avoid polluting history on programmatic switches
    const newUrl = tabName === 'home'
      ? window.location.pathname + window.location.search
      : '#' + tabName;
    history.replaceState({ tab: tabName }, '', newUrl);
  }

  // Update page title
  document.title = tabTitles[tabName] || 'OpenAuthority';

  // Leaving the current view (including via Back) closes any open dialog/menu
  hideCertModal();
  setNavOpen(false);

  if (restoreScrollY === null) window.scrollTo(0, 0);

  // Update tab UI
  $$('.tab').forEach(t => {
    t.classList.remove('active');
    t.removeAttribute('aria-current');
  });
  $$('.tab-content').forEach(c => c.classList.remove('active'));

  const activeTab = $(`.tab[data-tab="${tabName}"]`);
  activeTab?.classList.add('active');
  activeTab?.setAttribute('aria-current', 'page');

  const container = $('#' + tabName);
  if (container) {
    container.classList.add('active');
    if (restoreScrollY !== null) window.scrollTo(0, restoreScrollY);
    await loadPartial(tabName);
  }
}

// Mobile navigation menu
function setNavOpen(open) {
  $('.site-header')?.classList.toggle('nav-open', open);
  $('.nav-toggle')?.setAttribute('aria-expanded', String(open));
}

// Remember where the user was, so Back can return them there
function saveScrollPosition() {
  history.replaceState({ ...history.state, tab: getTabFromHash(), scrollY: window.scrollY }, '');
}

function navigateTo(tabName) {
  setNavOpen(false);
  saveScrollPosition();
  // Use pushState for user-initiated navigation (enables back button)
  const newUrl = tabName === 'home' ? window.location.pathname : '#' + tabName;
  history.pushState({ tab: tabName }, '', newUrl);
  switchTab(tabName);
}

// ============================================
// EVENT DELEGATION
// ============================================

const isPlainClick = e => e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey;

document.addEventListener('click', e => {
  // Mobile menu button
  if (e.target.closest('.nav-toggle')) {
    setNavOpen($('.nav-toggle').getAttribute('aria-expanded') !== 'true');
    return;
  }

  // Close the mobile menu when tapping outside the header
  if (!e.target.closest('.site-header')) setNavOpen(false);

  // Copy buttons
  const copyBtn = e.target.closest('[data-copy]');
  if (copyBtn) {
    copyToClipboard(copyBtn.dataset.copy, copyBtn);
    return;
  }

  // Tab buttons
  const tab = e.target.closest('.tab');
  if (tab) {
    e.preventDefault();
    navigateTo(tab.dataset.tab);
    return;
  }

  // Switch tab links/buttons
  const switchEl = e.target.closest('[data-switch-tab]');
  if (switchEl) {
    e.preventDefault();
    navigateTo(switchEl.dataset.switchTab);
    return;
  }

  // Show a certificate in the Trust Store (e.g. after a duplicate upload)
  const findEl = e.target.closest('[data-find-cert]');
  if (findEl) {
    certSearch = findEl.dataset.findCert;
    certPage = 1;
    if (loadedPartials.has('certificates')) {
      $('#certSearch').value = certSearch;
      loadCertificates();
    }
    navigateTo('certificates');
    return;
  }

  // An empty selection disables the download links
  if (e.target.closest('.download-card.is-disabled')) {
    e.preventDefault();
    return;
  }

  // Platform tabs
  const platformTab = e.target.closest('.platform-tab');
  if (platformTab) {
    $$('.platform-tab').forEach(t => t.classList.remove('active'));
    $$('.platform-content').forEach(c => c.classList.remove('active'));
    platformTab.classList.add('active');
    $(`.platform-content[data-platform="${cssToken(platformTab.dataset.platform)}"]`)?.classList.add('active');
    return;
  }

  // FAQ accordion
  const faqQ = e.target.closest('.faq-question');
  if (faqQ) {
    const item = faqQ.parentElement;
    const wasOpen = item.classList.contains('open');
    $$('.faq-item').forEach(i => {
      i.classList.remove('open');
      i.querySelector('.faq-question')?.setAttribute('aria-expanded', 'false');
    });
    if (!wasOpen) {
      item.classList.add('open');
      faqQ.setAttribute('aria-expanded', 'true');
    }
    return;
  }

  // Certificate cards and CA links point at #ca/<id>; open the dialog in place
  const certItem = e.target.closest('a[data-id][href^="#ca/"]');
  if (certItem && isPlainClick(e)) {
    e.preventDefault();
    openCertModal(certItem.dataset.id);
    return;
  }

  // "Try again" on a failed load
  const retry = e.target.closest('[data-retry]');
  if (retry) {
    retryLoad(retry.dataset.retry);
    return;
  }

  // Export: one-click widening when Strict selects nothing
  const levelBtn = e.target.closest('[data-export-level]');
  if (levelBtn) {
    const radio = $(`#exportStrictness input[value="${cssToken(levelBtn.dataset.exportLevel)}"]`);
    if (radio) {
      radio.checked = true;
      exportFilter.level = radio.value;
      applyExportFilter();
      radio.focus();
    }
    return;
  }

  // Download the open certificate
  if (e.target.closest('#downloadPemBtn')) {
    downloadCurrentPem();
    return;
  }

  // Modal close
  if (e.target.matches('.modal-overlay') || e.target.closest('#modalCloseBtn')) {
    closeCertModal();
    return;
  }

  // Verify audit button
  if (e.target.closest('#verifyAuditBtn')) {
    verifyAuditLog();
    return;
  }

  // Cert search button
  if (e.target.closest('#certSearchBtn')) {
    searchCertificates();
    return;
  }

  // DNS helper check
  if (e.target.closest('#dnsCheckBtn')) {
    checkDnsRecord();
    return;
  }
});

function retryLoad(key) {
  const [what, arg] = String(key).split(':');
  const loaders = {
    certs: loadCertificates,
    treeHead: loadTreeHead,
    checkpoints: loadCheckpoints,
    audit: loadAuditLog,
    release: loadReleaseInfo,
    exportPreview: loadExportPreview,
    detail: () => loadCertificateDetails(arg),
    partial: () => {
      if (!validTabs.includes(arg)) return;
      partialCache.delete(arg);
      loadPartial(arg);
    }
  };
  loaders[what]?.();
}

// Start fetching a tab's content as soon as the user points at or focuses
// its button, so it is usually ready by the time they click.
function prefetchFromEvent(e) {
  const el = e.target.closest?.('.tab, [data-switch-tab]');
  if (el) prefetchPartial(el.dataset.tab || el.dataset.switchTab);
}
document.addEventListener('pointerover', prefetchFromEvent);
document.addEventListener('focusin', prefetchFromEvent);

document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    if (isModalOpen()) closeCertModal();
    setNavOpen(false);
  }
  if (e.key === 'Tab' && isModalOpen()) trapModalFocus(e);
  if (e.key === 'Enter' && e.target.matches('#certSearch')) searchCertificates();
  if (e.key === 'Enter' && e.target.matches('#dnsDomain')) {
    e.preventDefault();
    checkDnsRecord();
  }
});

// Search as the user types (debounced)
let searchTimer;
document.addEventListener('input', e => {
  if (e.target.matches('#certSearch')) {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(searchCertificates, 300);
  }
  if (e.target.matches('#dnsDomain')) renderDnsRecord();
});

async function copyToClipboard(text, btn) {
  let ok = false;
  try {
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch {
    // Fallback for browsers without async clipboard access
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    ta.remove();
  }
  if (btn) {
    const original = btn.dataset.label || btn.textContent;
    btn.dataset.label = original;
    btn.textContent = ok ? 'Copied' : 'Copy failed';
    btn.classList.toggle('copied', ok);
    clearTimeout(btn._copyTimer);
    btn._copyTimer = setTimeout(() => {
      btn.textContent = original;
      btn.classList.remove('copied');
    }, 1600);
  }
}

// ============================================
// HOME: LIVE STATUS
// ============================================

async function loadLiveStats() {
  const box = $('#liveStats');
  if (!box) return;
  const [head, certs] = await Promise.allSettled([
    fetchJSON('statsHead', '/api/transparency/tree-head'),
    fetchJSON('statsCerts', '/api/certificates?limit=1')
  ]);
  let shown = false;
  if (head.status === 'fulfilled') {
    const h = head.value;
    box.querySelector('[data-stat="entries"]').textContent = num(h.currentTreeSize ?? h.treeSize).toLocaleString();
    box.querySelector('[data-stat="checkpoint"]').innerHTML = `#${num(h.checkpointId)} · ${timeHtml(h.timestamp)}`;
    shown = true;
  }
  if (certs.status === 'fulfilled') {
    box.querySelector('[data-stat="cas"]').textContent = num(certs.value.pagination?.total).toLocaleString();
    shown = true;
  }
  box.hidden = !shown;
}

// ============================================
// UPLOAD FUNCTIONALITY
// ============================================

let currentFingerprint = null;

function initUpload() {
  const dropZone = $('#dropZone');
  const fileInput = $('#certFile');
  const submitBtn = $('#submitBtn');
  const form = $('#uploadForm');
  const msg = $('#message');

  if (!dropZone) return;

  // The drop zone is a <label> for the file input, so clicking it (or focusing
  // the input and pressing Space/Enter) opens the file picker natively.
  dropZone.addEventListener('dragover', e => {
    e.preventDefault();
    dropZone.classList.add('dragover');
  });

  dropZone.addEventListener('dragleave', () => {
    dropZone.classList.remove('dragover');
  });

  dropZone.addEventListener('drop', e => {
    e.preventDefault();
    dropZone.classList.remove('dragover');
    if (e.dataTransfer.files.length) {
      fileInput.files = e.dataTransfer.files;
      updateFileDisplay();
    }
  });

  fileInput.addEventListener('change', updateFileDisplay);

  function resetDropZone() {
    dropZone.querySelector('.upload-title').textContent = 'Drop your CA certificate here';
    dropZone.querySelector('.upload-hint').textContent = 'or click to browse • PEM or DER format';
  }

  function updateFileDisplay() {
    const file = fileInput.files[0];
    if (!file) return;
    dropZone.querySelector('.upload-title').textContent = file.name;
    dropZone.querySelector('.upload-hint').textContent = 'Ready to verify';
    submitBtn.disabled = false;
    msg.innerHTML = '';
    showFingerprint(file);
  }

  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (!fileInput.files[0]) return;
    submitBtn.disabled = true;
    submitBtn.innerHTML = '<div class="spinner"></div>Verifying...';
    msg.innerHTML = '';

    const fd = new FormData();
    fd.append('certificate', fileInput.files[0]);

    try {
      const res = await fetch('/api/upload', { method: 'POST', body: fd });
      let data = {};
      try { data = await res.json(); } catch { /* non-JSON response */ }

      msg.innerHTML = uploadResultHtml(res, data);

      if (res.ok) {
        fileInput.value = '';
        resetDropZone();
      }
    } catch (err) {
      msg.innerHTML = errorHtml(`Upload failed: ${err.message}`);
    }

    submitBtn.disabled = !fileInput.files[0];
    submitBtn.textContent = 'Verify & Enroll CA';
  });
}

function verificationListHtml(verifications) {
  // The API returns either a list of DNS results or { dns, ip }
  const dns = Array.isArray(verifications) ? verifications : (verifications?.dns || []);
  const ip = Array.isArray(verifications) ? [] : (verifications?.ip || []);
  const items = [
    ...dns.map(v => ({ kind: 'DNS', target: v.domain, ok: v.success, error: v.error, dnssec: v.dnssec })),
    ...ip.map(v => ({ kind: 'RDAP', target: v.ip, ok: v.success, error: v.error }))
  ];
  if (!items.length) return '';
  return `<ul class="check-list">${items.map(i => `
    <li class="${i.ok ? 'ok' : 'fail'}">
      <span class="check-mark" aria-hidden="true">${i.ok ? '✓' : '✗'}</span>
      <span><span class="check-kind">${esc(i.kind)}</span> <code>${esc(i.target)}</code>${i.ok ? '' : ` — ${esc(i.error || 'failed')}`}${i.dnssec ? ` <span class="check-dnssec${i.dnssec === 'proven' ? ' ok' : ''}">DNSSEC: ${esc(i.dnssec)}</span>` : ''}</span>
    </li>`).join('')}</ul>`;
}

function uploadResultHtml(res, data) {
  if (res.ok) {
    return `<div class="message message-success"><svg class="icon" aria-hidden="true"><use href="#i-check"/></svg><div>
      <div class="fw-600">${esc(data.message || 'Certificate enrolled.')}</div>
      ${data.subject ? `<div class="text-sm mt-05">${esc(extractCN(data.subject))}</div>` : ''}
      ${verificationListHtml(data.verifications)}
      <div class="message-actions"><button type="button" class="btn btn-secondary" data-find-cert="${esc(data.fingerprint || '')}">View in Trust Store</button></div>
    </div></div>`;
  }

  if (res.status === 429) {
    const wait = Math.ceil(num(res.headers.get('Retry-After')) / 60);
    return errorHtml(`Upload limit reached (5 per hour). Try again${wait ? ` in about ${wait} minutes` : ' later'}.`);
  }

  if (res.status === 409) {
    return `<div class="message message-error"><svg class="icon" aria-hidden="true"><use href="#i-x"/></svg><div>
      <div>${esc(data.error || 'This certificate is already in the trust store.')}</div>
      ${currentFingerprint ? `<div class="message-actions"><button type="button" class="btn btn-secondary" data-find-cert="${esc(currentFingerprint)}">Find it in the Trust Store</button></div>` : ''}
    </div></div>`;
  }

  const list = verificationListHtml(data.verifications);
  return `<div class="message message-error"><svg class="icon" aria-hidden="true"><use href="#i-x"/></svg><div>
    <div>${esc(data.error || `Upload failed (${res.status})`)}</div>
    ${list ? `${list}<div class="text-xs mt-05">Checks stop at the first failure, so later domains may not have been tried.</div>` : ''}
  </div></div>`;
}

// ---- Step 2: fingerprint and DNS record, computed in the browser ----

function base64ToBytes(b64) {
  const bin = atob(b64.replace(/\s+/g, ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// SHA-512 of the DER certificate, lowercase hex: the value the TXT record must carry
async function certificateFingerprint(file) {
  if (file.size > MAX_CERT_BYTES) throw new Error('This file is larger than the 64 KB limit.');
  let der = new Uint8Array(await file.arrayBuffer());
  if (der[0] === 45 && der[1] === 45) { // "--": PEM
    const text = new TextDecoder().decode(der);
    const m = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(text);
    if (!m) throw new Error('No PEM certificate block found in this file.');
    der = base64ToBytes(m[1]);
  } else if (der[0] !== 0x30) {
    throw new Error('This does not look like a PEM or DER certificate.');
  }
  const digest = await crypto.subtle.digest('SHA-512', der);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}

async function showFingerprint(file) {
  const box = $('#dnsHelper');
  if (!box) return;
  currentFingerprint = null;
  box.innerHTML = spinnerHtml('Calculating fingerprint...');
  try {
    currentFingerprint = await certificateFingerprint(file);
  } catch (e) {
    box.innerHTML = errorHtml(e.message || 'Could not read a certificate from this file.');
    return;
  }
  const previous = $('#dnsDomain')?.value || '';
  box.innerHTML = `
    <div class="fp-box">
      <div class="fp-head"><span class="detail-label">SHA-512 fingerprint</span>${copyBtnHtml(currentFingerprint, 'fingerprint')}</div>
      <code class="fp-value">${esc(currentFingerprint)}</code>
    </div>
    <label for="dnsDomain" class="field-label">Publish a TXT record for each permitted domain</label>
    <div class="search-box">
      <input type="text" class="search-input plain" id="dnsDomain" placeholder="yourdomain.com" autocomplete="off" autocapitalize="off" spellcheck="false" inputmode="url" value="${esc(previous)}">
      <button type="button" class="btn btn-secondary" id="dnsCheckBtn">Check DNS</button>
    </div>
    <div class="record-box">
      <div class="fp-head"><span class="detail-label">TXT record</span><span id="dnsRecordCopy"></span></div>
      <pre class="code-block" id="dnsRecord"></pre>
    </div>
    <p class="text-xs c-tertiary mt-05">Check DNS asks Cloudflare's and Google's public resolvers, directly from your browser, so they see the domain name you type. The record may take a few minutes to appear after you publish it.</p>
    <div id="dnsCheckResult" aria-live="polite"></div>`;
  renderDnsRecord();
}

function normalizeDomainInput(value) {
  return String(value || '').trim().toLowerCase()
    .replace(/^https?:\/\//, '').replace(/\/.*$/, '')
    .replace(/\.$/, '').replace(/^\*\./, '').replace(/^\./, '').replace(/^_openauthority\./, '');
}

function renderDnsRecord() {
  const pre = $('#dnsRecord');
  if (!pre || !currentFingerprint) return;
  const domain = normalizeDomainInput($('#dnsDomain')?.value) || 'yourdomain.com';
  const value = `openauthority-ca-sha512=${currentFingerprint}`;
  pre.textContent = `_openauthority.${domain}.  IN  TXT  "${value}"`;
  $('#dnsRecordCopy').innerHTML = copyBtnHtml(value, 'TXT record value');
}

const DOH_RESOLVERS = [
  { name: 'Cloudflare', url: n => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(n)}&type=TXT&ct=application/dns-json` },
  { name: 'Google', url: n => `https://dns.google/resolve?name=${encodeURIComponent(n)}&type=TXT` }
];

// TXT data arrives as one or more quoted strings: "abc" "def"
const txtValue = data => (String(data).match(/"((?:[^"\\]|\\.)*)"/g) || [String(data)])
  .map(s => s.replace(/^"|"$/g, '')).join('');

async function queryResolver(resolver, names, expected, signal) {
  for (const name of names) {
    const res = await fetch(resolver.url(name), { signal, headers: { Accept: 'application/dns-json' } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const found = (data.Answer || []).filter(a => a.type === 16).map(a => txtValue(a.data).trim().toLowerCase());
    if (found.includes(expected)) return { ok: true, name, ad: data.AD === true };
  }
  return { ok: false };
}

async function checkDnsRecord() {
  const out = $('#dnsCheckResult');
  const input = $('#dnsDomain');
  if (!out || !input || !currentFingerprint) return;

  const domain = normalizeDomainInput(input.value);
  if (!domain) {
    out.innerHTML = errorHtml('Enter one of the domains your CA permits.');
    input.focus();
    return;
  }

  out.innerHTML = spinnerHtml('Checking DNS...');
  const ctrl = startRequest('dnsCheck');

  // Use the API's own domain rules first
  try {
    const v = await fetchJSON('validateDomain', `/api/validate-domain?domain=${encodeURIComponent(domain)}`);
    if (v && v.isValid === false) {
      out.innerHTML = errorHtml(v.error || 'That is not a valid domain name.');
      return;
    }
  } catch (e) {
    if (isAbort(e)) return;
    // Validation is advisory; carry on if the endpoint is unavailable
  }

  const expected = `openauthority-ca-sha512=${currentFingerprint}`;
  const names = [`_openauthority.${domain}`, domain];
  const results = await Promise.all(DOH_RESOLVERS.map(r =>
    queryResolver(r, names, expected, ctrl.signal).then(x => ({ ...x, resolver: r.name }), e => ({ ok: false, error: e, resolver: r.name }))
  ));
  if (ctrl.signal.aborted || results.some(r => isAbort(r.error))) return;
  if (controllers.dnsCheck === ctrl) delete controllers.dnsCheck;

  const allOk = results.every(r => r.ok);
  const rows = results.map(r => `<li class="${r.ok ? 'ok' : 'fail'}">
      <span class="check-mark" aria-hidden="true">${r.ok ? '✓' : '✗'}</span>
      <span><span class="check-kind">${esc(r.resolver)}</span> ${r.ok
        ? `found at <code>${esc(r.name)}</code>`
        : r.error ? `could not be reached (${esc(r.error.message || 'network error')})` : 'record not found'}</span>
    </li>`).join('');

  out.innerHTML = `<div class="message ${allOk ? 'message-success' : 'message-error'}"><div>
      <div class="fw-600">${allOk
        ? `Both resolvers see the record for ${esc(domain)}.`
        : `The record for ${esc(domain)} isn't visible to both resolvers yet.`}</div>
      <ul class="check-list">${rows}</ul>
      ${allOk ? '' : '<div class="text-xs mt-05">OpenAuthority needs two independent resolvers to agree. If you just published the record, wait a few minutes for caches to expire.</div>'}
      ${allOk ? (results.every(r => r.ad)
        ? '<div class="text-sm mt-05">✓ Both resolvers validated the answer with DNSSEC, so checks for this domain will be provable and can earn the CA a DNSSEC badge.</div>'
        : '<div class="text-sm mt-05">This zone isn’t DNSSEC-signed, so checks will rely on resolver agreement. Signing the zone makes them provable and earns a DNSSEC badge.</div>') : ''}
    </div></div>`;
}

// ============================================
// UTILITY FUNCTIONS
// ============================================

function extractCN(subject) {
  const s = String(subject ?? '');
  const m = s.match(/CN=([^,]+)/);
  return m ? m[1] : s;
}

// ============================================
// CERTIFICATES
// ============================================

function searchCertificates() {
  clearTimeout(searchTimer);
  const value = $('#certSearch')?.value.trim() || '';
  if (value === certSearch && controllers.certs) return; // same search already running
  certSearch = value;
  certPage = 1;
  loadCertificates();
}

function probationProgress(c) {
  const checks = num(c.successful_verification_count);
  return `Probationary · ${Math.min(checks, PROBATION_CHECKS)}/${PROBATION_CHECKS} checks`;
}

function certItemHtml(c) {
  const statusDisplay = c.status === 'probationary' ? probationProgress(c)
    : c.status === 'active' ? 'Active' : c.status;

  return `<a class="cert-item" href="#ca/${num(c.id)}" data-id="${num(c.id)}">
    <div class="cert-header">
      <div>
        <div class="cert-name">${esc(extractCN(c.subject))}</div>
        <div class="cert-subject">${esc(c.subject)}</div>
      </div>
      <span class="cert-badges"><span class="badge-slot" data-release-slot="${num(c.id)}"></span>${healthBadges(c).join('')}<span class="status-badge status-${cssToken(c.status)}">${esc(statusDisplay)}</span></span>
    </div>
    <div class="cert-meta">
      <div class="cert-meta-item"><svg class="icon-sm" aria-hidden="true"><use href="#i-cal"/></svg>Valid ${fmtDate(c.not_before)} – ${fmtDate(c.not_after)}</div>
      <div class="cert-meta-item"><svg class="icon-sm" aria-hidden="true"><use href="#i-refresh"/></svg>Last checked ${timeHtml(c.last_check_at)}</div>
      <div class="cert-meta-item"><svg class="icon-sm" aria-hidden="true"><use href="#i-clock"/></svg>Enrolled ${fmtDate(c.created_at)}</div>
      ${c.key ? `<div class="cert-meta-item"><svg class="icon-sm" aria-hidden="true"><use href="#i-lock"/></svg>${esc(keyLabel(c.key))}${sigHash(c.key) ? ` · ${esc(sigHash(c.key))}` : ''}</div>` : ''}
    </div>
    <div class="cert-constraints">
      <div class="cert-constraints-label">Name Constraints</div>
      <div class="constraint-tags">${constraintTagsHtml(c)}</div>
    </div>
    <div class="fingerprint"><strong>SHA-256</strong> ${esc(c.fingerprint_sha256)}</div>
  </a>`;
}

async function loadCertificates() {
  const list = $('#certList');
  if (!list) return;

  setBusy(list, true, 'Loading certificates...');

  const params = new URLSearchParams({ page: certPage, limit: 10 });
  if (certSearch) params.append('search', certSearch);

  let data;
  try {
    data = await fetchJSON('certs', '/api/certificates?' + params);
  } catch (e) {
    if (isAbort(e)) return; // a newer request replaced this one
    list.innerHTML = failHtml('Failed to load certificates.', 'certs');
    $('#certPagination').innerHTML = '';
    $('#certSummary').textContent = '';
    setBusy(list, false);
    return;
  }

  certTotalPages = num(data.pagination?.totalPages) || 1;
  const total = num(data.pagination?.total);
  const certs = data.certificates || [];

  $('#certSummary').textContent = certSearch
    ? `${total.toLocaleString()} match${total === 1 ? '' : 'es'} for “${certSearch}”`
    : `${total.toLocaleString()} certificate ${total === 1 ? 'authority' : 'authorities'} enrolled`;

  if (!certs.length) {
    list.innerHTML = '<div class="empty-state"><p>No certificates found.</p></div>';
    $('#certPagination').innerHTML = '';
  } else {
    list.innerHTML = certs.map(certItemHtml).join('');
    // DNSSEC badges arrive separately, from each CA's latest DNS check evidence
    certs.forEach(c => Promise.all([caDnssec(c.id), releaseInfo()]).then(([d, release]) => {
      const slot = list.querySelector(`[data-release-slot="${num(c.id)}"]`);
      if (slot) slot.innerHTML = releaseBadges(c, d, release).join('');
    }).catch(() => {}));
    renderPagination('certPagination', certPage, certTotalPages, p => {
      certPage = p;
      loadCertificates();
    });
  }
  setBusy(list, false);
}

// ============================================
// TRANSPARENCY
// ============================================

async function loadTreeHead() {
  const box = $('#treeHead');
  if (!box) return;
  let h;
  try {
    h = await fetchJSON('treeHead', '/api/transparency/tree-head');
  } catch (e) {
    if (isAbort(e)) return;
    box.innerHTML = e.status === 404 ? failHtml('No checkpoint has been published yet.') : failHtml('Failed to load the tree head.', 'treeHead');
    return;
  }
  const current = num(h.currentTreeSize ?? h.treeSize);
  const pending = Math.max(0, current - num(h.treeSize));
  box.innerHTML = `
    <div class="kv"><div class="detail-label">Log entries</div><div class="kv-value big">${fmtNum(current)}</div>
      <div class="kv-note">${pending ? `${fmtNum(pending)} not yet in a checkpoint` : 'All covered by the latest checkpoint'}</div></div>
    <div class="kv"><div class="detail-label">Latest checkpoint</div><div class="kv-value big">#${num(h.checkpointId)}</div>
      <div class="kv-note">Signed ${timeHtml(h.timestamp)} · tree size ${fmtNum(h.treeSize)}</div></div>
    <div class="kv"><div class="detail-label">Signature</div><div class="kv-value">${h.signature ? esc(h.signatureAlgorithm || 'Signed') : 'Unsigned'}</div>
      <div class="kv-note">${esc(h.canonicalization || '')}</div></div>
    <div class="kv kv-wide"><div class="detail-label">Root hash ${copyBtnHtml(h.rootHash || '', 'root hash')}</div><code class="kv-hash">${esc(h.rootHash)}</code></div>`;
}

function checkpointHtml(cp) {
  const anchors = Array.isArray(cp.external_anchors) ? cp.external_anchors : [];
  const rfc3161 = anchors.find(a => a?.type === 'rfc3161');
  const badges = [];
  badges.push(cp.signature
    ? '<span class="anchor-badge ok">Signed</span>'
    : '<span class="anchor-badge">Unsigned</span>');
  if (cp.rekor_entry_uuid) {
    const url = safeUrl(`https://search.sigstore.dev/?uuid=${encodeURIComponent(cp.rekor_entry_uuid)}`);
    const idx = cp.rekor_log_index !== undefined && cp.rekor_log_index !== null ? ` · index ${fmtNum(cp.rekor_log_index)}` : '';
    badges.push(`<a class="anchor-badge ok" href="${esc(url)}" target="_blank" rel="noopener noreferrer">Rekor${idx} ↗</a>`);
  } else {
    badges.push('<span class="anchor-badge">Rekor pending</span>');
  }
  if (rfc3161) badges.push(`<span class="anchor-badge ok" title="${fmtDateTime(rfc3161.timestamp)}">RFC 3161</span>`);
  if (cp.consistency_proof) badges.push('<span class="anchor-badge ok">Consistency proof</span>');

  return `<div class="checkpoint">
    <div class="checkpoint-main">
      <a class="checkpoint-id" href="/api/transparency/checkpoint/${num(cp.id)}" target="_blank" rel="noopener">#${num(cp.id)}</a>
      <span class="checkpoint-size">${fmtNum(cp.tree_size)} entries</span>
      <span class="checkpoint-time">${timeHtml(cp.timestamp)}</span>
    </div>
    <div class="checkpoint-root"><span class="c-tertiary">root</span> <code>${shortHash(cp.root_hash, 24)}</code></div>
    <div class="anchor-badges">${badges.join('')}</div>
  </div>`;
}

async function loadCheckpoints() {
  const list = $('#checkpointList');
  if (!list) return;
  setBusy(list, true, 'Loading checkpoints...');
  let data;
  try {
    data = await fetchJSON('checkpoints', `/api/transparency/checkpoints?page=${num(checkpointPage)}&limit=5`);
  } catch (e) {
    if (isAbort(e)) return;
    list.innerHTML = failHtml('Failed to load checkpoints.', 'checkpoints');
    setBusy(list, false);
    return;
  }
  const cps = data.checkpoints || [];
  list.innerHTML = cps.length ? cps.map(checkpointHtml).join('') : '<div class="empty-state"><p>No checkpoints yet.</p></div>';
  renderPagination('checkpointPagination', checkpointPage, num(data.pagination?.totalPages) || 1, p => {
    checkpointPage = p;
    loadCheckpoints();
  });
  setBusy(list, false);
}

async function loadAuditLog() {
  const log = $('#auditLog');
  if (!log) return;

  setBusy(log, true, 'Loading log entries...');
  // Event-type filters work on a window of 100 entries; the API filters by CA itself
  const filtering = logFilter.type !== 'all';

  let data;
  try {
    data = await fetchJSON('audit', `/api/audit?page=${num(auditPage)}&limit=${filtering ? 100 : 10}${logFilter.ca ? `&ca_id=${num(logFilter.ca)}` : ''}`);
  } catch (e) {
    if (isAbort(e)) return;
    log.innerHTML = failHtml('Failed to load the log.', 'audit');
    $('#auditPagination').innerHTML = '';
    setBusy(log, false);
    return;
  }

  auditTotalPages = num(data.pagination?.totalPages) || 1;
  const all = data.logs || [];
  const logs = all.filter(LOG_TYPES[logFilter.type]?.match || (() => true));
  const total = num(data.pagination?.total);
  const note = $('#logFilterNote');
  if (note) {
    note.textContent = filtering && all.length
      ? `${logs.length} matching ${logs.length === 1 ? 'entry' : 'entries'} among entries ${fmtRange(auditPage, 100, all.length)} of ${total.toLocaleString()}, newest first`
      : (logFilter.ca ? `${total.toLocaleString()} entries for this CA` : '');
  }

  if (!logs.length) {
    log.innerHTML = failHtml(all.length ? 'No entries on this page match the filter. Try the next page.' : 'No log entries yet.');
    $('#auditPagination').innerHTML = '';
  } else {
    log.innerHTML = '<div class="table-wrapper"><table class="audit-table stack-table"><thead><tr><th>Time</th><th>Event</th><th>CA</th><th>Target</th><th>Result</th><th>Log</th></tr></thead><tbody>' +
      logs.map(l => `<tr>
        <td data-label="Time">${fmtDateTime(l.checked_at)}</td>
        <td data-label="Event">${eventLabelHtml(l)}</td>
        <td data-label="CA"><a href="#ca/${num(l.ca_id)}" data-id="${num(l.ca_id)}">${esc(extractCN(l.subject))}</a></td>
        <td data-label="Target" class="cell-target">${entryTargetHtml(l)}</td>
        <td data-label="Result">${eventResultHtml(l)}</td>
        <td data-label="Log">${entryLinksHtml(l)}</td>
      </tr>`).join('') + '</tbody></table></div>';

    renderPagination('auditPagination', auditPage, auditTotalPages, p => {
      auditPage = p;
      loadAuditLog();
    });
  }
  setBusy(log, false);
}

async function verifyAuditLog() {
  const div = $('#auditVerifyResult');
  if (!div) return;

  div.innerHTML = spinnerHtml('Verifying integrity...');

  let data;
  try {
    // A failed verification may come back with an error status but still
    // carry a summary worth showing, so accept error statuses with a body.
    data = await fetchJSON('verify', '/api/audit/verify', { allowErrorStatus: true });
  } catch (e) {
    if (isAbort(e)) return;
    div.innerHTML = errorHtml(`Verification failed: ${e.message}`);
    return;
  }

  const local = data.localIntegrity || {};
  const merkle = data.merkleTree || {};
  const rekor = data.externalAnchors?.rekor || {};
  const rekorResults = rekor.results || [];

  if (data.valid) {
    let details = `<strong>${num(local.entriesVerified)}/${num(local.totalEntries)}</strong> entries verified`;

    if (num(merkle.currentTreeSize) > 0) {
      details += ` • Merkle root: <code>${shortHash(merkle.computedRoot)}</code>`;
    }

    if (num(rekor.total) > 0) {
      details += ` • <strong>${num(rekor.verified)}/${num(rekor.total)}</strong> Rekor anchors confirmed`;
    }

    div.innerHTML = `<div class="message message-success">
      <svg class="icon" aria-hidden="true"><use href="#i-check"/></svg>
      <div>
        <div class="fw-600 mb-05">${esc(data.summary)}</div>
        <div class="text-sm">${details}</div>
        ${rekorResults.length > 0 ?
          `<div class="entry-links mt-05">
            ${rekorResults.map(r =>
              `<a href="${esc(safeUrl(r.searchUrl))}" target="_blank" rel="noopener noreferrer">${r.valid ? '✓' : '✗'} Rekor ${shortHash(r.uuid, 16)}</a>`
            ).join('')}
          </div>` : ''}
        <div class="text-xs mt-05">This is the operator checking itself. See “Verify it yourself” below for an independent check.</div>
      </div>
    </div>`;
  } else {
    const errorMsg = local.error || merkle.error || data.error || 'Unknown error';
    div.innerHTML = `<div class="message message-error">
      <svg class="icon" aria-hidden="true"><use href="#i-x"/></svg>
      <div>
        <div class="fw-600 mb-05">${esc(data.summary || 'Verification failed')}</div>
        <div class="text-sm">${esc(errorMsg)}</div>
      </div>
    </div>`;
  }
}

// ---- Log filters ----

const LOG_TYPES = {
  all: { label: 'All entries' },
  checks: { label: 'DNS and RDAP checks', match: l => eventInfo(l.check_type).check },
  failures: { label: 'Failed checks', match: l => eventInfo(l.check_type).check && !l.success },
  events: { label: 'Status changes', match: l => !eventInfo(l.check_type).check }
};
let logFilter = { ca: '', type: 'all' };

const fmtRange = (page, size, count) => `${((page - 1) * size + 1).toLocaleString()}–${((page - 1) * size + count).toLocaleString()}`;

function logFilterFromHash() {
  const { params } = parseHash();
  const ca = /^\d+$/.test(params.get('ca') || '') ? params.get('ca') : '';
  const type = LOG_TYPES[params.get('type')] ? params.get('type') : 'all';
  return { ca, type };
}

async function initLogFilters() {
  const caSel = $('#logCa');
  const typeSel = $('#logType');
  if (!caSel || !typeSel) return;
  logFilter = logFilterFromHash();
  typeSel.value = logFilter.type;
  const onChange = () => {
    logFilter = { ca: caSel.value, type: typeSel.value };
    const params = new URLSearchParams();
    if (logFilter.ca) params.set('ca', logFilter.ca);
    if (logFilter.type !== 'all') params.set('type', logFilter.type);
    history.replaceState({ ...history.state, tab: 'audit' }, '', '#audit' + (params.toString() ? `?${params}` : ''));
    auditPage = 1;
    loadAuditLog();
  };
  caSel.addEventListener('change', onChange);
  typeSel.addEventListener('change', onChange);

  const cas = await exportCaInfo();
  const options = [...cas.values()]
    .sort((a, b) => extractCN(a.subject).localeCompare(extractCN(b.subject)))
    .map(c => `<option value="${num(c.id)}">${esc(extractCN(c.subject))}</option>`);
  // A CA no longer listed (e.g. revoked) can still be filtered from a shared link
  if (logFilter.ca && !cas.has(logFilter.ca)) options.push(`<option value="${num(logFilter.ca)}">CA #${num(logFilter.ca)}</option>`);
  caSel.innerHTML = '<option value="">All CAs</option>' + options.join('');
  caSel.value = logFilter.ca;
}

function syncLogFilterFromHash() {
  const next = logFilterFromHash();
  if (next.ca === logFilter.ca && next.type === logFilter.type) return;
  logFilter = next;
  if ($('#logCa')) $('#logCa').value = next.ca;
  if ($('#logType')) $('#logType').value = next.type;
  auditPage = 1;
  loadAuditLog();
}

// ============================================
// EXPORT: CURRENT RELEASE
// ============================================

async function loadReleaseInfo() {
  const box = $('#releaseInfo');
  if (!box) return;
  const ctrl = startRequest('release');
  try {
    // The PEM bundle is small and carries the release identifiers in headers
    // The whole release (ip_scope=any): the signed contentHash covers every CA, not a filtered export
    const res = await fetch('/api/export?format=pem&ip_scope=any', { signal: ctrl.signal });
    if (!res.ok) {
      let msg = 'No trust store release has been published yet.';
      try { msg = (await res.json()).error || msg; } catch { /* not JSON */ }
      finishRequest('release', ctrl);
      box.innerHTML = `<p class="text-sm c-secondary">${esc(msg)}</p>`;
      return;
    }
    const bytes = await res.arrayBuffer();
    finishRequest('release', ctrl);
    const text = new TextDecoder().decode(bytes);
    const count = (text.match(/-----BEGIN CERTIFICATE-----/g) || []).length;
    const digest = [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))]
      .map(b => b.toString(16).padStart(2, '0')).join('');
    const releaseId = res.headers.get('X-Release-Id');
    const checkpointId = res.headers.get('X-Checkpoint-Id');
    const root = res.headers.get('X-Tree-Root');
    const treeSize = res.headers.get('X-Tree-Size');
    // The signed manifest's contentHash, also sent as a header: check the download against it
    const contentHash = (res.headers.get('X-Content-Hash') || '').toLowerCase();
    const releaseFormat = (await releaseInfo()).releaseFormat;
    const hashNote = !contentHash
      ? 'Compare with <code>contentHash</code> in the signed release.'
      : contentHash === digest
        ? '<span class="result result-pass">✓ Matches the signed release’s <code>contentHash</code></span>'
        : releaseFormat && releaseFormat < 4
          // Before release format 4 the bundle had no "# Trust:" lines, so today's bundle can't match its hash
          ? `<span class="c-secondary">This release (format ${releaseFormat}) predates the current bundle layout, so its <code>contentHash</code> (${shortHash(contentHash, 16)}) can’t be compared. The next release will be comparable.</span>`
          : `<span class="result result-fail">✗ Does not match the signed release’s <code>contentHash</code> (${shortHash(contentHash, 16)})</span>`;

    box.innerHTML = `
      <div class="release-head"><span class="eyebrow-sm">Current release</span>${releaseId ? `<span class="release-id">#${esc(releaseId)}</span>` : ''}</div>
      <div class="kv-grid compact">
        <div class="kv"><div class="detail-label">CAs in release</div><div class="kv-value big">${fmtNum(count)}</div></div>
        <div class="kv"><div class="detail-label">Checkpoint</div><div class="kv-value big">${checkpointId ? `#${esc(checkpointId)}` : '—'}</div>${treeSize ? `<div class="kv-note">Tree size ${fmtNum(treeSize)}</div>` : ''}</div>
        ${root ? `<div class="kv kv-wide"><div class="detail-label">Tree root ${copyBtnHtml(root, 'tree root')}</div><code class="kv-hash">${esc(root)}</code></div>` : ''}
        <div class="kv kv-wide"><div class="detail-label">PEM bundle SHA-256 ${copyBtnHtml(digest, 'bundle hash')}</div><code class="kv-hash">${esc(digest)}</code>
          <div class="kv-note">${hashNote}</div></div>
      </div>`;
  } catch (e) {
    if (isAbort(e)) return;
    box.innerHTML = failHtml('Could not load the current release.', 'release');
  }
}

// ============================================
// EXPORT: STRICTNESS
// ============================================
// The API exports a subset of the signed release (ip_scope, dnssec, purpose).
// The choice is kept per browser and applied to every download link.

const EXPORT_LEVELS = {
  strict: { ip_scope: 'bounded' },
  strictest: { ip_scope: 'bounded', dnssec: 'proven' },
  relaxed: { ip_scope: 'any' }
};
const EXPORT_PREF_KEY = 'oa-export-filter';
let exportFilter = { level: 'strict', email: false };
let exportCaInfoPromise = null;

function loadExportPref() {
  try {
    const saved = JSON.parse(localStorage.getItem(EXPORT_PREF_KEY) || 'null');
    if (saved && EXPORT_LEVELS[saved.level]) exportFilter = { level: saved.level, email: !!saved.email };
  } catch { /* storage unavailable: use the default */ }
}

function saveExportPref() {
  try { localStorage.setItem(EXPORT_PREF_KEY, JSON.stringify(exportFilter)); } catch { /* ignore */ }
}

function exportQuery(f = exportFilter) {
  const params = new URLSearchParams(EXPORT_LEVELS[f.level] || EXPORT_LEVELS.strict);
  if (f.email) params.set('purpose', 'email');
  return params.toString();
}

function initExportFilter() {
  const box = $('#exportStrictness');
  if (!box) return;
  loadExportPref();
  const radio = box.querySelector(`input[value="${exportFilter.level}"]`);
  if (radio) radio.checked = true;
  $('#exportEmailOnly').checked = exportFilter.email;
  box.addEventListener('change', e => {
    if (e.target.name === 'exportLevel') {
      exportFilter.level = e.target.value;
      applyExportFilter();
    }
  });
  $('#exportEmailOnly').addEventListener('change', e => {
    exportFilter.email = e.target.checked;
    applyExportFilter();
  });
  applyExportFilter();
}

function applyExportFilter() {
  saveExportPref();
  const q = exportQuery();
  $$('.download-card[data-format]').forEach(a => {
    a.href = `/api/export?format=${encodeURIComponent(a.dataset.format)}&${q}`;
  });
  const base = 'https://openauthority.dev/api/export';
  const curl = $('#exportCurl');
  if (curl) curl.textContent = `curl -o openauthority.pem "${base}?format=pem&${q}"\ncurl "${base}?format=json&${q}"   # signed release with evidence and selection`;
  const p11 = $('#installP11kit');
  if (p11) p11.textContent = `curl -o openauthority.p11-kit "${base}?format=p11-kit&${q}"\nsudo cp openauthority.p11-kit /etc/pki/ca-trust/source/\nsudo update-ca-trust`;
  loadExportPreview();
}

// Per-CA IP scope and email trust, for explaining why a CA is left out.
// Release format 4 records both; older releases fall back to the certificate API.
function exportCaInfo() {
  if (!exportCaInfoPromise) {
    exportCaInfoPromise = fetch('/api/certificates?limit=100')
      .then(r => (r.ok ? r.json() : null))
      .then(d => new Map((d?.certificates || []).map(c => [String(c.id), c])))
      .catch(() => new Map());
  }
  return exportCaInfoPromise;
}

function exclusionReasons(cert, info, f) {
  const ipScope = cert.ip_scope || info?.ip_scope;
  const email = Array.isArray(cert.trust_purposes)
    ? cert.trust_purposes.includes('emailProtection')
    : (info?.name_constraints_email || []).length > 0;
  const level = EXPORT_LEVELS[f.level] || {};
  const reasons = [];
  if (level.ip_scope === 'bounded' && ipScope === 'unconstrained') reasons.push('can sign for any IP address');
  if (level.dnssec === 'proven' && cert.dnssec?.status !== 'proven') reasons.push('not every domain is DNSSEC-proven');
  if (f.email && !email) reasons.push('not trusted for email');
  return reasons;
}

async function loadExportPreview() {
  const box = $('#exportPreview');
  if (!box) return;
  setBusy(box, true, 'Checking which CAs this includes...');
  const ctrl = startRequest('exportPreview');
  const f = { ...exportFilter };
  try {
    const [res, release, infos] = await Promise.all([
      fetch(`/api/export?format=pem&${exportQuery(f)}`, { signal: ctrl.signal }),
      releaseInfo(),
      exportCaInfo()
    ]);
    if (!res.ok) {
      let msg = `The export is unavailable (${res.status}).`;
      try { msg = (await res.json()).error || msg; } catch { /* not JSON */ }
      finishRequest('exportPreview', ctrl);
      box.innerHTML = errorHtml(msg);
      setDownloadsEnabled(false);
      setBusy(box, false);
      return;
    }
    const text = await res.text();
    finishRequest('exportPreview', ctrl);

    // The server's own selection is authoritative: the count header and the fingerprints in the bundle
    const [chosen, total] = (res.headers.get('X-Export-Certificates') || '').split(' of ').map(Number);
    const fingerprints = new Set([...text.matchAll(/^# Fingerprint: ([0-9a-f]{64})/gim)].map(m => m[1].toLowerCase()));
    const count = Number.isFinite(chosen) ? chosen : fingerprints.size;

    const rows = release.certs.map(c => {
      const ok = fingerprints.has(String(c.fingerprint_sha256).toLowerCase());
      const reasons = ok ? [] : exclusionReasons(c, infos.get(String(c.ca_id)), f);
      return `<li class="${ok ? 'ok' : 'fail'}"><span class="check-mark" aria-hidden="true">${ok ? '✓' : '✗'}</span>
        <span><a href="#ca/${num(c.ca_id)}" data-id="${num(c.ca_id)}">${esc(extractCN(c.subject))}</a>${ok ? '' : ` <span class="c-tertiary">— ${esc(reasons.join('; ') || 'left out by this choice')}</span>`}</span></li>`;
    }).join('');

    const empty = count === 0;
    box.innerHTML = `
      <div class="preview-head"><strong>${fmtNum(count)} of ${fmtNum(Number.isFinite(total) ? total : release.certs.length)}</strong> CAs in release${release.releaseId ? ` #${esc(release.releaseId)}` : ''} are included</div>
      ${rows ? `<ul class="check-list">${rows}</ul>` : ''}
      ${empty ? `<div class="message message-error mt-1"><svg class="icon" aria-hidden="true"><use href="#i-x"/></svg><div>No CA in the current release meets this choice, so every download would be an empty trust store. ${f.level !== 'relaxed' ? 'Relaxed includes CAs that can sign for any IP address. <div class="message-actions"><button type="button" class="btn btn-secondary" data-export-level="relaxed">Switch to Relaxed</button></div>' : ''}${f.email ? ' Or turn off the email-only option.' : ''}</div></div>` : ''}`;
    setDownloadsEnabled(!empty);
    setBusy(box, false);
  } catch (e) {
    if (isAbort(e)) return;
    box.innerHTML = failHtml('Could not check which CAs this choice includes.', 'exportPreview');
    setDownloadsEnabled(true);
    setBusy(box, false);
  }
}

function setDownloadsEnabled(enabled) {
  $$('.download-card[data-format]').forEach(a => {
    a.classList.toggle('is-disabled', !enabled);
    if (enabled) a.removeAttribute('aria-disabled');
    else a.setAttribute('aria-disabled', 'true');
  });
}

// ============================================
// PAGINATION
// ============================================

function renderPagination(id, current, total, onChange) {
  const el = $('#' + id);
  if (!el || total <= 1) {
    if (el) el.innerHTML = '';
    return;
  }

  let html = `<button class="pagination-btn" data-page="${current - 1}"${current === 1 ? ' disabled' : ''} aria-label="Previous page">← Prev</button>`;

  const max = 5;
  let start = Math.max(1, current - Math.floor(max / 2));
  let end = Math.min(total, start + max - 1);

  if (end - start < max - 1) {
    start = Math.max(1, end - max + 1);
  }

  if (start > 1) html += '<span class="pagination-info">...</span>';

  for (let i = start; i <= end; i++) {
    html += `<button class="pagination-btn${i === current ? ' active' : ''}" data-page="${i}"${i === current ? ' aria-current="page"' : ''}>${i}</button>`;
  }

  if (end < total) html += '<span class="pagination-info">...</span>';

  html += `<button class="pagination-btn" data-page="${current + 1}"${current === total ? ' disabled' : ''} aria-label="Next page">Next →</button>`;
  html += `<span class="pagination-info">Page ${current} of ${total}</span>`;

  el.innerHTML = html;

  el.querySelectorAll('.pagination-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      if (btn.disabled) return;
      const page = parseInt(btn.dataset.page, 10);
      if (page !== current) onChange(page);
    });
  });
}

// ============================================
// MODAL
// ============================================

let modalReturnFocus = null;
let currentCert = null;

const isModalOpen = () => $('#certModal')?.style.display === 'flex';

// User opened a CA from the list: give it its own history entry (#ca/<id>)
function openCertModal(id) {
  saveScrollPosition();
  history.pushState({ tab: 'certificates', modal: true }, '', '#ca/' + num(id));
  showCertModal(id);
}

function showCertModal(id) {
  const modal = $('#certModal');
  if (!isModalOpen()) {
    modalReturnFocus = document.activeElement;
    modal.style.display = 'flex';
    document.body.style.overflow = 'hidden';
  }
  $('#modalCloseBtn').focus();
  loadCertificateDetails(id);
}

// Hide without touching history (used when the route changes)
function hideCertModal() {
  abortRequest('certDetail');
  if (!isModalOpen()) return;
  $('#certModal').style.display = 'none';
  document.body.style.overflow = '';
  currentCert = null;
  if (modalReturnFocus?.isConnected) modalReturnFocus.focus({ preventScroll: true });
  modalReturnFocus = null;
}

// User closed the dialog: leave #ca/<id> too
function closeCertModal() {
  if (!isModalOpen()) return;
  if (/^#ca\//.test(window.location.hash)) {
    if (history.state?.modal) {
      history.back(); // the hashchange handler hides the dialog
      return;
    }
    history.replaceState({ tab: 'certificates' }, '', '#certificates');
  }
  hideCertModal();
}

// Keep keyboard focus inside the open dialog
function trapModalFocus(e) {
  const focusable = $$('#certModal a[href], #certModal button:not([disabled]), #certModal [tabindex]:not([tabindex="-1"])')
    .filter(el => el.offsetParent !== null);
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  } else if (!$('#certModal').contains(document.activeElement)) {
    e.preventDefault();
    first.focus();
  }
}

function downloadCurrentPem() {
  if (!currentCert?.pem_data) return;
  const name = (extractCN(currentCert.subject).replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '') || 'certificate') + '.pem';
  const url = URL.createObjectURL(new Blob([currentCert.pem_data], { type: 'application/x-pem-file' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function exportStatusHtml(c) {
  const e = c.eligibility_status || {};
  if (e.eligible_for_export) return '<span class="result result-pass">✓ In current exports</span>';
  if (c.status === 'probationary') return '<span class="c-secondary">Not until promoted</span>';
  return `<span class="result result-fail">✗ Excluded</span>${e.reason ? `<div class="kv-note">${esc(e.reason)}</div>` : ''}`;
}

function identityRowHtml(label, value) {
  if (!value) return '';
  return `<div class="id-row"><div class="detail-label">${esc(label)} ${copyBtnHtml(value, label)}</div><div class="detail-value mono">${esc(value)}</div></div>`;
}

function ipScopeNoteHtml(c) {
  const why = '<a href="#faq" data-switch-tab="faq">Why IP addresses are treated differently</a>';
  const scope = c.ip_scope || ((c.name_constraints_ip || []).length ? 'permitted' : 'unconstrained');
  if (scope === 'excluded') return '<p class="constraint-note">All IP addresses are excluded, so this CA can’t issue certificates for any IP address.</p>';
  if (scope === 'permitted') return '<p class="constraint-note">This CA may issue only for the IP ranges listed, each verified through RDAP.</p>';
  return `<p class="constraint-note">No IP ranges are listed and IP addresses aren’t excluded, so this CA is not limited by IP address. ${why}</p>`;
}

async function loadCertificateDetails(id) {
  const content = $('#modalContent');
  const title = $('#modalCertName');

  title.textContent = 'Certificate Details';
  content.innerHTML = spinnerHtml('Loading certificate details...');
  currentCert = null;

  let c;
  try {
    c = await fetchJSON('certDetail', `/api/certificate/${encodeURIComponent(id)}`);
  } catch (e) {
    if (isAbort(e)) return;
    content.innerHTML = e.status === 404 ? errorHtml('This certificate was not found.') : failHtml(`Failed to load certificate: ${e.message}`, `detail:${num(id)}`);
    return;
  }

  currentCert = c;
  title.textContent = extractCN(c.subject);

  const checks = num(c.successful_verification_count ?? c.total_successful_verifications);
  const vProg = Math.min(100, (checks / PROBATION_CHECKS) * 100);
  const days = Math.max(0, Math.floor((Date.now() - new Date(c.created_at).getTime()) / 86400000));
  const dProg = Math.min(100, (days / PROBATION_DAYS) * 100);
  const failures = num(c.consecutive_failures);
  const log = Array.isArray(c.audit_log) ? c.audit_log : [];
  const addedEntry = log.find(l => l.check_type === 'certificate_added');
  const proof = c.inclusion_proof;

  const health = healthBadges(c);
  content.innerHTML = `
    <div class="cert-badges dialog-badges"><span class="badge-slot" id="dialogReleaseBadges"></span>${health.join('')}</div>
    <div class="detail-grid">
      <div class="detail-item"><div class="detail-label">Status</div><div class="detail-value"><span class="status-badge status-${cssToken(c.status)}">${esc(c.status)}</span></div></div>
      <div class="detail-item"><div class="detail-label">Trust store</div><div class="detail-value">${exportStatusHtml(c)}</div></div>
      <div class="detail-item"><div class="detail-label">Failed checks in a row</div><div class="detail-value${failures ? ' c-danger' : ''}">${failures} of ${MAX_CONSECUTIVE_FAILURES}</div></div>
      <div class="detail-item"><div class="detail-label">Enrolled</div><div class="detail-value">${fmtDateTime(c.first_seen || c.created_at)}</div></div>
      <div class="detail-item"><div class="detail-label">Last successful check</div><div class="detail-value">${(c.last_success_at || c.last_verified) ? timeHtml(c.last_success_at || c.last_verified) : 'None yet'}</div></div>
      <div class="detail-item"><div class="detail-label">Next check</div><div class="detail-value">${c.next_verification ? timeHtml(c.next_verification) : 'Pending'}</div></div>
      <div class="detail-item"><div class="detail-label">Checks</div><div class="detail-value">${fmtNum(c.total_successful_verifications)} passed · ${fmtNum(c.total_failed_verifications)} failed</div></div>
      <div class="detail-item"><div class="detail-label">Valid from</div><div class="detail-value">${fmtDate(c.not_before)}</div></div>
      <div class="detail-item"><div class="detail-label">Valid until</div><div class="detail-value">${fmtDate(c.not_after)}</div></div>
    </div>
    ${c.status === 'probationary' ? `
      <div class="eligibility-box${dProg >= 100 && vProg >= 100 ? ' eligible' : ''}">
        <div class="eligibility-title">${dProg >= 100 && vProg >= 100 ? '✓ Ready for promotion' : 'Promotion progress'}</div>
        <div class="progress-row"><span>Time</span><div class="progress-bar"><div class="progress-fill" data-width="${dProg}"></div></div><span>${Math.min(days, PROBATION_DAYS)}/${PROBATION_DAYS} days</span></div>
        <div class="progress-row"><span>Checks</span><div class="progress-bar"><div class="progress-fill" data-width="${vProg}"></div></div><span>${Math.min(checks, PROBATION_CHECKS)}/${PROBATION_CHECKS} passed</span></div>
      </div>
    ` : ''}
    <div class="cert-constraints mb-15">
      <div class="cert-constraints-label">Name Constraints</div>
      <div class="constraint-tags">${constraintTagsHtml(c)}</div>
      ${ipScopeNoteHtml(c)}
    </div>
    <div class="modal-section-title">DNSSEC <span id="dnssecTitleBadge"></span></div>
    <div id="dnssecInfo" class="mb-15">${spinnerHtml('Reading DNS check evidence...')}</div>
    <div class="modal-section-title">Identity</div>
    <div class="id-list mb-15">
      ${identityRowHtml('Subject', c.subject)}
      ${c.issuer && c.issuer !== c.subject ? identityRowHtml('Issuer', c.issuer) : ''}
      ${identityRowHtml('Serial number', c.serial_number)}
      ${c.key ? `<div class="id-row"><div class="detail-label">Key</div><div class="detail-value mono">${esc(keyLabel(c.key))} · ${esc(c.key.signature_algorithm)}</div></div>` : ''}
      ${identityRowHtml('SHA-256 fingerprint', c.fingerprint_sha256)}
      ${identityRowHtml('SHA-512 fingerprint', c.fingerprint_sha512)}
    </div>
    <div class="export-actions mb-15">
      ${c.pem_data ? '<button type="button" class="btn btn-secondary" id="downloadPemBtn"><svg class="icon-sm" aria-hidden="true"><use href="#i-download"/></svg>Download certificate</button>' : ''}
      <a class="btn btn-secondary" href="/api/certificate/${num(c.id)}" target="_blank" rel="noopener"><svg class="icon-sm" aria-hidden="true"><use href="#i-code"/></svg>Raw JSON</a>
    </div>
    ${proof ? `
      <div class="proof-box mb-15">
        <div class="modal-section-title">In the transparency log</div>
        <p class="text-sm c-secondary">The enrollment entry is leaf <strong>#${fmtNum(proof.leafIndex)}</strong> of a ${fmtNum(proof.treeSize)}-entry tree, proven by ${fmtNum((proof.siblings || []).length)} sibling hashes up to root <code>${shortHash(proof.root, 16)}</code>.</p>
        ${addedEntry ? `<a class="text-sm" href="/api/transparency/proof/${num(addedEntry.id)}" target="_blank" rel="noopener">View inclusion proof ↗</a>` : ''}
      </div>` : ''}
    <div class="modal-section-title">History</div>
    <div class="table-wrapper">
      <table class="cert-audit-table stack-table">
        <thead><tr><th>Time</th><th>Event</th><th>Target</th><th>Result</th><th>Log</th></tr></thead>
        <tbody id="certAuditBody"></tbody>
      </table>
      <div id="certAuditPagination" class="audit-pagination"></div>
    </div>`;

  // Widths are set through the CSSOM: a style attribute would need 'unsafe-inline' in the CSP
  content.querySelectorAll('.progress-fill[data-width]').forEach(el => { el.style.width = `${num(el.dataset.width)}%`; });

  // The detail response already carries the full history
  auditPagination.logs = log;
  auditPagination.currentPage = 1;
  renderAuditPage();

  caDnssec(c.id, log).then(s => {
    if (currentCert !== c) return; // the dialog moved on
    $('#dnssecInfo').innerHTML = dnssecSectionHtml(s);
    $('#dnssecTitleBadge').innerHTML = dnssecBadgeHtml(s);
    releaseInfo().then(release => {
      if (currentCert !== c) return;
      $('#dialogReleaseBadges').innerHTML = releaseBadges(c, s, release).join('');
    });
  }).catch(() => {
    if (currentCert === c) $('#dnssecInfo').innerHTML = '<p class="text-sm c-secondary">Could not read the DNS check evidence.</p>';
  });
}

// ============================================
// CERTIFICATE HISTORY (client-side pages)
// ============================================

const auditPagination = {
  logs: [],
  currentPage: 1,
  perPage: 10
};

function renderAuditPage() {
  const tbody = $('#certAuditBody');
  if (!tbody) return;

  const { logs, currentPage, perPage } = auditPagination;

  if (!logs.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No history yet</td></tr>';
    renderAuditPagination();
    return;
  }

  const start = (currentPage - 1) * perPage;
  tbody.innerHTML = logs.slice(start, start + perPage).map(l => `
    <tr>
      <td data-label="Time">${fmtDateTime(l.checked_at)}</td>
      <td data-label="Event">${eventLabelHtml(l)}</td>
      <td data-label="Target" class="cell-target">${entryTargetHtml(l)}</td>
      <td data-label="Result">${eventResultHtml(l)}</td>
      <td data-label="Log">${entryLinksHtml(l)}</td>
    </tr>
  `).join('');

  renderAuditPagination();
}

function renderAuditPagination() {
  const container = $('#certAuditPagination');
  if (!container) return;

  const { logs, currentPage, perPage } = auditPagination;
  const totalPages = Math.ceil(logs.length / perPage);

  if (totalPages <= 1) {
    container.innerHTML = '';
    return;
  }

  container.innerHTML = `
    <div class="pagination-controls">
      <button class="pagination-btn" data-audit-page="${currentPage - 1}" ${currentPage === 1 ? 'disabled' : ''}>Previous</button>
      <span class="pagination-info">Page ${currentPage} of ${totalPages}</span>
      <button class="pagination-btn" data-audit-page="${currentPage + 1}" ${currentPage === totalPages ? 'disabled' : ''}>Next</button>
    </div>
  `;
  container.querySelectorAll('[data-audit-page]').forEach(btn => btn.addEventListener('click', () => {
    if (btn.disabled) return;
    auditPagination.currentPage = parseInt(btn.dataset.auditPage, 10);
    renderAuditPage();
  }));
}

// ============================================
// INITIALIZATION
// ============================================

// Relative times ("5 min ago") are re-rendered every minute while the page is visible
function refreshRelativeTimes() {
  if (document.hidden) return;
  $$('time[datetime]').forEach(t => {
    const text = relTime(t.getAttribute('datetime'));
    if (text && t.textContent !== text) t.textContent = text;
  });
}

function setCopyrightYears() {
  const el = $('#copyrightYears');
  if (!el) return;
  const since = num(el.dataset.since);
  const year = new Date().getFullYear();
  el.textContent = since && year > since ? `${since}–${year}` : String(since || year);
}

document.addEventListener('DOMContentLoaded', () => {
  setCopyrightYears();
  setInterval(refreshRelativeTimes, 60000);
  document.addEventListener('visibilitychange', refreshRelativeTimes);
  initRouter();

  // Warm the cache for the other tabs and fetch live numbers once the page is idle
  window.addEventListener('load', () => whenIdle(() => {
    prefetchAllPartials();
    loadLiveStats();
  }), { once: true });
});
