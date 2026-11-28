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

const spinnerHtml = text => `<div class="loading"><div class="spinner"></div>${esc(text)}</div>`;
const passFailHtml = ok => ok
  ? '<span style="color:var(--success)">✓ Passed</span>'
  : '<span style="color:var(--danger)">✗ Failed</span>';

function constraintTagsHtml(c) {
  return (c.name_constraints_dns || []).map(d => `<span class="constraint-tag">DNS: ${esc(d)}</span>`).join('') +
    (c.name_constraints_ip || []).map(ip => `<span class="constraint-tag">IP: ${esc(ip)}</span>`).join('');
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

async function fetchJSON(key, url, { allowErrorStatus = false } = {}) {
  controllers[key]?.abort();
  const ctrl = new AbortController();
  controllers[key] = ctrl;

  const res = await fetch(url, { signal: ctrl.signal });
  let data = null;
  try { data = await res.json(); } catch (e) { if (isAbort(e)) throw e; }

  if (ctrl.signal.aborted) throw new DOMException('Aborted', 'AbortError');
  if (controllers[key] === ctrl) delete controllers[key];

  if (!res.ok && !(allowErrorStatus && data)) {
    throw new Error(data?.error || `Request failed (${res.status})`);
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

// ============================================
// STATE
// ============================================

let certPage = 1, certTotalPages = 1, certSearch = '';
let auditPage = 1, auditTotalPages = 1;
const loadedPartials = new Set(['home']);

// Tab titles for SEO/UX
const tabTitles = {
  home: 'OpenAuthority',
  upload: 'Enroll CA | OpenAuthority',
  certificates: 'Trust Store | OpenAuthority',
  audit: 'Audit Log | OpenAuthority',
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
      id = 'dl-pem';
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
      container.innerHTML = '<div class="empty-state"><p>Failed to load content.</p></div>';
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
      loadCertificates();
      break;
    case 'audit':
      loadAuditLog();
      break;
    case 'export':
      highlightRecommendedDownload();
      initPlatformTabs();
      break;
    case 'faq':
      initFaq();
      break;
  }
}

// ============================================
// ROUTING (Hash-based)
// ============================================

function getTabFromHash() {
  const hash = window.location.hash.slice(1) || 'home';
  return validTabs.includes(hash) ? hash : 'home';
}

function initRouter() {
  // Handle initial page load
  const initialTab = getTabFromHash();
  switchTab(initialTab);

  // Handle browser back/forward buttons: return to where the user was on
  // that tab. The browser's own restoration runs before the tab is visible
  // (when the page is still too short), so it is done by hand instead.
  if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
  window.addEventListener('hashchange', () => {
    const tab = getTabFromHash();
    switchTab(tab, { restoreScrollY: history.state?.scrollY ?? 0 });
  });
}

// Tab switching with routing
async function switchTab(tabName, { restoreScrollY = null } = {}) {
  // Validate tab name
  if (!validTabs.includes(tabName)) {
    tabName = 'home';
  }

  // Update URL hash (without triggering hashchange if already correct)
  const targetHash = tabName === 'home' ? '' : tabName;
  const currentHash = window.location.hash.slice(1);

  if (currentHash !== targetHash) {
    // Use replaceState to avoid polluting history on programmatic switches
    const newUrl = tabName === 'home'
      ? window.location.pathname + window.location.search
      : '#' + tabName;
    history.replaceState({ tab: tabName }, '', newUrl);
  }

  // Update page title
  document.title = tabTitles[tabName] || 'OpenAuthority';

  // Leaving the current view (including via Back) closes any open dialog/menu
  if ($('#certModal')?.style.display !== 'none') closeCertModal();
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

function navigateTo(tabName) {
  setNavOpen(false);
  // Remember where the user was, so Back can return them there
  history.replaceState({ ...history.state, tab: getTabFromHash(), scrollY: window.scrollY }, '');
  // Use pushState for user-initiated navigation (enables back button)
  const newUrl = tabName === 'home' ? window.location.pathname : '#' + tabName;
  history.pushState({ tab: tabName }, '', newUrl);
  switchTab(tabName);
}

// ============================================
// EVENT DELEGATION
// ============================================

document.addEventListener('click', e => {
  // Mobile menu button
  if (e.target.closest('.nav-toggle')) {
    setNavOpen($('.nav-toggle').getAttribute('aria-expanded') !== 'true');
    return;
  }

  // Close the mobile menu when tapping outside the header
  if (!e.target.closest('.site-header')) setNavOpen(false);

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
    $$('.faq-item').forEach(i => i.classList.remove('open'));
    if (!wasOpen) item.classList.add('open');
    return;
  }

  // Cert item click
  const certItem = e.target.closest('.cert-item[data-id]');
  if (certItem) {
    openCertModal(certItem.dataset.id);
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
});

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
    closeCertModal();
    setNavOpen(false);
  }
  if (e.key === 'Enter' && e.target.matches('#certSearch')) searchCertificates();
});

// Search as the user types (debounced)
let searchTimer;
document.addEventListener('input', e => {
  if (!e.target.matches('#certSearch')) return;
  clearTimeout(searchTimer);
  searchTimer = setTimeout(searchCertificates, 300);
});

// ============================================
// UPLOAD FUNCTIONALITY
// ============================================

function initUpload() {
  const dropZone = $('#dropZone');
  const fileInput = $('#certFile');
  const submitBtn = $('#submitBtn');
  const form = $('#uploadForm');
  const msg = $('#message');

  if (!dropZone) return;

  dropZone.addEventListener('click', () => fileInput.click());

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

  function updateFileDisplay() {
    if (fileInput.files.length) {
      dropZone.querySelector('.upload-title').textContent = fileInput.files[0].name;
      dropZone.querySelector('.upload-hint').textContent = 'Ready to upload';
      submitBtn.disabled = false;
    }
  }

  form.addEventListener('submit', async e => {
    e.preventDefault();
    submitBtn.disabled = true;
    submitBtn.innerHTML = '<div class="spinner" style="margin-right:.5rem"></div>Verifying...';
    msg.innerHTML = '';

    const fd = new FormData();
    fd.append('certificate', fileInput.files[0]);

    try {
      const res = await fetch('/api/upload', { method: 'POST', body: fd });
      let data = {};
      try { data = await res.json(); } catch { /* non-JSON response */ }

      msg.innerHTML = res.ok
        ? `<div class="message message-success"><svg class="icon"><use href="#i-check"/></svg><span>${esc(data.message || 'Certificate uploaded.')}</span></div>`
        : `<div class="message message-error"><svg class="icon"><use href="#i-x"/></svg><span>${esc(data.error || `Upload failed (${res.status})`)}</span></div>`;

      if (res.ok) {
        fileInput.value = '';
        dropZone.querySelector('.upload-title').textContent = 'Drop your CA certificate here';
        dropZone.querySelector('.upload-hint').textContent = 'or click to browse';
      }
    } catch (err) {
      msg.innerHTML = `<div class="message message-error"><span>Upload failed: ${esc(err.message)}</span></div>`;
    }

    submitBtn.disabled = false;
    submitBtn.textContent = 'Verify & Enroll CA';
  });
}

function initPlatformTabs() {
  /* Already handled by event delegation */
}

function initFaq() {
  /* Already handled by event delegation */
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

function certItemHtml(c) {
  let statusDisplay = c.status;

  if (c.status === 'probationary') {
    const end = new Date(new Date(c.created_at).getTime() + 7 * 24 * 60 * 60 * 1000);
    const days = Math.ceil((end - Date.now()) / (24 * 60 * 60 * 1000));
    statusDisplay = `Probationary • ${days}d left`;
  } else if (c.status === 'active') {
    statusDisplay = 'Active';
  }

  return `<div class="cert-item" data-id="${esc(c.id)}" title="Click to view details">
    <div class="cert-header">
      <div>
        <div class="cert-name">${esc(extractCN(c.subject))}</div>
        <div class="cert-subject">${esc(c.subject)}</div>
      </div>
      <span class="status-badge status-${cssToken(c.status)}">${esc(statusDisplay)}</span>
    </div>
    <div class="cert-meta">
      <div class="cert-meta-item"><svg class="icon-sm"><use href="#i-cal"/></svg>Valid: ${fmtDate(c.not_before)} – ${fmtDate(c.not_after)}</div>
      <div class="cert-meta-item"><svg class="icon-sm"><use href="#i-refresh"/></svg>Verified: ${fmtDateTime(c.last_check_at)}</div>
    </div>
    <div class="cert-constraints">
      <div class="cert-constraints-label">Name Constraints</div>
      <div class="constraint-tags">${constraintTagsHtml(c)}</div>
    </div>
    <div class="fingerprint"><strong>SHA-512:</strong> ${esc(c.fingerprint_sha512)}</div>
  </div>`;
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
    list.innerHTML = '<div class="empty-state"><p>Failed to load certificates.</p></div>';
    $('#certPagination').innerHTML = '';
    setBusy(list, false);
    return;
  }

  certTotalPages = num(data.pagination?.totalPages) || 1;
  const certs = data.certificates || [];

  if (!certs.length) {
    list.innerHTML = '<div class="empty-state"><p>No certificates found.</p></div>';
    $('#certPagination').innerHTML = '';
  } else {
    list.innerHTML = certs.map(certItemHtml).join('');
    renderPagination('certPagination', certPage, certTotalPages, p => {
      certPage = p;
      loadCertificates();
    });
  }
  setBusy(list, false);
}

// ============================================
// AUDIT LOG
// ============================================

async function loadAuditLog() {
  const log = $('#auditLog');
  if (!log) return;

  setBusy(log, true, 'Loading audit log...');

  let data;
  try {
    data = await fetchJSON('audit', `/api/audit?page=${num(auditPage)}&limit=10`);
  } catch (e) {
    if (isAbort(e)) return;
    log.innerHTML = '<div class="empty-state"><p>Failed to load audit log.</p></div>';
    $('#auditPagination').innerHTML = '';
    setBusy(log, false);
    return;
  }

  auditTotalPages = num(data.pagination?.totalPages) || 1;
  const logs = data.logs || [];

  if (!logs.length) {
    log.innerHTML = '<div class="empty-state"><p>No verification logs yet.</p></div>';
    $('#auditPagination').innerHTML = '';
  } else {
    log.innerHTML = '<div class="table-wrapper"><table class="audit-table stack-table"><thead><tr><th>Time</th><th>Subject</th><th>Type</th><th>Target</th><th>Result</th><th>Leaf Hash</th></tr></thead><tbody>' +
      logs.map(l => `<tr>
        <td data-label="Time">${fmtDateTime(l.checked_at)}</td>
        <td data-label="Subject">${esc(extractCN(l.subject))}</td>
        <td data-label="Type">${esc(String(l.check_type ?? '').toUpperCase())}</td>
        <td data-label="Target" style="font-family:var(--font-mono);font-size:.75rem">${esc(l.target)}</td>
        <td data-label="Result">${passFailHtml(l.success)}</td>
        <td data-label="Leaf Hash" style="font-family:var(--font-mono);font-size:.625rem">${l.leaf_hash ? esc(String(l.leaf_hash).substring(0, 12)) + '...' : 'N/A'}</td>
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
    div.innerHTML = `<div class="message message-error"><span>Verification failed: ${esc(e.message)}</span></div>`;
    return;
  }

  const local = data.localIntegrity || {};
  const merkle = data.merkleTree || {};
  const rekor = data.externalAnchors?.rekor || {};
  const rekorResults = rekor.results || [];

  if (data.valid) {
    let details = `<strong>${num(local.entriesVerified)}/${num(local.totalEntries)}</strong> entries verified`;

    if (num(merkle.currentTreeSize) > 0) {
      details += ` • Merkle root: <code>${esc(String(merkle.computedRoot ?? '').substring(0, 12))}...</code>`;
    }

    if (num(rekor.total) > 0) {
      details += ` • <strong>${num(rekor.verified)}/${num(rekor.total)}</strong> Rekor anchors confirmed`;
    }

    div.innerHTML = `<div class="message message-success">
      <svg class="icon"><use href="#i-check"/></svg>
      <div>
        <div style="font-weight:600;margin-bottom:.25rem">${esc(data.summary)}</div>
        <div style="font-size:.875rem;opacity:.9">${details}</div>
        ${rekorResults.length > 0 ?
          `<div style="margin-top:.5rem;font-size:.75rem">
            ${rekorResults.map(r =>
              `<a href="${esc(safeUrl(r.searchUrl))}" target="_blank" rel="noopener noreferrer" style="color:inherit;margin-right:1rem">
                ${r.valid ? '✓' : '✗'} Rekor: ${esc(String(r.uuid ?? '').substring(0, 16))}...
              </a>`
            ).join('')}
          </div>` : ''}
      </div>
    </div>`;
  } else {
    const errorMsg = local.error || merkle.error || data.error || 'Unknown error';
    div.innerHTML = `<div class="message message-error">
      <svg class="icon"><use href="#i-x"/></svg>
      <div>
        <div style="font-weight:600;margin-bottom:.25rem">${esc(data.summary || 'Verification failed')}</div>
        <div style="font-size:.875rem">${esc(errorMsg)}</div>
      </div>
    </div>`;
  }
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

  let html = `<button class="pagination-btn" data-page="${current - 1}"${current === 1 ? ' disabled' : ''}>← Prev</button>`;

  const max = 5;
  let start = Math.max(1, current - Math.floor(max / 2));
  let end = Math.min(total, start + max - 1);

  if (end - start < max - 1) {
    start = Math.max(1, end - max + 1);
  }

  if (start > 1) html += '<span class="pagination-info">...</span>';

  for (let i = start; i <= end; i++) {
    html += `<button class="pagination-btn${i === current ? ' active' : ''}" data-page="${i}">${i}</button>`;
  }

  if (end < total) html += '<span class="pagination-info">...</span>';

  html += `<button class="pagination-btn" data-page="${current + 1}"${current === total ? ' disabled' : ''}>Next →</button>`;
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

function openCertModal(id) {
  $('#certModal').style.display = 'flex';
  document.body.style.overflow = 'hidden';
  loadCertificateDetails(id);
}

function closeCertModal() {
  abortRequest('certDetail');
  abortRequest('certAudit');
  $('#certModal').style.display = 'none';
  document.body.style.overflow = '';
}

async function loadCertificateDetails(id) {
  const content = $('#modalContent');
  const title = $('#modalCertName');

  // A different certificate may have been open before; clear its audit rows
  abortRequest('certAudit');
  title.textContent = 'Certificate Details';
  content.innerHTML = spinnerHtml('Loading certificate details...');

  let c;
  try {
    c = await fetchJSON('certDetail', `/api/certificate/${encodeURIComponent(id)}`);
  } catch (e) {
    if (isAbort(e)) return;
    content.innerHTML = `<div class="message message-error"><span>Failed to load certificate: ${esc(e.message)}</span></div>`;
    return;
  }

  title.textContent = extractCN(c.subject);

  const needed = 28;
  const verifications = num(c.total_successful_verifications);
  const vProg = Math.min(100, (verifications / needed) * 100);
  const days = Math.floor((Date.now() - new Date(c.created_at).getTime()) / (24 * 60 * 60 * 1000));
  const dProg = Math.min(100, (days / 7) * 100);
  const eligible = c.eligibility_status?.eligible_for_export || c.status === 'active';

  content.innerHTML = `
    <div class="detail-grid">
      <div class="detail-item"><div class="detail-label">Status</div><div class="detail-value"><span class="status-badge status-${cssToken(c.status)}">${esc(c.status)}</span></div></div>
      <div class="detail-item"><div class="detail-label">First Seen</div><div class="detail-value">${fmtDateTime(c.created_at)}</div></div>
      <div class="detail-item"><div class="detail-label">Last Verified</div><div class="detail-value">${fmtDateTime(c.last_check_at)}</div></div>
      <div class="detail-item"><div class="detail-label">Next Verification</div><div class="detail-value">${c.next_verification ? fmtDateTime(c.next_verification) : 'Pending'}</div></div>
      <div class="detail-item"><div class="detail-label">Valid From</div><div class="detail-value">${fmtDate(c.not_before)}</div></div>
      <div class="detail-item"><div class="detail-label">Valid Until</div><div class="detail-value">${fmtDate(c.not_after)}</div></div>
    </div>
    ${c.status === 'probationary' ? `
      <div class="eligibility-box${eligible ? ' eligible' : ''}">
        <div class="eligibility-title">${eligible ? '✓ Eligible for Promotion' : '⏳ Promotion Progress'}</div>
        <div class="eligibility-details">
          <strong>Time requirement:</strong> ${days}/7 days (${Math.round(dProg)}%)<br>
          <strong>Verification requirement:</strong> ${verifications}/${needed} checks (${Math.round(vProg)}%)
        </div>
        <div class="progress-bar"><div class="progress-fill" style="width:${Math.min(dProg, vProg)}%"></div></div>
      </div>
    ` : ''}
    <div class="cert-constraints mb-15">
      <div class="cert-constraints-label">Name Constraints</div>
      <div class="constraint-tags">${constraintTagsHtml(c)}</div>
    </div>
    <div class="detail-item mb-15"><div class="detail-label">Subject</div><div class="detail-value mono">${esc(c.subject)}</div></div>
    <div class="detail-item mb-15"><div class="detail-label">SHA-512 Fingerprint</div><div class="detail-value mono">${esc(c.fingerprint_sha512)}</div></div>
    <div class="modal-section-title">Verification History</div>
    <div class="table-wrapper">
      <table class="cert-audit-table stack-table">
        <thead><tr><th>Time</th><th>Type</th><th>Target</th><th>Result</th></tr></thead>
        <tbody id="certAuditBody"><tr><td colspan="4" style="text-align:center;color:var(--text-secondary)">Loading...</td></tr></tbody>
      </table>
      <div id="certAuditPagination" class="audit-pagination"></div>
    </div>`;

  loadCertificateAudit(id);
}

// ============================================
// AUDIT PAGINATION STATE
// ============================================

const auditPagination = {
  logs: [],
  currentPage: 1,
  perPage: 10
};

// ============================================
// LOAD AUDIT
// ============================================

async function loadCertificateAudit(id) {
  const tbody = $('#certAuditBody');
  if (!tbody) return;

  let data;
  try {
    data = await fetchJSON('certAudit', `/api/certificate/${encodeURIComponent(id)}/audit`);
  } catch (e) {
    if (isAbort(e)) return;
    tbody.innerHTML = `
      <tr>
        <td colspan="4" style="color:var(--danger)">
          Failed to load audit history
        </td>
      </tr>
    `;
    return;
  }

  if (!data.logs?.length) {
    tbody.innerHTML = `
      <tr>
        <td colspan="4" style="text-align:center;color:var(--text-secondary)">
          No verification history yet
        </td>
      </tr>
    `;
    return;
  }

  // Store logs
  auditPagination.logs = data.logs;
  auditPagination.currentPage = 1;

  // Render first page
  renderAuditPage();
}

// ============================================
// RENDER PAGE
// ============================================

function renderAuditPage() {
  const tbody = $('#certAuditBody');

  if (!tbody) return;

  const { logs, currentPage, perPage } = auditPagination;

  const start = (currentPage - 1) * perPage;
  const end = start + perPage;

  const pageLogs = logs.slice(start, end);

  tbody.innerHTML = pageLogs.map(l => `
    <tr>
      <td data-label="Time">${fmtDateTime(l.checked_at)}</td>
      <td data-label="Type">${esc(String(l.check_type ?? '').toUpperCase())}</td>
      <td data-label="Target" style="font-family:var(--font-mono);font-size:.6875rem">
        ${esc(l.target)}
      </td>
      <td data-label="Result">
        ${passFailHtml(l.success)}
      </td>
    </tr>
  `).join('');

  renderAuditPagination();
}

// ============================================
// RENDER PAGINATION CONTROLS
// ============================================

function renderAuditPagination() {
  const container = $('#certAuditPagination');

  if (!container) return;

  const { logs, currentPage, perPage } = auditPagination;

  const totalPages = Math.ceil(logs.length / perPage);

  // Hide pagination if only 1 page
  if (totalPages <= 1) {
    container.innerHTML = '';
    return;
  }

  container.innerHTML = `
    <div class="pagination-controls">
      <button
        class="pagination-btn"
        ${currentPage === 1 ? 'disabled' : ''}
        onclick="changeAuditPage(${currentPage - 1})"
      >
        Previous
      </button>

      <span class="pagination-info">
        Page ${currentPage} of ${totalPages}
      </span>

      <button
        class="pagination-btn"
        ${currentPage === totalPages ? 'disabled' : ''}
        onclick="changeAuditPage(${currentPage + 1})"
      >
        Next
      </button>
    </div>
  `;
}

// ============================================
// CHANGE PAGE
// ============================================

function changeAuditPage(page) {
  auditPagination.currentPage = page;
  renderAuditPage();
}

// ============================================
// INITIALIZATION
// ============================================

document.addEventListener('DOMContentLoaded', () => {
  initRouter();
  highlightRecommendedDownload();

  // Warm the cache for the other tabs once the page is idle
  const whenIdle = window.requestIdleCallback || (cb => setTimeout(cb, 1500));
  window.addEventListener('load', () => whenIdle(prefetchAllPartials), { once: true });
});
