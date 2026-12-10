/*
 * OpenAuthority: Trust Store list and search
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { controllers, fetchAllCertificates, fetchJSON, finishRequest, isAbort, setBusy, startRequest } from './api.js';
import { healthBadges, keyLabel, releaseBadges, sigHash } from './badges.js';
import { caDnssec, releaseInfo } from './dnssec.js';
import { renderPagination } from './pagination.js';
import { loadedPartials, parseHash } from './router.js';
import { $, PROBATION_CHECKS, constraintTagsHtml, copyBtnHtml, cssToken, esc, extractCN, failHtml, fmtDate, num, timeHtml } from './util.js';
// ============================================
// CERTIFICATES
// ============================================

export let certPage = 1, certTotalPages = 1, certSearch = '';
export let searchTimer;

export function scheduleCertSearch() {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(searchCertificates, 300);
}

// Show one certificate in the Trust Store (e.g. after a duplicate upload)
export function findCertificate(fingerprint) {
  certSearch = fingerprint;
  certPage = 1;
  if (loadedPartials.has('certificates')) {
    $('#certSearch').value = certSearch;
    loadCertificates();
  }
}

export function searchCertificates() {
  clearTimeout(searchTimer);
  const value = $('#certSearch')?.value.trim() || '';
  if (value === certSearch && controllers.certs) return; // same search already running
  certSearch = value;
  certPage = 1;
  loadCertificates();
}

export function probationProgress(c) {
  const checks = num(c.successful_verification_count);
  return `Probationary · ${Math.min(checks, PROBATION_CHECKS)}/${PROBATION_CHECKS} checks`;
}

function statusLabel(c) {
  return c.status === 'probationary' ? probationProgress(c) : c.status === 'active' ? 'Active' : c.status;
}

const statusHtml = (c, short = false) => `<span class="status-badge status-${cssToken(c.status)}"${short && c.status === 'probationary' ? ` title="${esc(statusLabel(c))}"` : ''}>${esc(short && c.status === 'probationary' ? `Probationary ${Math.min(num(c.successful_verification_count), PROBATION_CHECKS)}/${PROBATION_CHECKS}` : statusLabel(c))}</span>`;
const badgesHtml = c => `<span class="cert-badges"><span class="badge-slot" data-release-slot="${num(c.id)}"></span>${healthBadges(c).join('')}</span>`;
const keyText = c => (c.key ? `${keyLabel(c.key)}${sigHash(c.key) ? ` · ${sigHash(c.key)}` : ''}` : '');

// A short fingerprint with a button to copy the whole of it
const fingerprintHtml = c => c.fingerprint_sha256
  ? `<div class="fingerprint"><span class="fingerprint-label">SHA-256</span><code title="${esc(c.fingerprint_sha256)}">${esc(String(c.fingerprint_sha256).slice(0, 16))}…${esc(String(c.fingerprint_sha256).slice(-8))}</code>${copyBtnHtml(c.fingerprint_sha256, 'SHA-256 fingerprint')}</div>`
  : '';

// The names a CA is limited to, at most `max` of them, then a count of the rest
function scopeHtml(c, max) {
  const tags = constraintTagsHtml(c).split('</span>').filter(Boolean).map(t => t + '</span>');
  if (tags.length <= max) return tags.join('');
  return tags.slice(0, max).join('') + `<span class="constraint-more">+${tags.length - max} more</span>`;
}

export function certItemHtml(c) {
  return `<article class="cert-item cert-entry" data-ca="${num(c.id)}">
    <div class="cert-header">
      <div class="cert-title">
        <h2 class="cert-name"><a class="cert-link" href="#ca/${num(c.id)}">${esc(extractCN(c.subject))}</a></h2>
        <div class="cert-subject">${esc(c.subject)}</div>
      </div>
      ${statusHtml(c, true)}
    </div>
    ${badgesHtml(c)}
    <div class="cert-meta">
      <div class="cert-meta-item"><svg class="icon-sm" aria-hidden="true"><use href="#i-cal"/></svg>Valid ${fmtDate(c.not_before)} – ${fmtDate(c.not_after)}</div>
      <div class="cert-meta-item"><svg class="icon-sm" aria-hidden="true"><use href="#i-refresh"/></svg>Last checked ${timeHtml(c.last_check_at)}</div>
      ${c.key ? `<div class="cert-meta-item"><svg class="icon-sm" aria-hidden="true"><use href="#i-lock"/></svg>${esc(keyText(c))}</div>` : ''}
    </div>
    <div class="cert-constraints">
      <div class="constraint-tags">${scopeHtml(c, 6)}</div>
    </div>
    ${fingerprintHtml(c)}
  </article>`;
}

export function certRowHtml(c) {
  return `<tr class="cert-row cert-entry" data-ca-row="${num(c.id)}">
    <td data-label="Name"><a class="cert-link" href="#ca/${num(c.id)}">${esc(extractCN(c.subject))}</a><div class="cell-note mono-sm">${esc(c.subject)}</div></td>
    <td data-label="Status">${statusHtml(c, true)}</td>
    <td data-label="Limited to"><div class="constraint-tags">${scopeHtml(c, 2)}</div></td>
    <td data-label="Checks">${badgesHtml(c)}</td>
    <td data-label="Expires" class="nowrap">${fmtDate(c.not_after)}</td>
    <td data-label="Last check" class="nowrap">${timeHtml(c.last_check_at)}</td>
  </tr>`;
}

function certTableHtml(certs) {
  return `<div class="table-wrapper"><table class="cert-table stack-table">
    <caption class="sr-only">Certificate authorities</caption>
    <thead><tr><th scope="col">Name</th><th scope="col">Status</th><th scope="col">Limited to</th><th scope="col">Checks</th><th scope="col">Expires</th><th scope="col">Last check</th></tr></thead>
    <tbody>${certs.map(certRowHtml).join('')}</tbody>
  </table></div>`;
}

// Filters and sort order. The API has none of these, so a non-default choice
// works on the whole list (fetchAllCertificates) and pages it here.
export const CERT_FILTERS = {
  status: { el: '#certStatus', values: ['all', 'active', 'probationary'], test: (c, v) => c.status === v },
  ip: {
    el: '#certIp', values: ['all', 'bounded', 'unconstrained'],
    test: (c, v) => (v === 'unconstrained' ? c.ip_scope === 'unconstrained' : !!c.ip_scope && c.ip_scope !== 'unconstrained')
  },
  dnssec: { el: '#certDnssec', values: ['all', 'proven'], test: (c, v, release) => release.map.get(String(num(c.id)))?.status === v },
  purpose: { el: '#certPurpose', values: ['all', 'email'], test: c => (c.name_constraints_email || []).length > 0 }
};
export const CERT_SORTS = {
  newest: { label: 'Newest first' },
  name: { label: 'Name (A–Z)', compare: (a, b) => extractCN(a.subject).localeCompare(extractCN(b.subject)) },
  expiry: { label: 'Expiring soonest', compare: (a, b) => new Date(a.not_after) - new Date(b.not_after) }
};
const FILTER_LABELS = { active: 'active only', probationary: 'probationary only', bounded: 'IP-bounded', unconstrained: 'can sign for any IP', proven: 'DNSSEC-proven', email: 'trusted for email' };
const defaultView = () => ({ status: 'all', ip: 'all', dnssec: 'all', purpose: 'all', sort: 'newest' });
export let certView = defaultView();

// Table on wide screens, cards on narrow ones, unless the visitor chose
const LAYOUT_KEY = 'oa-cert-layout';
export let certLayout = 'table';
function savedLayout() {
  const linked = parseHash().params.get('view');
  if (linked === 'table' || linked === 'cards') return linked;
  try {
    const v = localStorage.getItem(LAYOUT_KEY);
    if (v === 'table' || v === 'cards') return v;
  } catch { /* storage unavailable */ }
  return window.matchMedia('(min-width: 760px)').matches ? 'table' : 'cards';
}

const isDefaultView = v => Object.entries(defaultView()).every(([k, d]) => v[k] === d);

function certViewFromHash() {
  const { params } = parseHash();
  const view = defaultView();
  for (const [k, f] of Object.entries(CERT_FILTERS)) if (f.values.includes(params.get(k))) view[k] = params.get(k);
  if (CERT_SORTS[params.get('sort')]) view.sort = params.get('sort');
  return view;
}

function controlsFromView() {
  for (const [k, f] of Object.entries(CERT_FILTERS)) if ($(f.el)) $(f.el).value = certView[k];
  if ($('#certSort')) $('#certSort').value = certView.sort;
}

function renderLayoutButtons() {
  document.querySelectorAll('[data-cert-layout]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.certLayout === certLayout)));
}

export function setCertLayout(layout) {
  if (layout !== 'table' && layout !== 'cards') return;
  certLayout = layout;
  try { localStorage.setItem(LAYOUT_KEY, layout); } catch { /* ignore */ }
  renderLayoutButtons();
  loadCertificates();
}

export function initCertControls() {
  certView = certViewFromHash();
  certLayout = savedLayout();
  renderLayoutButtons();
  controlsFromView();
  const onChange = () => {
    for (const [k, f] of Object.entries(CERT_FILTERS)) certView[k] = $(f.el)?.value || 'all';
    certView.sort = $('#certSort')?.value || 'newest';
    const params = new URLSearchParams();
    for (const [k, d] of Object.entries(defaultView())) if (certView[k] !== d) params.set(k, certView[k]);
    history.replaceState({ ...history.state, tab: 'certificates' }, '', '#certificates' + (params.toString() ? `?${params}` : ''));
    certPage = 1;
    loadCertificates();
  };
  [...Object.values(CERT_FILTERS).map(f => f.el), '#certSort'].forEach(sel => $(sel)?.addEventListener('change', onChange));
}

export function syncCertViewFromHash() {
  const next = certViewFromHash();
  if (Object.keys(next).every(k => next[k] === certView[k])) return;
  certView = next;
  controlsFromView();
  certPage = 1;
  loadCertificates();
}

// One page of CAs: from the API directly, or filtered and sorted from the whole list
async function certPageData() {
  if (isDefaultView(certView)) {
    const params = new URLSearchParams({ page: certPage, limit: 10 });
    if (certSearch) params.append('search', certSearch);
    return fetchJSON('certs', '/api/v2/certificates?' + params);
  }
  const ctrl = startRequest('certs');
  const [list, release] = await Promise.all([fetchAllCertificates(certSearch), certView.dnssec !== 'all' ? releaseInfo() : null]);
  finishRequest('certs', ctrl);
  let all = list;
  for (const [k, f] of Object.entries(CERT_FILTERS)) {
    if (certView[k] !== 'all') all = all.filter(c => f.test(c, certView[k], release));
  }
  const compare = CERT_SORTS[certView.sort].compare;
  if (compare) all = [...all].sort(compare);
  const totalPages = Math.max(1, Math.ceil(all.length / 10));
  return { certificates: all.slice((certPage - 1) * 10, certPage * 10), pagination: { total: all.length, totalPages } };
}

export async function loadCertificates() {
  const list = $('#certList');
  if (!list) return;

  setBusy(list, true, 'Loading certificates...');

  let data;
  try {
    data = await certPageData();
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

  const filters = Object.keys(CERT_FILTERS).filter(k => certView[k] !== 'all').map(k => FILTER_LABELS[certView[k]]);
  $('#certSummary').textContent = (certSearch
    ? `${total.toLocaleString()} match${total === 1 ? '' : 'es'} for “${certSearch}”`
    : `${total.toLocaleString()} certificate ${total === 1 ? 'authority' : 'authorities'}${filters.length ? '' : ' enrolled'}`) + (filters.length ? ` · ${filters.join(' · ')}` : '');

  if (!certs.length) {
    list.innerHTML = '<div class="empty-state"><p>No certificates found.</p></div>';
    $('#certPagination').innerHTML = '';
  } else {
    list.classList.toggle('is-table', certLayout === 'table');
    list.innerHTML = certLayout === 'table' ? certTableHtml(certs) : certs.map(certItemHtml).join('');
    // DNSSEC badges arrive separately, from each CA's latest DNS check evidence
    certs.forEach(c => Promise.all([caDnssec(c.id, null, c.name_constraints_dns || []), releaseInfo()]).then(([d, release]) => {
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
