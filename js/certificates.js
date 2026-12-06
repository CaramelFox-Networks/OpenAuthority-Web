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
import { $, PROBATION_CHECKS, constraintTagsHtml, cssToken, esc, extractCN, failHtml, fmtDate, num, timeHtml } from './util.js';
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

export function certItemHtml(c) {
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

// Status filter and sort order. The API has neither, so a non-default choice
// works on the whole list (fetchAllCertificates) and pages it here.
export const CERT_STATUSES = { all: 'All statuses', active: 'Active', probationary: 'Probationary' };
export const CERT_SORTS = {
  newest: { label: 'Newest first' },
  name: { label: 'Name (A–Z)', compare: (a, b) => extractCN(a.subject).localeCompare(extractCN(b.subject)) },
  expiry: { label: 'Expiring soonest', compare: (a, b) => new Date(a.not_after) - new Date(b.not_after) }
};
export let certView = { status: 'all', sort: 'newest' };

function certViewFromHash() {
  const { params } = parseHash();
  return {
    status: CERT_STATUSES[params.get('status')] ? params.get('status') : 'all',
    sort: CERT_SORTS[params.get('sort')] ? params.get('sort') : 'newest'
  };
}

export function initCertControls() {
  certView = certViewFromHash();
  const status = $('#certStatus');
  const sort = $('#certSort');
  if (!status || !sort) return;
  status.value = certView.status;
  sort.value = certView.sort;
  const onChange = () => {
    certView = { status: status.value, sort: sort.value };
    const params = new URLSearchParams();
    if (certView.status !== 'all') params.set('status', certView.status);
    if (certView.sort !== 'newest') params.set('sort', certView.sort);
    history.replaceState({ ...history.state, tab: 'certificates' }, '', '#certificates' + (params.toString() ? `?${params}` : ''));
    certPage = 1;
    loadCertificates();
  };
  status.addEventListener('change', onChange);
  sort.addEventListener('change', onChange);
}

export function syncCertViewFromHash() {
  const next = certViewFromHash();
  if (next.status === certView.status && next.sort === certView.sort) return;
  certView = next;
  if ($('#certStatus')) $('#certStatus').value = next.status;
  if ($('#certSort')) $('#certSort').value = next.sort;
  certPage = 1;
  loadCertificates();
}

// One page of CAs: from the API directly, or filtered and sorted from the whole list
async function certPageData() {
  if (certView.status === 'all' && certView.sort === 'newest') {
    const params = new URLSearchParams({ page: certPage, limit: 10 });
    if (certSearch) params.append('search', certSearch);
    return fetchJSON('certs', '/api/v2/certificates?' + params);
  }
  const ctrl = startRequest('certs');
  let all = await fetchAllCertificates(certSearch);
  finishRequest('certs', ctrl);
  if (certView.status !== 'all') all = all.filter(c => c.status === certView.status);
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

  const filtered = certView.status !== 'all' ? ` · ${CERT_STATUSES[certView.status].toLowerCase()} only` : '';
  $('#certSummary').textContent = (certSearch
    ? `${total.toLocaleString()} match${total === 1 ? '' : 'es'} for “${certSearch}”`
    : `${total.toLocaleString()} certificate ${total === 1 ? 'authority' : 'authorities'} ${certView.status === 'all' ? 'enrolled' : ''}`.trim()) + filtered;

  if (!certs.length) {
    list.innerHTML = '<div class="empty-state"><p>No certificates found.</p></div>';
    $('#certPagination').innerHTML = '';
  } else {
    list.innerHTML = certs.map(certItemHtml).join('');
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
