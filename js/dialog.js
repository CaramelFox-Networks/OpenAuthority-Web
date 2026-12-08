/*
 * OpenAuthority: Certificate dialog and its history
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { abortRequest, fetchJSON, isAbort } from './api.js';
import { dnssecBadgeHtml, dnssecSectionHtml, healthBadges, keyLabel, releaseBadges } from './badges.js';
import { caDnssec, releaseInfo } from './dnssec.js';
import { entryLinksHtml, entryTargetHtml, eventLabelHtml, eventResultHtml } from './log.js';
import { saveScrollPosition } from './router.js';
import { $, $$, MAX_CONSECUTIVE_FAILURES, PROBATION_CHECKS, PROBATION_DAYS, constraintTagsHtml, copyBtnHtml, cssToken, errorHtml, esc, extractCN, failHtml, fmtDate, fmtDateTime, fmtNum, num, shortHash, spinnerHtml, timeHtml } from './util.js';
// ============================================
// MODAL
// ============================================

export let modalReturnFocus = null;
export let currentCert = null;

export const isModalOpen = () => $('#certModal')?.style.display === 'flex';

// User opened a CA from the list: give it its own history entry (#ca/<id>)
export function openCertModal(id) {
  saveScrollPosition();
  history.pushState({ tab: 'certificates', modal: true }, '', '#ca/' + num(id));
  showCertModal(id);
}

export function showCertModal(id) {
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
export function hideCertModal() {
  abortRequest('certDetail');
  if (!isModalOpen()) return;
  $('#certModal').style.display = 'none';
  document.body.style.overflow = '';
  currentCert = null;
  if (modalReturnFocus?.isConnected) modalReturnFocus.focus({ preventScroll: true });
  modalReturnFocus = null;
}

// User closed the dialog: leave #ca/<id> too
export function closeCertModal() {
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
export function trapModalFocus(e) {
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

export function downloadCurrentPem() {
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

export function exportStatusHtml(c) {
  const e = c.eligibility_status || {};
  if (e.eligible_for_export) return '<span class="result result-pass">✓ In current exports</span>';
  if (c.status === 'probationary') return '<span class="c-secondary">Not until promoted</span>';
  return `<span class="result result-fail">✗ Excluded</span>${e.reason ? `<div class="kv-note">${esc(e.reason)}</div>` : ''}`;
}

export function identityRowHtml(label, value) {
  if (!value) return '';
  return `<div class="id-row"><div class="detail-label">${esc(label)} ${copyBtnHtml(value, label)}</div><div class="detail-value mono">${esc(value)}</div></div>`;
}

// Re-enrollment: a reissued certificate (same key, narrower constraints) replaces a CA and keeps its history
export function reenrollmentHtml(c, log) {
  if (c.superseded_by) {
    const when = log.find(l => l.check_type === 'certificate_superseded' && num(l.ca_id) === num(c.id))?.checked_at;
    return `<div class="message message-info"><svg class="icon" aria-hidden="true"><use href="#i-refresh"/></svg><div>
      <div class="fw-600">This certificate was replaced${when ? ` on ${fmtDate(when)}` : ''}.</div>
      <div class="text-sm">Its CA re-enrolled with a reissued certificate (same key, narrower or equal constraints), now <a href="#ca/${num(c.superseded_by)}" data-id="${num(c.superseded_by)}">CA #${num(c.superseded_by)}</a>. This one is no longer checked or exported.</div>
    </div></div>`;
  }
  if (c.reenrolled_from) {
    const entry = log.find(l => l.check_type === 'certificate_reenrolled' && num(l.ca_id) === num(c.id));
    const when = entry?.checked_at;
    // A CA re-enrolled while still probationary starts probation over (its log entry says so)
    const restarted = /probation starts over/.test(entry?.details || '');
    return `<div class="message message-info"><svg class="icon" aria-hidden="true"><use href="#i-refresh"/></svg><div>
      <div class="fw-600">Re-enrolled from <a href="#ca/${num(c.reenrolled_from)}" data-id="${num(c.reenrolled_from)}">CA #${num(c.reenrolled_from)}</a>${when ? ` on ${fmtDate(when)}` : ''}.</div>
      <div class="text-sm">The CA replaced its certificate with a reissue using the same key. ${restarted
        ? 'It was still probationary, so its probation started over; its history carried over'
        : 'Its status, probation progress and history carried over'}; entries from the previous certificate are marked below.</div>
    </div></div>`;
  }
  return '';
}

// Feeds a domain owner can follow: every CA whose permitted names reach the domain
export function domainFeedsHtml(c) {
  const domains = [...new Set((c.name_constraints_dns || [])
    .map(d => String(d).trim().toLowerCase().replace(/^\*?\./, ''))
    .filter(d => d && !/[^a-z0-9.-]/.test(d)))];
  if (!domains.length) return '';
  return `<p class="constraint-note">Follow changes for ${domains.map(d =>
    `<code>${esc(d)}</code> (<a href="/api/v2/feeds/domain/${encodeURIComponent(d)}.atom">Atom</a> · <a href="/api/v2/feeds/domain/${encodeURIComponent(d)}.json">JSON</a>)`).join(', ')}: every enrollment and status change of any CA that reaches the domain.</p>`;
}

export function ipScopeNoteHtml(c) {
  const why = '<a href="#faq?q=ip-addresses">Why IP addresses are treated differently</a>';
  const scope = c.ip_scope || ((c.name_constraints_ip || []).length ? 'permitted' : 'unconstrained');
  if (scope === 'excluded') return '<p class="constraint-note">All IP addresses are excluded, so this CA can’t issue certificates for any IP address.</p>';
  if (scope === 'permitted') return '<p class="constraint-note">This CA may issue only for the IP ranges listed, each verified through RDAP.</p>';
  return `<p class="constraint-note">No IP ranges are listed and IP addresses aren’t excluded, so this CA is not limited by IP address. ${why}</p>`;
}

export async function loadCertificateDetails(id) {
  const content = $('#modalContent');
  const title = $('#modalCertName');

  title.textContent = 'Certificate Details';
  content.innerHTML = spinnerHtml('Loading certificate details...');
  currentCert = null;

  let c;
  try {
    c = await fetchJSON('certDetail', `/api/v2/certificate/${encodeURIComponent(id)}`);
  } catch (e) {
    if (isAbort(e)) return;
    content.innerHTML = e.status === 404 ? errorHtml('This certificate was not found.') : failHtml(`Failed to load certificate: ${e.message}`, `detail:${num(id)}`);
    return;
  }

  currentCert = c;
  title.textContent = extractCN(c.subject);

  const checks = num(c.successful_verification_count ?? c.total_successful_verifications);
  const vProg = Math.min(100, (checks / PROBATION_CHECKS) * 100);
  // Probation runs from probation_started_at: enrollment, or a reinstatement after failed checks, which starts it over
  const days = Math.max(0, Math.floor((Date.now() - new Date(c.probation_started_at || c.created_at).getTime()) / 86400000));
  const dProg = Math.min(100, (days / PROBATION_DAYS) * 100);
  const failures = num(c.consecutive_failures);
  const log = Array.isArray(c.audit_log) ? c.audit_log : [];
  const addedEntry = log.find(l => l.check_type === 'certificate_added');
  const proof = c.inclusion_proof;

  const health = healthBadges(c);
  content.innerHTML = `
    ${reenrollmentHtml(c, log)}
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
      ${domainFeedsHtml(c)}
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
      <a class="btn btn-secondary" href="/api/v2/certificate/${num(c.id)}" target="_blank" rel="noopener"><svg class="icon-sm" aria-hidden="true"><use href="#i-code"/></svg>Raw JSON</a>
    </div>
    ${proof ? `
      <div class="proof-box mb-15">
        <div class="modal-section-title">In the transparency log</div>
        <p class="text-sm c-secondary">The enrollment entry is leaf <strong>#${fmtNum(proof.leafIndex)}</strong> of a ${fmtNum(proof.treeSize)}-entry tree, proven by ${fmtNum((proof.siblings || []).length)} sibling hashes up to root <code>${shortHash(proof.root, 16)}</code>.</p>
        ${addedEntry ? `<a class="text-sm" href="/api/v2/transparency/proof/${num(addedEntry.id)}" target="_blank" rel="noopener">View inclusion proof ↗</a>` : ''}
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

export const auditPagination = {
  logs: [],
  currentPage: 1,
  perPage: 10
};

export function renderAuditPage() {
  const tbody = $('#certAuditBody');
  if (!tbody) return;

  const { logs, currentPage, perPage } = auditPagination;

  if (!logs.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No history yet</td></tr>';
    renderAuditPagination();
    return;
  }

  const start = (currentPage - 1) * perPage;
  const ownId = num(currentCert?.id);
  tbody.innerHTML = logs.slice(start, start + perPage).map(l => `
    <tr${ownId && num(l.ca_id) !== ownId ? ' class="prev-cert"' : ''}>
      <td data-label="Time">${fmtDateTime(l.checked_at)}</td>
      <td data-label="Event">${eventLabelHtml(l)}${ownId && num(l.ca_id) !== ownId ? `<div class="cell-note">Previous certificate (<a href="#ca/${num(l.ca_id)}" data-id="${num(l.ca_id)}">CA #${num(l.ca_id)}</a>)</div>` : ''}</td>
      <td data-label="Target" class="cell-target">${entryTargetHtml(l)}</td>
      <td data-label="Result">${eventResultHtml(l)}</td>
      <td data-label="Log">${entryLinksHtml(l)}</td>
    </tr>
  `).join('');

  renderAuditPagination();
}

export function renderAuditPagination() {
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
