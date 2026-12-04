/*
 * OpenAuthority: Transparency: tree head, checkpoints, log and filters
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { fetchJSON, isAbort, setBusy } from './api.js';
import { auditPagination } from './dialog.js';
import { exportCaInfo } from './export.js';
import { entryLinksHtml, entryTargetHtml, eventInfo, eventLabelHtml, eventResultHtml } from './log.js';
import { renderPagination } from './pagination.js';
import { parseHash } from './router.js';
import { $, copyBtnHtml, errorHtml, esc, extractCN, failHtml, fmtDateTime, fmtNum, num, safeUrl, shortHash, spinnerHtml, timeHtml } from './util.js';
// ============================================
// TRANSPARENCY
// ============================================

export let auditPage = 1, auditTotalPages = 1;
export let checkpointPage = 1;

export async function loadTreeHead() {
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

export function checkpointHtml(cp) {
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

export async function loadCheckpoints() {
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

export async function loadAuditLog() {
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

export async function verifyAuditLog() {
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

export const LOG_TYPES = {
  all: { label: 'All entries' },
  checks: { label: 'DNS and RDAP checks', match: l => eventInfo(l.check_type).check },
  failures: { label: 'Failed checks', match: l => eventInfo(l.check_type).check && !l.success },
  events: { label: 'Status changes', match: l => !eventInfo(l.check_type).check }
};
export let logFilter = { ca: '', type: 'all' };

export const fmtRange = (page, size, count) => `${((page - 1) * size + 1).toLocaleString()}–${((page - 1) * size + count).toLocaleString()}`;

export function logFilterFromHash() {
  const { params } = parseHash();
  const ca = /^\d+$/.test(params.get('ca') || '') ? params.get('ca') : '';
  const type = LOG_TYPES[params.get('type')] ? params.get('type') : 'all';
  return { ca, type };
}

export async function initLogFilters() {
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

export function syncLogFilterFromHash() {
  const next = logFilterFromHash();
  if (next.ca === logFilter.ca && next.type === logFilter.type) return;
  logFilter = next;
  if ($('#logCa')) $('#logCa').value = next.ca;
  if ($('#logType')) $('#logType').value = next.type;
  auditPage = 1;
  loadAuditLog();
}
