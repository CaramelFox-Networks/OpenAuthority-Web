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
import { exportCaInfo } from './export.js';
import { entryLinksHtml, entryTargetHtml, eventInfo, eventLabelHtml, eventResultHtml } from './log.js';
import { renderPagination } from './pagination.js';
import { parseHash } from './router.js';
import { $, copyBtnHtml, errorHtml, esc, extractCN, failHtml, fmtDateTime, fmtNum, num, safeUrl, shortHash, spinnerHtml, timeHtml } from './util.js';
// ============================================
// TRANSPARENCY
// ============================================

export let auditPage = 1, auditTotalPages = 1;

// The section menu marks the section being read: the last one whose top has passed just below the header
let auditNavFrame = 0;
function markAuditSection() {
  auditNavFrame = 0;
  const links = [...document.querySelectorAll('#audit .section-nav [data-jump]')];
  if (!links.length || !document.getElementById('audit')?.classList.contains('active')) return;
  const line = (document.querySelector('.site-header')?.offsetHeight || 60) + 120;
  let current = links[0];
  for (const l of links) {
    const top = document.getElementById(l.dataset.jump)?.getBoundingClientRect().top;
    if (top !== undefined && top <= line) current = l;
  }
  // At the bottom of the page the last section is the one being read
  if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) current = links[links.length - 1];
  links.forEach(l => (l === current ? l.setAttribute('aria-current', 'true') : l.removeAttribute('aria-current')));
}
let auditNavBound = false;
export function initAuditNav() {
  if (!auditNavBound) {
    auditNavBound = true;
    window.addEventListener('scroll', () => { if (!auditNavFrame) auditNavFrame = requestAnimationFrame(markAuditSection); }, { passive: true });
  }
  markAuditSection();
}

export let checkpointPage = 1;

export async function loadTreeHead() {
  const box = $('#treeHead');
  if (!box) return;
  let h;
  try {
    h = await fetchJSON('treeHead', '/api/v2/transparency/tree-head');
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
    <div class="kv"><div class="detail-label">Signature</div><div class="kv-value">${sigLabel(h.signature, h.signatures, h.signatureAlgorithm)}</div>
      <div class="kv-note">${h.signatures ? 'Hybrid: Ed25519 and post-quantum ML-DSA-65, both must verify' : esc(h.canonicalization || '')}</div></div>
    <div class="kv kv-wide"><div class="detail-label">Root hash ${copyBtnHtml(h.rootHash || '', 'root hash')}</div><code class="kv-hash">${esc(h.rootHash)}</code></div>`;
}

// Which key signed a checkpoint or tree head. From the key transition on, the log signs with
// Ed25519 + ML-DSA-65 together; the transition checkpoint itself is also cross-signed with P-256.
export function sigLabel(p256, hybrid, algorithm) {
  if (hybrid && p256) return 'Ed25519 + ML-DSA-65, cross-signed P-256';
  if (hybrid) return 'Ed25519 + ML-DSA-65';
  if (p256) return esc(algorithm || 'ECDSA P-256');
  return 'Unsigned';
}

export function checkpointHtml(cp) {
  const anchors = Array.isArray(cp.external_anchors) ? cp.external_anchors : [];
  const rfc3161 = anchors.find(a => a?.type === 'rfc3161');
  const badges = [];
  if (cp.signatures && cp.signature) {
    badges.push('<span class="anchor-badge ok key-transition" title="The first checkpoint signed with the hybrid keys, also signed with the old P-256 key so the change of keys is itself signed">Key transition</span>');
  }
  badges.push(cp.signatures
    ? '<span class="anchor-badge ok" title="Signed with Ed25519 and the post-quantum ML-DSA-65; both must verify">Ed25519 + ML-DSA-65</span>'
    : cp.signature
      ? '<span class="anchor-badge ok" title="Signed with the log’s ECDSA P-256 key">P-256</span>'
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
      <a class="checkpoint-id" href="/api/v2/transparency/checkpoint/${num(cp.id)}" target="_blank" rel="noopener">#${num(cp.id)}</a>
      <span class="checkpoint-size">${fmtNum(cp.tree_size)} entries</span>
      <span class="checkpoint-time">${timeHtml(cp.timestamp)}</span>
    </div>
    <div class="checkpoint-root"><span class="c-tertiary">root</span> <code>${shortHash(cp.root_hash, 24)}</code></div>
    <div class="anchor-badges">${badges.join('')}</div>
    ${checkpointDetailsHtml(cp)}
  </div>`;
}

// The checkpoint's C2SP signed note and its stored consistency proof, when present
function checkpointDetailsHtml(cp) {
  const parts = [];
  if (cp.note) {
    parts.push(`<details class="cp-details"><summary>Signed note</summary>
      <div class="fp-head"><span class="detail-label">C2SP signed note</span>${copyBtnHtml(cp.note, `signed note of checkpoint ${num(cp.id)}`)}</div>
      <pre class="code-block" tabindex="0">${esc(cp.note)}</pre></details>`);
  }
  const proof = cp.consistency_proof && typeof cp.consistency_proof === 'object' ? cp.consistency_proof : null;
  const p = proof?.proof || proof;
  if (p && (p.oldSize || proof.from_tree_size)) {
    const from = num(proof.from_tree_size ?? p.oldSize), to = num(proof.to_tree_size ?? p.newSize);
    parts.push(`<details class="cp-details"><summary>Consistency proof ${fmtNum(from)} → ${fmtNum(to)}</summary>
      <p class="kv-note">${fmtNum((p.proof || []).length)} hashes prove the tree at ${fmtNum(to)} entries extends the tree at ${fmtNum(from)}.
      <a href="/api/v2/transparency/consistency?oldSize=${from}&newSize=${to}" target="_blank" rel="noopener">Proof JSON</a></p></details>`);
  }
  return parts.join('');
}

// ---- Consistency proofs between any two sizes ----

export function initConsistencyForm(checkpoints = []) {
  const form = $('#consistencyForm');
  if (!form) return;
  if (checkpoints.length >= 2 && !$('#oldSize').value) {
    $('#oldSize').value = num(checkpoints[1].tree_size);
    $('#newSize').value = num(checkpoints[0].tree_size);
  }
  if (form.dataset.ready) return;
  form.dataset.ready = '1';
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const out = $('#consistencyResult');
    const oldSize = num($('#oldSize').value), newSize = num($('#newSize').value);
    if (!oldSize || !newSize || oldSize > newSize) {
      out.innerHTML = errorHtml('Choose an earlier size that is no larger than the later size.');
      return;
    }
    out.innerHTML = spinnerHtml('Fetching the proof...');
    try {
      const data = await fetchJSON('consistency', `/api/v2/transparency/consistency?oldSize=${oldSize}&newSize=${newSize}`);
      const p = data.proof || {};
      out.innerHTML = `<div class="message message-success"><svg class="icon" aria-hidden="true"><use href="#i-check"/></svg><div>
        <div class="fw-600">The tree at ${fmtNum(p.newSize ?? newSize)} entries contains the tree at ${fmtNum(p.oldSize ?? oldSize)} entries.</div>
        <div class="text-sm">${fmtNum((p.proof || []).length)} proof hashes link the roots <code>${shortHash(p.oldRoot, 16)}</code> → <code>${shortHash(p.newRoot, 16)}</code>.
        <a href="/api/v2/transparency/consistency?oldSize=${oldSize}&newSize=${newSize}" target="_blank" rel="noopener">Proof JSON</a> to check it yourself.</div>
      </div></div>`;
    } catch (err) {
      if (isAbort(err)) return;
      out.innerHTML = errorHtml(err.message || 'Could not get the proof.');
    }
  });
}

// The log's signing keys: the P-256 key, and the hybrid Ed25519 + ML-DSA-65 keys that sign
// from the key transition on, plus the verifier keys for the mirror's signed notes
export async function loadNoteKey() {
  const box = $('#noteKey');
  if (!box) return;
  let k;
  try { k = await fetchJSON('noteKey', '/api/v2/public-key'); } catch { return; /* optional */ }
  const lk = k.logKeys;
  const t = k.keyTransition;
  const keyRow = (label, value, what) => value ? `<div class="log-key">
      <div class="fp-head"><span class="detail-label">${label}</span>${copyBtnHtml(value, what)}</div>
      <code class="fp-value">${esc(value)}</code></div>` : '';
  const hybrid = lk?.ed25519 || lk?.['ml-dsa-65'] ? `
    <div class="log-keys-head">
      <h3 class="subsection-title">Signing keys</h3>
      <p class="text-sm c-secondary">${t
        ? `Since checkpoint <a href="/api/v2/transparency/checkpoint/${num(t.checkpointId)}" target="_blank" rel="noopener">#${num(t.checkpointId)}</a>, the key transition, every checkpoint, tree head and release is signed with <strong>Ed25519</strong> and the post-quantum <strong>ML-DSA-65</strong>, and a verifier requires both. Earlier ones are signed with ECDSA P-256; the transition checkpoint carries both, so the change of keys is itself signed.`
        : `The log signs with ECDSA P-256 today. Its hybrid keys, <strong>Ed25519</strong> and the post-quantum <strong>ML-DSA-65</strong>, are already published and pinned by the monitor: the first checkpoint signed with them becomes the key transition, and from then on a verifier requires both signatures.`}
        <a href="https://github.com/CaramelFox-Networks/OpenAuthority/blob/main/docs/LOG_KEYS.md" target="_blank" rel="noopener">How the keys work</a></p>
    </div>
    <div class="log-keys">
      ${keyRow('Ed25519 key ID (SHA-256)', lk.ed25519?.keyId, 'Ed25519 key ID')}
      ${keyRow('ML-DSA-65 key ID (SHA-256)', lk['ml-dsa-65']?.keyId, 'ML-DSA-65 key ID')}
    </div>` : '';
  const notes = `<div class="log-keys">
      ${keyRow(lk?.noteVerifierKey ? 'Note verifier key (P-256, before the transition)' : 'Note verifier key', k.noteVerifierKey, 'note verifier key')}
      ${keyRow('Note verifier key (Ed25519, from the transition)', lk?.noteVerifierKey, 'Ed25519 note verifier key')}
    </div>`;
  box.innerHTML = hybrid + notes;
}

// ---- Watch a domain: feed links ----

export function initWatchForm() {
  const form = $('#watchForm');
  if (!form || form.dataset.ready) return;
  form.dataset.ready = '1';
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const out = $('#watchResult');
    const domain = String($('#watchDomain').value || '').trim().toLowerCase()
      .replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '').replace(/^\*?\./, '');
    if (!domain) return;
    try {
      const v = await fetchJSON('watchValidate', `/api/v2/validate-domain?domain=${encodeURIComponent(domain)}`);
      if (v && v.isValid === false) {
        out.innerHTML = errorHtml(v.error || 'That is not a valid domain name.');
        return;
      }
    } catch (err) {
      if (isAbort(err)) return;
    }
    const base = `${window.location.origin}/api/v2/feeds/domain/${encodeURIComponent(domain)}`;
    out.innerHTML = `<div class="feed-links">
      <div><span class="detail-label">Atom ${copyBtnHtml(`${base}.atom`, 'Atom feed URL')}</span><a href="${esc(`${base}.atom`)}"><code>${esc(`${base}.atom`)}</code></a></div>
      <div><span class="detail-label">JSON Feed ${copyBtnHtml(`${base}.json`, 'JSON feed URL')}</span><a href="${esc(`${base}.json`)}"><code>${esc(`${base}.json`)}</code></a></div>
      <p class="kv-note">Add either URL to a feed reader. It covers every CA whose permitted names reach <code>${esc(domain)}</code>, including subdomains.</p>
    </div>`;
  });
}

// ---- Service status (GET /api/v2/health) ----

const STEP_LABELS = {
  validate: 'CA checks', promote: 'Promotions', 'reevaluate constraints': 'Constraint re-evaluation',
  checkpoint: 'Checkpoint signing', 'checkpoint freshness': 'Checkpoint freshness', 'publish release': 'Release publishing',
  'retry anchors': 'Rekor and RFC 3161 anchoring', 'backfill consistency proofs': 'Consistency proofs',
  'tlog mirror': 'tlog mirror', backup: 'Database backup', 'prune rate limits': 'Rate-limit cleanup'
};
const OVERDUE_HOURS = 26;   // every step runs at least daily

export function healthSummary(health) {
  const steps = Array.isArray(health?.cron) ? health.cron : [];
  const now = Date.now();
  const rows = steps.map(s => {
    const last = s.lastSuccessAt ? new Date(s.lastSuccessAt).getTime() : NaN;
    const failing = num(s.consecutiveFailures) > 0;
    const overdue = !Number.isFinite(last) || now - last > OVERDUE_HOURS * 3600e3;
    return { ...s, label: STEP_LABELS[s.step] || s.step, state: failing ? 'bad' : overdue ? 'warn' : 'good' };
  });
  const problems = rows.filter(r => r.state !== 'good').length;
  const state = health?.status !== 'ok' ? 'bad' : rows.some(r => r.state === 'bad') ? 'bad' : problems ? 'warn' : 'good';
  return { rows, problems, state };
}

export async function loadHealth() {
  const box = $('#healthPanel');
  if (!box) return;
  let health;
  try {
    health = await fetchJSON('health', '/api/v2/health');
  } catch (e) {
    if (isAbort(e)) return;
    box.innerHTML = failHtml('Could not load the service status.', 'health');
    return;
  }
  const { rows, problems, state } = healthSummary(health);
  const headline = state === 'good' ? 'All systems normal'
    : `${problems} job${problems === 1 ? '' : 's'} need${problems === 1 ? 's' : ''} attention`;
  box.innerHTML = `
    <div class="health-head tone-${state}"><span class="status-dot" aria-hidden="true"></span><strong>${esc(headline)}</strong><span class="kv-note">checked ${timeHtml(health.timestamp)}</span></div>
    <ul class="health-list">${rows.map(r => `
      <li class="tone-${r.state}"><span class="status-dot" aria-hidden="true"></span><span class="health-step">${esc(r.label)}</span>
        <span class="health-when">${r.lastSuccessAt ? `succeeded ${timeHtml(r.lastSuccessAt)}` : 'no success yet'}${num(r.consecutiveFailures) ? ` · <strong>${num(r.consecutiveFailures)} failure${num(r.consecutiveFailures) === 1 ? '' : 's'} in a row</strong>` : ''}</span></li>`).join('')}
    </ul>`;
}

export async function loadCheckpoints() {
  const list = $('#checkpointList');
  if (!list) return;
  setBusy(list, true, 'Loading checkpoints...');
  let data;
  try {
    data = await fetchJSON('checkpoints', `/api/v2/transparency/checkpoints?page=${num(checkpointPage)}&limit=5`);
  } catch (e) {
    if (isAbort(e)) return;
    list.innerHTML = failHtml('Failed to load checkpoints.', 'checkpoints');
    setBusy(list, false);
    return;
  }
  const cps = data.checkpoints || [];
  if (checkpointPage === 1) initConsistencyForm(cps);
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
    data = await fetchJSON('audit', `/api/v2/audit-log?page=${num(auditPage)}&limit=${filtering ? 100 : 10}${logFilter.ca ? `&ca_id=${num(logFilter.ca)}` : ''}`);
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
    data = await fetchJSON('verify', '/api/v2/transparency/verify', { allowErrorStatus: true, method: 'POST' });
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
