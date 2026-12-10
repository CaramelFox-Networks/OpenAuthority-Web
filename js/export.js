/*
 * OpenAuthority: Install: current release, strictness, the client and downloads
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { fetchAllCertificates, finishRequest, isAbort, setBusy, startRequest } from './api.js';
import { releaseInfo } from './dnssec.js';
import { $, $$, copyBtnHtml, errorHtml, esc, extractCN, failHtml, fmtNum, num, shortHash } from './util.js';
// ============================================
// EXPORT: CURRENT RELEASE
// ============================================

export async function loadReleaseInfo() {
  const box = $('#releaseInfo');
  if (!box) return;
  const ctrl = startRequest('release');
  try {
    // The PEM bundle is small and carries the release identifiers in headers
    // The whole release (ip_scope=any): the signed contentHash covers every CA, not a filtered export
    const res = await fetch('/api/v2/export?format=pem&ip_scope=any', { signal: ctrl.signal });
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
        ${releaseFormat ? `<div class="kv kv-wide"><div class="detail-label">Signed with</div><div class="kv-value">${releaseFormat >= 5 ? 'Ed25519 + ML-DSA-65' : 'ECDSA P-256'}</div>
          <div class="kv-note">Release format ${fmtNum(releaseFormat)}${releaseFormat >= 5 ? ': hybrid signatures, post-quantum ML-DSA-65 alongside Ed25519; both must verify' : ''}</div></div>` : ''}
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

export const EXPORT_LEVELS = {
  strict: { ip_scope: 'bounded' },
  strictest: { ip_scope: 'bounded', dnssec: 'proven' },
  relaxed: { ip_scope: 'any' }
};
export const EXPORT_PREF_KEY = 'oa-export-filter';
export let exportFilter = { level: 'strict', email: false };
export let exportCaInfoPromise = null;

export function loadExportPref() {
  try {
    const saved = JSON.parse(localStorage.getItem(EXPORT_PREF_KEY) || 'null');
    if (saved && EXPORT_LEVELS[saved.level]) exportFilter = { level: saved.level, email: !!saved.email };
  } catch { /* storage unavailable: use the default */ }
}

export function saveExportPref() {
  try { localStorage.setItem(EXPORT_PREF_KEY, JSON.stringify(exportFilter)); } catch { /* ignore */ }
}

export function exportQuery(f = exportFilter) {
  const params = new URLSearchParams(EXPORT_LEVELS[f.level] || EXPORT_LEVELS.strict);
  if (f.email) params.set('purpose', 'email');
  return params.toString();
}

export function initExportFilter() {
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

export function applyExportFilter() {
  saveExportPref();
  const q = exportQuery();
  $$('.download-card[data-format]').forEach(a => {
    a.href = `/api/v2/export?format=${encodeURIComponent(a.dataset.format)}&${q}`;
  });
  const base = 'https://openauthority.dev/api/v2/export';
  const curl = $('#exportCurl');
  if (curl) curl.textContent = `curl -o openauthority.pem "${base}?format=pem&${q}"\ncurl "${base}?format=json&${q}"   # signed release with evidence and selection`;
  // The client takes the same choice as flags
  const flags = clientFlags();
  $$('[data-client-cmd]').forEach(el => { el.textContent = el.dataset.clientCmd + flags; });
  const p11 = $('#installP11kit');
  if (p11) p11.textContent = `curl -o openauthority.p11-kit "${base}?format=p11-kit&${q}"\nsudo cp openauthority.p11-kit /etc/pki/ca-trust/source/\nsudo update-ca-trust`;
  loadExportPreview();
}

// The client's flags for an export choice (client/README.md, Options). Strict is its default.
export function clientFlags(f = exportFilter) {
  const level = EXPORT_LEVELS[f.level] || EXPORT_LEVELS.strict;
  const flags = [];
  if (level.ip_scope === 'any') flags.push('--ip-scope any');
  if (level.dnssec === 'proven') flags.push('--dnssec proven');
  if (f.email) flags.push('--purpose email');
  return flags.length ? ' ' + flags.join(' ') : '';
}

// Show one platform's instructions within a group of platform tabs
export function selectPlatform(group, platform) {
  const tab = [...group.querySelectorAll('.platform-tab')].find(t => t.dataset.platform === platform);
  if (!tab) return false;
  group.querySelectorAll('.platform-tab').forEach(t => {
    t.classList.toggle('active', t === tab);
    t.setAttribute('aria-pressed', String(t === tab));
  });
  group.querySelectorAll('.platform-content').forEach(c => c.classList.toggle('active', c.dataset.platform === platform));
  return true;
}

// Open the instructions for the visitor's system in each group
export function initInstall(platform) {
  const client = { linux: 'linux', macos: 'macos', windows: 'windows' }[platform];
  const manual = { ios: 'ios', macos: 'ios', android: 'android', windows: 'windows', linux: 'linux' }[platform];
  const clientGroup = $('.platform-group[data-group="client"]');
  const manualGroup = $('.platform-group[data-group="manual"]');
  if (client && clientGroup) selectPlatform(clientGroup, client);
  if (manual && manualGroup) selectPlatform(manualGroup, manual);
}

// Per-CA IP scope and email trust, for explaining why a CA is left out.
// Release format 4 records both; older releases fall back to the certificate API.
export function exportCaInfo() {
  if (!exportCaInfoPromise) {
    exportCaInfoPromise = fetchAllCertificates()
      .then(list => new Map(list.map(c => [String(c.id), c])))
      .catch(() => new Map());
  }
  return exportCaInfoPromise;
}

export function exclusionReasons(cert, info, f) {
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

export async function loadExportPreview() {
  const box = $('#exportPreview');
  if (!box) return;
  setBusy(box, true, 'Checking which CAs this includes...');
  const ctrl = startRequest('exportPreview');
  const f = { ...exportFilter };
  try {
    const [res, release, infos] = await Promise.all([
      fetch(`/api/v2/export?format=pem&${exportQuery(f)}`, { signal: ctrl.signal }),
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

export function setDownloadsEnabled(enabled) {
  $$('.download-card[data-format]').forEach(a => {
    a.classList.toggle('is-disabled', !enabled);
    if (enabled) a.removeAttribute('aria-disabled');
    else a.setAttribute('aria-disabled', 'true');
  });
}
