/*
 * OpenAuthority: Enroll: upload, in-browser fingerprint and DNS check
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { controllers, fetchJSON, isAbort, startRequest } from './api.js';
import { $, MAX_CERT_BYTES, copyBtnHtml, errorHtml, esc, extractCN, num, spinnerHtml } from './util.js';
// ============================================
// UPLOAD FUNCTIONALITY
// ============================================

export let currentFingerprint = null;

export function initUpload() {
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
    $('#precheckBtn').disabled = false;
    $('#precheckResult').innerHTML = '';
    msg.innerHTML = '';
    showFingerprint(file);
  }

  $('#precheckBtn').addEventListener('click', () => runPrecheck(fileInput.files[0]));

  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (!fileInput.files[0]) return;
    submitBtn.disabled = true;
    submitBtn.innerHTML = '<div class="spinner"></div>Verifying...';
    msg.innerHTML = '';

    const fd = new FormData();
    fd.append('certificate', fileInput.files[0]);

    try {
      const res = await fetch('/api/v2/upload', { method: 'POST', body: fd });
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
    $('#precheckBtn').disabled = !fileInput.files[0];
    submitBtn.textContent = 'Verify & Enroll CA';
  });
}

// Re-enroll a chosen CA with the selected certificate (POST /reenroll)
export async function reenrollAs(caId, btn) {
  const file = $('#certFile')?.files?.[0];
  const msg = $('#message');
  if (!file || !msg) return;
  msg.querySelectorAll('[data-reenroll-ca]').forEach(b => { b.disabled = true; });
  if (btn) btn.innerHTML = '<div class="spinner"></div>Re-enrolling...';
  const fd = new FormData();
  fd.append('certificate', file);
  fd.append('ca_id', String(num(caId)));
  try {
    const res = await fetch('/api/v2/reenroll', { method: 'POST', body: fd });
    let data = {};
    try { data = await res.json(); } catch { /* non-JSON response */ }
    msg.innerHTML = uploadResultHtml(res, data);
  } catch (err) {
    msg.innerHTML = errorHtml(`Re-enrollment failed: ${err.message}`);
  }
}

export function verificationListHtml(verifications) {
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

export function uploadResultHtml(res, data) {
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

  // Several CAs share this key: let the uploader say which one the certificate replaces
  const shared = res.status === 409 && /^CAs ([\d, ]+) all use this key/.exec(data.error || '');
  if (shared) {
    const ids = shared[1].split(',').map(s => num(s.trim())).filter(Boolean);
    return `<div class="message message-error"><svg class="icon" aria-hidden="true"><use href="#i-x"/></svg><div>
      <div class="fw-600">More than one CA in the store uses this key.</div>
      <div class="text-sm mt-05">Which one does this certificate replace? Re-enrolling it keeps that CA's standing and history; the certificate may only narrow what it can sign for.</div>
      <div class="message-actions">${ids.map(id => `<button type="button" class="btn btn-secondary" data-reenroll-ca="${id}">Re-enroll CA #${id}</button> <a class="text-sm" href="#ca/${id}" data-id="${id}">Details</a>`).join(' ')}</div>
    </div></div>`;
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

export function base64ToBytes(b64) {
  const bin = atob(b64.replace(/\s+/g, ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// SHA-512 of the DER certificate, lowercase hex: the value the TXT record must carry
export async function certificateFingerprint(file) {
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

export async function showFingerprint(file) {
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

export function normalizeDomainInput(value) {
  return String(value || '').trim().toLowerCase()
    .replace(/^https?:\/\//, '').replace(/\/.*$/, '')
    .replace(/\.$/, '').replace(/^\*\./, '').replace(/^\./, '').replace(/^_openauthority\./, '');
}

export function renderDnsRecord() {
  const pre = $('#dnsRecord');
  if (!pre || !currentFingerprint) return;
  const domain = normalizeDomainInput($('#dnsDomain')?.value) || 'yourdomain.com';
  const value = `openauthority-ca-sha512=${currentFingerprint}`;
  pre.textContent = `_openauthority.${domain}.  IN  TXT  "${value}"`;
  $('#dnsRecordCopy').innerHTML = copyBtnHtml(value, 'TXT record value');
}

export const DOH_RESOLVERS = [
  { name: 'Cloudflare', url: n => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(n)}&type=TXT&ct=application/dns-json` },
  { name: 'Google', url: n => `https://dns.google/resolve?name=${encodeURIComponent(n)}&type=TXT` }
];

// TXT data arrives as one or more quoted strings: "abc" "def"
export const txtValue = data => (String(data).match(/"((?:[^"\\]|\\.)*)"/g) || [String(data)])
  .map(s => s.replace(/^"|"$/g, '')).join('');

export async function queryResolver(resolver, names, expected, signal) {
  for (const name of names) {
    const res = await fetch(resolver.url(name), { signal, headers: { Accept: 'application/dns-json' } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const found = (data.Answer || []).filter(a => a.type === 16).map(a => txtValue(a.data).trim().toLowerCase());
    if (found.includes(expected)) return { ok: true, name, ad: data.AD === true };
  }
  return { ok: false };
}

export async function checkDnsRecord() {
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
    const v = await fetchJSON('validateDomain', `/api/v2/validate-domain?domain=${encodeURIComponent(domain)}`);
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

// ---- Pre-check: every upload check, nothing stored (POST /api/v2/precheck) ----

const PRECHECK_LABELS = {
  file: 'File', parse: 'Certificate', validity: 'Validity', 'trust-store': 'Trust store',
  domain: 'Domain', dns: 'DNS record', dnssec: 'DNSSEC', rdap: 'RDAP'
};
const PRECHECK_MARKS = { pass: '✓', warn: '!', fail: '✗' };

export function precheckReportHtml(report) {
  const checks = Array.isArray(report.checks) ? report.checks : [];
  const failures = checks.filter(c => c.status === 'fail').length;
  const headline = report.outcome === 'reenrollment'
    ? `Ready: this will re-enroll <a href="#ca/${num(report.reenrolls)}" data-id="${num(report.reenrolls)}">CA #${num(report.reenrolls)}</a> with the reissued certificate.`
    : report.outcome === 'reinstatement'
      ? `Ready: <a href="#ca/${num(report.reinstates)}" data-id="${num(report.reinstates)}">CA #${num(report.reinstates)}</a> was revoked after failed checks. Uploading it again re-runs them, and it returns on probation.`
    : report.ok
      ? 'Ready to enroll: every check passed.'
      : `Not ready: ${failures} check${failures === 1 ? '' : 's'} failed. Each one says how to fix it.`;
  const rows = checks.map(c => {
    const status = ['pass', 'warn', 'fail'].includes(c.status) ? c.status : 'warn';
    return `<li class="${status === 'pass' ? 'ok' : status === 'fail' ? 'fail' : 'warn'}">
      <span class="check-mark" aria-hidden="true">${PRECHECK_MARKS[status]}</span>
      <span><span class="check-kind">${esc(PRECHECK_LABELS[c.check] || c.check)}</span>${c.target ? ` <code>${esc(c.target)}</code>` : ''} ${esc(c.message || '')}${c.fix && status !== 'pass' ? `<span class="check-fix">${esc(c.fix)}</span>` : ''}</span>
    </li>`;
  }).join('');
  const records = (report.dnsRecords || []).map(r => `
    <div class="record-box">
      <div class="fp-head"><span class="detail-label">${esc(r.type || 'TXT')} for ${esc(r.domain)}</span>${copyBtnHtml(r.value || '', `record for ${r.domain}`)}</div>
      <pre class="code-block precheck-record" tabindex="0">${esc((r.names || [`_openauthority.${r.domain}`])[0])}.  IN  ${esc(r.type || 'TXT')}  "${esc(r.value || '')}"</pre>
    </div>`).join('');
  return `<div class="message ${report.ok ? 'message-success' : 'message-error'} precheck-report"><div>
      <div class="fw-600">${headline}</div>
      ${rows ? `<ul class="check-list">${rows}</ul>` : ''}
    </div></div>
    ${records ? `<details class="precheck-records"${report.ok ? '' : ' open'}><summary>DNS records to publish</summary>${records}</details>` : ''}`;
}

export async function runPrecheck(file) {
  const out = $('#precheckResult');
  const btn = $('#precheckBtn');
  if (!out || !file) return;
  out.innerHTML = spinnerHtml('Running every check...');
  btn.disabled = true;
  try {
    const fd = new FormData();
    fd.append('certificate', file);
    const res = await fetch('/api/v2/precheck', { method: 'POST', body: fd });
    let data = {};
    try { data = await res.json(); } catch { /* non-JSON response */ }
    if (res.status === 429) {
      const wait = Math.ceil(num(res.headers.get('Retry-After')) / 60);
      out.innerHTML = errorHtml(`Pre-check limit reached (30 per hour). Try again${wait ? ` in about ${wait} minutes` : ' later'}.`);
    } else if (Array.isArray(data.checks)) {
      out.innerHTML = precheckReportHtml(data);
    } else {
      out.innerHTML = errorHtml(data.error || `The pre-check failed (${res.status}).`);
    }
  } catch (e) {
    out.innerHTML = errorHtml(`The pre-check failed: ${e.message}`);
  }
  btn.disabled = false;
}
