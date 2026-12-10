/*
 * OpenAuthority: readable view of verification evidence (#evidence/<sha256>)
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

// The raw document at /api/v2/evidence/<sha256> is what the log entry commits
// to; this page fetches those exact bytes, checks their SHA-256 against the
// address, and presents them. It interprets, it does not validate: DNSSEC is
// validated by the API at check time and again by the independent monitor.

import { startRequest, finishRequest, isAbort } from './api.js';
import { weakLinksHtml } from './badges.js';
import { dnssecState, weakLinks } from './dnssec.js';
import { DNSSEC_ALGORITHMS, decodeDnsMessage } from './dnswire.js';
import { parseHash } from './router.js';
import { $, copyBtnHtml, errorHtml, esc, extractCN, failHtml, fmtDateTime, fmtNum, num, shortHash, spinnerHtml, timeHtml } from './util.js';

let shownHash = null;

const isHash = h => /^[0-9a-f]{64}$/.test(h || '');
// DNS names compare without case or the trailing root dot
const sameName = (a, b) => String(a).toLowerCase().replace(/\.$/, '') === String(b).toLowerCase().replace(/\.$/, '');
const tick = ok => `<span class="result ${ok ? 'result-pass' : 'result-fail'}">${ok ? '✓' : '✗'}</span>`;

export function evidenceHashFromHash() {
  const h = parseHash().evidence;
  return isHash(h) ? h : null;
}

// The log entry the visitor came from, when the link carries it (#evidence/<sha256>?entry=<id>&ca=<id>)
function entryFromHash() {
  const params = parseHash().params;
  const id = /^\d{1,12}$/.test(params.get('entry') || '') ? params.get('entry') : null;
  const ca = /^\d{1,12}$/.test(params.get('ca') || '') ? params.get('ca') : null;
  return id ? { id, ca } : null;
}

export function loadEvidenceFromHash({ force = false } = {}) {
  const hash = evidenceHashFromHash();
  if (!hash) {
    const box = $('#evidenceView');
    if (box) box.innerHTML = errorHtml('That is not an evidence address. Evidence is identified by a 64-character SHA-256.');
    return;
  }
  const entry = entryFromHash();
  const key = `${hash}:${entry?.id || ''}`;
  if (key === shownHash && !force) return;
  loadEvidence(hash, entry);
}

async function sha256Hex(bytes) {
  const d = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export async function loadEvidence(hash, entry = null) {
  const box = $('#evidenceView');
  if (!box) return;
  shownHash = `${hash}:${entry?.id || ''}`;
  box.innerHTML = spinnerHtml('Loading evidence...');
  const ctrl = startRequest('evidence');
  let bytes, status;
  try {
    const res = await fetch(`/api/v2/evidence/${hash}`, { signal: ctrl.signal });
    status = res.status;
    bytes = new Uint8Array(await res.arrayBuffer());
    finishRequest('evidence', ctrl);
  } catch (e) {
    if (isAbort(e)) return;
    box.innerHTML = failHtml('Could not load this evidence.', `evidence:${hash}`);
    shownHash = null;
    return;
  }
  if (status === 404) {
    box.innerHTML = errorHtml('No evidence is stored under this hash.');
    return;
  }
  if (status !== 200) {
    box.innerHTML = failHtml(`Could not load this evidence (${status}).`, `evidence:${hash}`);
    shownHash = null;
    return;
  }
  const computed = await sha256Hex(bytes);
  let doc;
  try {
    doc = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    box.innerHTML = integrityHtml(hash, computed) + errorHtml('The evidence is not valid JSON.');
    return;
  }
  const body = doc?.type === 'openauthority-dns-evidence' ? dnsEvidenceHtml(doc)
    : doc?.type === 'openauthority-rdap-evidence' ? rdapEvidenceHtml(doc)
    : `<p class="text-sm c-secondary">Unrecognised evidence type <code>${esc(doc?.type)}</code>; the raw document is below.</p>${rawHtml(doc)}`;
  box.innerHTML = headerHtml(hash, doc) + integrityHtml(hash, computed) + (entry ? '<div id="evidenceEntry" class="evidence-entry"></div>' : '') + body;
  if (entry) loadEntryContext(entry, shownHash);
}

// Which log entry commits to this evidence, and its inclusion proof in the current tree
async function loadEntryContext(entry, key) {
  const get = url => fetch(url).then(r => (r.ok ? r.json() : null)).catch(() => null);
  const [proof, ca] = await Promise.all([
    get(`/api/v2/transparency/proof/${num(entry.id)}`),
    entry.ca ? get(`/api/v2/certificate/${num(entry.ca)}`) : null
  ]);
  const slot = $('#evidenceEntry');
  if (!slot || shownHash !== key) return;
  const p = proof?.proof;
  const caLink = entry.ca
    ? ` for <a href="#ca/${num(entry.ca)}" data-id="${num(entry.ca)}">${ca?.subject ? esc(extractCN(ca.subject)) : `CA #${num(entry.ca)}`}</a>`
    : '';
  slot.innerHTML = `<div class="detail-label">In the transparency log</div>
    <p class="text-sm">Recorded as log entry <strong>${num(entry.id)}</strong>${caLink}.${entry.ca ? ` <a href="#audit?ca=${num(entry.ca)}">All of its log entries</a>` : ''}</p>
    ${p ? `<p class="text-sm c-secondary">The entry is leaf <strong>#${fmtNum(p.leafIndex)}</strong> of the current ${fmtNum(p.treeSize)}-entry tree, proven by ${fmtNum((p.siblings || []).length)} sibling hashes up to root <code>${shortHash(p.root, 16)}</code>. Its details commit to this evidence by the SHA-256 above.</p>
      <a class="text-sm" href="/api/v2/transparency/proof/${num(entry.id)}" target="_blank" rel="noopener">Inclusion proof (JSON) ↗</a>`
      : '<p class="text-sm c-secondary">The inclusion proof could not be loaded.</p>'}`;
}

function headerHtml(hash, doc) {
  const kind = doc?.type === 'openauthority-rdap-evidence' ? 'RDAP check' : doc?.type === 'openauthority-dns-evidence' ? 'DNS check' : 'Check';
  const target = doc?.domain || doc?.range || '';
  return `<div class="evidence-head">
      <p class="eyebrow-sm">Verification evidence · ${esc(kind)}</p>
      <h2 class="evidence-title">${target ? `<code>${esc(target)}</code>` : 'Evidence'}</h2>
      <p class="kv-note">Captured ${doc?.captured_at ? `${fmtDateTime(doc.captured_at)} (${timeHtml(doc.captured_at)})` : 'at an unknown time'}</p>
      <div class="export-actions mt-05">
        <a class="btn btn-secondary btn-sm" href="/api/v2/evidence/${hash}" target="_blank" rel="noopener"><svg class="icon-sm" aria-hidden="true"><use href="#i-code"/></svg>Raw JSON</a>
        <a class="btn btn-secondary btn-sm" href="https://github.com/CaramelFox-Networks/OpenAuthority/blob/main/docs/VERIFICATION_EVIDENCE.md" target="_blank" rel="noopener"><svg class="icon-sm" aria-hidden="true"><use href="#i-doc"/></svg>Evidence format</a>
      </div>
    </div>`;
}

function integrityHtml(hash, computed) {
  const ok = computed === hash;
  return `<div class="message ${ok ? 'message-success' : 'message-error'} integrity">
      <svg class="icon" aria-hidden="true"><use href="#i-${ok ? 'shield-check' : 'x'}"/></svg>
      <div><div class="fw-600">${ok
        ? 'SHA-256 matches: this is the exact document the log entry commits to.'
        : 'SHA-256 does not match this address.'}</div>
      <div class="text-xs mono-hash">${ok ? esc(hash) : `expected ${esc(hash)}<br>computed ${esc(computed)}`}</div></div>
    </div>`;
}

const verdictHtml = (ok, okText, failText, error) => `<div class="evidence-verdict ${ok ? 'tone-good' : 'tone-bad'}">
    ${tick(ok)} <strong>${esc(ok ? okText : failText)}</strong>${!ok && error ? `<div class="kv-note">${esc(error)}</div>` : ''}
  </div>`;

const rawHtml = doc => `<details class="cp-details"><summary>Raw document</summary><pre class="code-block" tabindex="0">${esc(JSON.stringify(doc, null, 2))}</pre></details>`;

// ---------------------------------------------------------------- DNS evidence

function safeDecode(b64) {
  try { return b64 ? decodeDnsMessage(b64) : null; } catch (e) { return { error: e.message }; }
}

function dnsEvidenceHtml(doc) {
  const expected = String(doc.expected_record || '');
  const responses = (doc.responses || []).map(r => ({ ...r, msg: safeDecode(r.response) }));
  const independent = responses.filter(r => !r.witness);
  const agreeing = new Set(independent.filter(r => r.ok).map(r => r.resolver));
  const ds = doc.dnssec?.status ? dnssecState(doc.dnssec.status) : null;

  const summary = `
    ${verdictHtml(!!doc.success, 'The check passed', 'The check failed', doc.error)}
    <div class="kv-grid compact mt-1">
      <div class="kv"><div class="detail-label">Independent resolvers</div><div class="kv-value big">${agreeing.size} of ${new Set(independent.map(r => r.resolver)).size}</div>
        <div class="kv-note">returned the record; at least 2 must agree</div></div>
      <div class="kv"><div class="detail-label">DNSSEC</div><div class="kv-value">${ds ? `<span class="event-badge tone-${esc(ds.tone)}">${esc(ds.label)}</span>` : '<span class="c-tertiary">Not recorded</span>'}</div>
        ${doc.dnssec?.detail ? `<div class="kv-note">${esc(doc.dnssec.detail)}</div>` : ''}
        ${weakLinksHtml(weakLinks(doc.dnssec?.weak_links))}</div>
      <div class="kv kv-wide"><div class="detail-label">Expected record ${copyBtnHtml(expected, 'expected record')}</div>
        <code class="kv-hash">_openauthority.${esc(doc.domain)}. TXT "${esc(expected)}"</code>
        <div class="kv-note">at <code>_openauthority.${esc(doc.domain)}</code>, or at <code>${esc(doc.domain)}</code> itself</div></div>
    </div>`;

  const rows = responses.map(r => {
    const m = r.msg;
    const txt = (m?.answers || []).filter(a => a.type === 'TXT');
    const sigs = (m?.answers || []).filter(a => a.type === 'RRSIG');
    const answers = txt.length
      ? txt.map(a => `<div class="txt-answer${a.text === expected ? ' match' : ''}">${a.text === expected ? '✓ ' : ''}<code>${esc(a.text)}</code></div>`).join('')
      : `<span class="c-tertiary">${m?.error ? `could not decode: ${esc(m.error)}` : r.error ? esc(r.error) : m ? `no TXT record (${esc(m.rcode)})` : 'no response'}</span>`;
    return `<tr${r.witness ? ' class="witness"' : ''}>
      <td data-label="Resolver"><strong>${esc(r.resolver)}</strong>${r.witness ? ' <span class="event-badge tone-neutral" title="The operator’s own resolver: recorded, but never counts toward the two">witness</span>' : ''}</td>
      <td data-label="Name"><span class="mono-sm">${esc(r.query)}</span></td>
      <td data-label="Result">${r.ok ? '<span class="result result-pass">✓ Found</span>' : '<span class="result result-fail">✗ Not found</span>'}${num(r.attempts) > 1 ? `<div class="cell-note" title="Earlier queries failed transiently (SERVFAIL, timeout, network error, HTTP 429 or 5xx) and were retried; only the last response is kept">after ${num(r.attempts)} queries</div>` : ''}</td>
      <td data-label="DNSSEC">${r.authenticated ? '<span class="result result-pass" title="The resolver validated the answer (AD flag)">✓ Validated</span>' : '<span class="c-tertiary">Not validated</span>'}${sigs.length ? `<div class="cell-note">signed by ${sigs.map(s => `${esc(s.signer)} key ${esc(s.keyTag)}`).join(', ')}</div>` : ''}</td>
      <td data-label="Answer" class="cell-target">${answers}${m && !m.error ? messageDetailsHtml(m) : ''}</td>
    </tr>`;
  }).join('');

  const table = `<h3 class="subsection-title mt-1">What each resolver answered</h3>
    <div class="table-wrapper"><table class="audit-table stack-table evidence-table">
      <thead><tr><th>Resolver</th><th>Name</th><th>Result</th><th>DNSSEC</th><th>Answer</th></tr></thead>
      <tbody>${rows}</tbody></table></div>`;

  return summary + table + chainHtml(doc, responses) + rawHtml(doc);
}

function messageDetailsHtml(m) {
  const section = (title, list) => list.length ? `<div class="detail-label mt-05">${title}</div>${list.map(a =>
    `<div class="rr"><span class="rr-name">${esc(a.name)}</span> <span class="rr-type">${esc(a.type)}</span> ${a.ttl ? `<span class="rr-ttl">${esc(a.ttl)}s</span> ` : ''}<span class="rr-data">${esc(a.text)}</span></div>`).join('')}` : '';
  const f = m.flags;
  return `<details class="cp-details"><summary>Full DNS answer</summary>
    <div class="rr-flags">${esc(m.rcode)}${f.ad ? ' · AD (validated)' : ''}${f.aa ? ' · AA' : ''}${f.tc ? ' · TC (truncated)' : ''}${f.cd ? ' · CD' : ''}</div>
    ${section('Answer', m.answers)}${section('Authority', m.authority)}${section('Additional', m.additional)}
  </details>`;
}

// The chain of trust, child to root, as recorded: which key signed the TXT
// answer, each zone's keys, and the DS in the parent that vouches for them.
function chainHtml(doc, responses) {
  const entries = (doc.dnssec_chain || []).map(c => ({ ...c, msg: c.response ? safeDecode(c.response) : null }));
  if (!entries.length) {
    return `<p class="text-sm c-secondary mt-1">No DNSSEC chain is recorded: the zone is not signed, or the check predates chain recording.</p>`;
  }
  const zones = new Map();
  for (const c of entries) {
    const z = zones.get(c.name) || { name: c.name, dnskey: [], ds: [], errors: [] };
    if (c.error) z.errors.push(`${c.type}: ${c.error}`);
    const recs = (c.msg?.answers || []).filter(a => a.type === c.type);
    if (c.type === 'DNSKEY') z.dnskey.push(...recs);
    if (c.type === 'DS') z.ds.push(...recs);
    zones.set(c.name, z);
  }
  const signer = responses.flatMap(r => (r.msg?.answers || []).filter(a => a.type === 'RRSIG' && a.covered === 'TXT'))[0];
  // Algorithms the API treats as weak (src/dnssec.ts): DSA, RSA/SHA-1, GOST, ECDSA P-256
  const WEAK_ALGS = new Set([3, 5, 6, 7, 12, 13]);
  const keyLabel = k => `${esc(k.role)} ${esc(k.keyTag)} <span class="${WEAK_ALGS.has(k.algorithm) ? 'weak-alg' : 'c-tertiary'}"${WEAK_ALGS.has(k.algorithm) ? ' title="A weak DNSSEC algorithm"' : ''}>(${esc(DNSSEC_ALGORITHMS[k.algorithm] || `alg ${k.algorithm}`)}${WEAK_ALGS.has(k.algorithm) ? ', weak' : ''})</span>`;
  const weak = weakLinks(doc.dnssec?.weak_links);

  const steps = [...zones.values()].filter(z => z.dnskey.length || z.ds.length || z.errors.length).map(z => {
    const vouched = z.ds.length ? z.ds.map(d => {
      const match = z.dnskey.some(k => k.keyTag === d.keyTag && k.role === 'KSK');
      return `${tick(match)} DS in the parent names key ${esc(d.keyTag)}${match ? '' : ' (no matching key recorded)'}`;
    }).join('<br>') : z.name === '.' ? '<span class="c-secondary">Root: trusted through the IANA trust anchor</span>' : '';
    const signs = signer && sameName(signer.signer, z.name) ? `<div class="kv-note">Signed the TXT answer with key ${esc(signer.keyTag)}${z.dnskey.some(k => k.keyTag === signer.keyTag) ? ' ✓' : ''}</div>` : '';
    return `<li class="chain-zone">
      <div class="chain-zone-name"><code>${esc(z.name)}</code></div>
      <div class="chain-zone-body">
        ${z.dnskey.length ? `<div>Keys: ${z.dnskey.map(keyLabel).join(', ')}</div>` : ''}
        ${signs}
        ${vouched ? `<div class="kv-note">${vouched}</div>` : ''}
        ${weakLinksHtml(weak.filter(w => sameName(w.zone, z.name)))}
        ${z.errors.map(e => `<div class="cell-note">${esc(e)}</div>`).join('')}
      </div></li>`;
  }).join('');

  const raw = entries.map(c => `<tr><td data-label="Name"><span class="mono-sm">${esc(c.name)}</span></td><td data-label="Type">${esc(c.type)}</td><td data-label="Resolver">${esc(c.resolver || '')}</td>
      <td data-label="Answer" class="cell-target">${c.error ? `<span class="result result-fail">${esc(c.error)}</span>` : c.msg?.error ? esc(c.msg.error)
        : (c.msg?.answers || []).filter(a => a.type === c.type).map(a => `<div class="mono-sm">${esc(a.text)}</div>`).join('') || `<span class="c-tertiary">no ${esc(c.type)} records${c.type === 'DNSKEY' || c.type === 'DS' ? ' (not a zone cut)' : ''}</span>`}</td></tr>`).join('');

  return `<h3 class="subsection-title mt-1">DNSSEC chain of trust</h3>
    <p class="text-sm c-secondary mb-05">From the answer up to the root, as recorded with this check. The independent monitor validates these same bytes against the IANA root trust anchor.</p>
    <ol class="chain-list">${steps}</ol>
    <details class="cp-details"><summary>All ${entries.length} recorded DNSKEY and DS answers</summary>
      <div class="table-wrapper"><table class="audit-table stack-table"><thead><tr><th>Name</th><th>Type</th><th>Resolver</th><th>Records</th></tr></thead><tbody>${raw}</tbody></table></div>
    </details>`;
}

// ---------------------------------------------------------------- RDAP evidence

// Strings in the RDAP response that carry the fingerprint (usually in remarks)
function findFingerprint(node, needle, path = '', out = []) {
  if (out.length > 5 || node == null) return out;
  if (typeof node === 'string') {
    if (needle.some(n => n && node.toLowerCase().includes(n))) out.push({ path, text: node });
  } else if (Array.isArray(node)) {
    node.forEach((v, i) => findFingerprint(v, needle, `${path}[${i}]`, out));
  } else if (typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) findFingerprint(v, needle, path ? `${path}.${k}` : k, out);
  }
  return out;
}

function rdapEvidenceHtml(doc) {
  const expected = String(doc.expected_hash || '').toLowerCase();
  const response = typeof doc.response === 'string' ? (() => { try { return JSON.parse(doc.response); } catch { return doc.response; } })() : doc.response;
  const hits = findFingerprint(response, [expected, 'openauthority-ca-sha512']);
  const net = doc.network || {};
  return `
    ${verdictHtml(!!doc.success, 'The check passed', 'The check failed', doc.error)}
    <div class="kv-grid compact mt-1">
      <div class="kv"><div class="detail-label">IP range</div><div class="kv-value"><code>${esc(doc.range)}</code></div></div>
      <div class="kv"><div class="detail-label">RDAP server</div><div class="kv-value">${esc(doc.rdap_server || '—')}</div></div>
      <div class="kv kv-wide"><div class="detail-label">Registered network</div><div class="kv-value">${net.handle ? `<code>${esc(net.handle)}</code>` : '—'}</div>
        ${net.start || net.end ? `<div class="kv-note">${esc(net.start || '?')} – ${esc(net.end || '?')}</div>` : ''}</div>
      <div class="kv kv-wide"><div class="detail-label">Expected fingerprint ${copyBtnHtml(expected, 'expected fingerprint')}</div><code class="kv-hash">openauthority-ca-sha512=${esc(expected)}</code></div>
    </div>
    <h3 class="subsection-title mt-1">Where the registry lists it</h3>
    ${hits.length ? `<ul class="check-list">${hits.map(h => `<li class="ok"><span class="check-mark" aria-hidden="true">✓</span><span><span class="check-kind">${esc(h.path)}</span> <code>${esc(h.text)}</code></span></li>`).join('')}</ul>`
      : '<p class="text-sm c-secondary">The fingerprint does not appear in the recorded RDAP response.</p>'}
    <details class="cp-details"><summary>Full RDAP response</summary><pre class="code-block" tabindex="0">${esc(typeof response === 'string' ? response : JSON.stringify(response, null, 2))}</pre></details>
    ${rawHtml(doc)}`;
}
