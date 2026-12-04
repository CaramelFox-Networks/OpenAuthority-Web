/*
 * OpenAuthority: DOM shortcuts, constants and safe HTML rendering helpers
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
export const $ = s => document.querySelector(s);
export const $$ = s => [...document.querySelectorAll(s)];

// Policy constants, mirroring src/config/constants.ts in the API
export const PROBATION_DAYS = 7;
export const PROBATION_CHECKS = 28;
export const MAX_CONSECUTIVE_FAILURES = 3;
export const MAX_CERT_BYTES = 64 * 1024;

// ============================================
// SAFE RENDERING HELPERS
// ============================================

// Escape any value before it is interpolated into an HTML string.
// Everything that comes from the API (including data taken from uploaded
// certificates) must go through this.
export const HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const esc = v => String(v ?? '').replace(/[&<>"']/g, c => HTML_ESCAPES[c]);

// Reduce a value to characters that are safe inside a class name.
export const cssToken = v => String(v ?? '').toLowerCase().replace(/[^a-z0-9-]/g, '');

// Only allow http(s) links; anything else (javascript:, data:, ...) becomes '#'.
export function safeUrl(u) {
  try {
    const url = new URL(u, window.location.href);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : '#';
  } catch {
    return '#';
  }
}

export const fmtDate = d => esc(new Date(d).toLocaleDateString());
export const fmtDateTime = d => esc(new Date(d).toLocaleString());
export const num = v => Number(v) || 0;
export const fmtNum = v => esc(num(v).toLocaleString());
export const shortHash = (h, n = 12) => esc(String(h ?? '').substring(0, n)) + (String(h ?? '').length > n ? '…' : '');

export function relTime(d) {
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

export const timeHtml = d => `<time datetime="${esc(d)}" title="${fmtDateTime(d)}">${esc(relTime(d))}</time>`;

export const spinnerHtml = text => `<div class="loading"><div class="spinner"></div>${esc(text)}</div>`;
export const errorHtml = text => `<div class="message message-error"><svg class="icon" aria-hidden="true"><use href="#i-x"/></svg><span>${esc(text)}</span></div>`;
export const passFailHtml = ok => ok
  ? '<span class="result result-pass">✓ Passed</span>'
  : '<span class="result result-fail">✗ Failed</span>';

// A failure message with a "Try again" button; the click handler maps `key` to its loader
export const failHtml = (text, key) =>
  `<div class="empty-state"><p>${esc(text)}</p>${key ? `<button type="button" class="btn btn-secondary btn-sm" data-retry="${esc(key)}">Try again</button>` : ''}</div>`;

export const copyBtnHtml = (value, label) =>
  `<button type="button" class="copy-btn" data-copy="${esc(value)}" aria-label="Copy ${esc(label)}">Copy</button>`;

export function constraintTagsHtml(c) {
  return (c.name_constraints_dns || []).map(d => `<span class="constraint-tag">DNS: ${esc(d)}</span>`).join('') +
    (c.name_constraints_ip || []).map(ip => `<span class="constraint-tag">IP: ${esc(ip)}</span>`).join('') +
    // Permitted rfc822Name constraints; each falls under a permitted DNS name, so DNS verification covers it
    (c.name_constraints_email || []).map(e => `<span class="constraint-tag" title="Email (rfc822Name) constraint, covered by the DNS verification of its domain">Email: ${esc(e)}</span>`).join('');
}

// ============================================
// UTILITY FUNCTIONS
// ============================================

export function extractCN(subject) {
  const s = String(subject ?? '');
  const m = s.match(/CN=([^,]+)/);
  return m ? m[1] : s;
}
