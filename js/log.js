/*
 * OpenAuthority: Transparency log entries: labels, evidence and proof links
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { cssToken, esc, num, passFailHtml } from './util.js';
// ============================================
// LOG ENTRIES
// ============================================

export const EVENT_TYPES = {
  dns: { label: 'DNS check', check: true },
  whois: { label: 'RDAP check', check: true },
  certificate_added: { label: 'Enrolled', tone: 'good' },
  certificate_promoted: { label: 'Promoted to active', tone: 'good' },
  certificate_reinstated: { label: 'Reinstated', tone: 'good' },
  certificate_revoked: { label: 'Revoked', tone: 'bad' },
  certificate_expired: { label: 'Expired', tone: 'bad' },
  constraints_reevaluated: { label: 'Constraints re-evaluated', tone: 'neutral' },
  certificate_superseded: { label: 'Superseded by reissue', tone: 'neutral' },
  certificate_reenrolled: { label: 'Re-enrolled', tone: 'good' },
  external_anchor: { label: 'External anchor', tone: 'neutral' }
};

export const eventInfo = type => EVENT_TYPES[type] || { label: String(type ?? 'Event').replace(/_/g, ' '), tone: 'neutral' };

// Check entries reference their raw DNS/RDAP evidence as "[evidence sha256:<hash>]"
export const EVIDENCE_REF = /\s*\[evidence sha256:([0-9a-f]{64})\]/;
export const evidenceHash = details => EVIDENCE_REF.exec(String(details ?? ''))?.[1] || null;
export const stripEvidence = details => String(details ?? '').replace(EVIDENCE_REF, '').trim();

// Event column: checks are plain text, lifecycle events get a coloured badge
export function eventLabelHtml(l) {
  const info = eventInfo(l.check_type);
  if (info.check) return esc(info.label);
  return `<span class="event-badge tone-${cssToken(info.tone)}">${esc(info.label)}</span>`;
}

// Result column: only checks pass or fail
export function eventResultHtml(l) {
  return eventInfo(l.check_type).check ? passFailHtml(l.success) : '<span class="c-tertiary">—</span>';
}

export function entryNoteHtml(l) {
  // Successful checks only say "Verified"; failures and lifecycle events explain themselves
  const info = eventInfo(l.check_type);
  if (info.check && l.success) return '';
  const note = stripEvidence(l.details);
  return note ? `<div class="cell-note">${esc(note)}</div>` : '';
}

// Lifecycle events target the CA's subject DN, which the CA column / dialog title already show
export function entryTargetHtml(l) {
  const info = eventInfo(l.check_type);
  const target = String(l.target ?? '');
  const showTarget = info.check || !/\bCN=|\bO=/.test(target);
  return (showTarget ? `<span class="mono-sm">${esc(target)}</span>` : '') + entryNoteHtml(l);
}

export function entryLinksHtml(l) {
  const links = [];
  const ev = evidenceHash(l.details);
  if (ev) links.push(`<a href="#evidence/${ev}?entry=${num(l.id)}${l.ca_id != null ? `&ca=${num(l.ca_id)}` : ''}" title="What the resolvers or registry returned, SHA-256 ${ev}">Evidence</a>`);
  if (l.id !== undefined && l.id !== null) {
    const pos = l.tree_position !== undefined && l.tree_position !== null ? `#${num(l.tree_position)}` : 'Proof';
    links.push(`<a href="/api/v2/transparency/proof/${num(l.id)}" target="_blank" rel="noopener" title="Inclusion proof for this log entry">${pos}</a>`);
  }
  return links.length ? `<span class="entry-links">${links.join('')}</span>` : '—';
}
