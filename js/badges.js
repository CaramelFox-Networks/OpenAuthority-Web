/*
 * OpenAuthority: At-a-glance CA badges
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { dnssecState } from './dnssec.js';
import { MAX_CONSECUTIVE_FAILURES, cssToken, esc, num, timeHtml } from './util.js';
// ============================================
// CA BADGES
// ============================================
// Tones: good (a positive property), neutral (worth knowing), warn (needs
// attention), bad (a problem). Each badge appears only when its data is
// present, so older API responses simply show fewer badges.

export const EXPIRY_WARNING_DAYS = 90;
export const STALE_HOURS = 48;          // VERIFICATION_STALENESS_HOURS in the API
export const DAY_MS = 86400000;

export function badgeHtml(tone, label, title, icon) {
  return `<span class="ca-badge tone-${cssToken(tone)}" title="${esc(title)}">${icon ? `<svg class="icon-sm" aria-hidden="true"><use href="#${icon}"/></svg>` : ''}${esc(label)}</span>`;
}

export function dnssecBadgeHtml(s) {
  if (!s || !s.total) return '';
  const from = s.source === 'release' ? 'the signed trust store release' : 'the check evidence';
  if (s.status === 'proven') {
    return badgeHtml('good', 'DNSSEC', `Every domain's latest successful DNS check was a DNSSEC-signed answer validated to the root (from ${from})`, 'i-shield-check');
  }
  if (s.weak) {
    return badgeHtml('warn', s.total > 1 ? `DNSSEC · ${s.weak}/${s.total} weak` : 'DNSSEC · weak', `${s.weak} of ${s.total} domains validate, but their own zones sign with a weak algorithm (such as ECDSA P-256 or RSA/SHA-1), so they don't count as DNSSEC-proven${s.proven ? `; ${s.proven} are proven` : ''} (from ${from})`, 'i-shield');
  }
  if (s.status === 'partial') {
    return badgeHtml('neutral', `DNSSEC · ${s.proven}/${s.total}`, `${s.proven} of ${s.total} domains had a DNSSEC-validated answer at their latest successful check (from ${from})`, 'i-shield-check');
  }
  // Only claim "no DNSSEC" when every domain's evidence actually recorded an unsigned zone
  if (s.domains.every(d => d.status === 'unsigned' || d.status === 'unsupported')) {
    return badgeHtml('neutral', 'No DNSSEC', 'No domain is DNSSEC-signed, so checks rely on two independent resolvers agreeing');
  }
  return '';
}

export const keyLabel = k => !k ? '' : k.type === 'EC' ? `EC ${k.curve || ''}`.trim()
  : k.bits ? `${k.type} ${k.bits}` : k.type;
export const sigHash = k => (/(md5|sha1|sha-?1|sha256|sha384|sha512)/i.exec(k?.signature_algorithm || '')?.[1] || '').toUpperCase().replace('SHA', 'SHA-').replace('SHA--', 'SHA-');

// The CA key and signature algorithm policy (OpenAuthority 3.0, docs/CA_POLICY.md): RSA of at least
// 3072 bits signing with SHA-256/384/512, or ECDSA P-384 signing with SHA-384. Everything else is refused.
export function weakKeyReason(k) {
  if (!k?.type) return '';
  const reasons = [];
  const sig = String(k.signature_algorithm || '');
  const hash = (/(md5|sha-?1(?!\d)|sha-?224|sha-?256|sha-?384|sha-?512)/i.exec(sig)?.[1] || '').toLowerCase().replace('-', '');
  if (k.type === 'RSA' || k.type === 'RSA-PSS') {
    if (k.bits && k.bits < 3072) reasons.push(`a ${k.bits}-bit RSA key (under 3072 bits)`);
    if (hash && !['sha256', 'sha384', 'sha512'].includes(hash)) reasons.push(`a ${sig} signature`);
  } else if (k.type === 'EC') {
    const curve = String(k.curve || '');
    if (curve && !/^(P-384|secp384r1)$/i.test(curve)) reasons.push(`an ECDSA ${curve} key (only P-384 is allowed)`);
    if (hash && hash !== 'sha384') reasons.push(`a ${sig} signature (ECDSA P-384 must sign with SHA-384)`);
  } else {
    reasons.push(`a ${k.type} key (only RSA and ECDSA P-384 are allowed)`);
  }
  return reasons.join(' and ');
}

// Active CA with no successful check for STALE_HOURS (needs last_success_at from the API)
export function isStale(c) {
  if (!('last_success_at' in c) || c.status !== 'active') return false;
  const last = c.last_success_at ? new Date(c.last_success_at).getTime() : NaN;
  return !Number.isFinite(last) || Date.now() - last > STALE_HOURS * 3600e3;
}

// Badges that come straight from the certificate API (shown immediately)
export function healthBadges(c) {
  const out = [];
  const now = Date.now();

  if (c.ip_scope === 'unconstrained') {
    out.push(badgeHtml('warn', 'IP: any', 'This CA lists no IP ranges and doesn’t exclude IP addresses, so it can sign for any IP address. See the FAQ for why this is accepted.'));
  } else if (c.ip_scope === 'permitted') {
    out.push(badgeHtml('good', 'IP: RDAP-verified', 'This CA may issue only for its listed IP ranges, each verified through RDAP'));
  }

  const failures = num(c.consecutive_failures);
  if (c.consecutive_failures !== undefined && failures > 0) {
    out.push(badgeHtml('bad', `Failing checks ${failures}/${MAX_CONSECUTIVE_FAILURES}`,
      `The last ${failures} check${failures === 1 ? '' : 's'} failed. The CA is revoked after ${MAX_CONSECUTIVE_FAILURES} consecutive failures.`));
  }

  if (isStale(c)) {
    out.push(badgeHtml('warn', 'Stale', c.last_success_at
      ? `No successful check for over ${STALE_HOURS} hours (last ${new Date(c.last_success_at).toLocaleString()}), so it drops out of new trust store releases`
      : 'No successful check on record, so it isn’t included in trust store releases'));
  }

  const expires = new Date(c.not_after).getTime();
  if (Number.isFinite(expires)) {
    const days = Math.ceil((expires - now) / DAY_MS);
    if (days <= 0) out.push(badgeHtml('bad', 'Expired', `The certificate expired on ${new Date(c.not_after).toLocaleDateString()}`));
    else if (days <= EXPIRY_WARNING_DAYS) out.push(badgeHtml('warn', 'Expires soon', `The certificate expires in ${days} day${days === 1 ? '' : 's'} (${new Date(c.not_after).toLocaleDateString()})`));
  }

  const weak = weakKeyReason(c.key);
  if (weak) out.push(badgeHtml('bad', 'Weak key', `This CA uses ${weak}, which the CA key policy refuses: RSA of at least 3072 bits or ECDSA P-384 only. A CA that fails it is revoked by the next constraint re-evaluation.`));

  return out;
}

// Badges that need the trust store release (filled in when it has loaded)
export function releaseBadges(c, s, release) {
  const out = [dnssecBadgeHtml(s)];
  const id = String(num(c.id));
  if (c.status === 'active' && release?.loaded && !release.included.has(id) && !isStale(c)) {
    const reason = release.excluded.get(id);
    out.push(badgeHtml('warn', 'Not in release', reason
      ? `Left out of trust store release${release.releaseId ? ` #${release.releaseId}` : ''}: ${reason}`
      : `Not in the current trust store release${release.releaseId ? ` (#${release.releaseId})` : ''}. Releases are rebuilt after each checkpoint.`));
  }
  return out.filter(Boolean);
}

// The weak links of a DNSSEC chain. A weak TLD or root is outside the domain owner's control.
export function weakLinksHtml(links) {
  if (!links?.length) return '';
  return `<ul class="weak-links">${links.map(w => `<li><span class="result result-warn">⚠</span> <code>${esc(w.zone)}</code> ${esc(w.problem)}</li>`).join('')}</ul>`;
}

export function dnssecSectionHtml(s) {
  if (!s.total) return '<p class="text-sm c-secondary">This CA has no successful DNS checks yet.</p>';
  const pending = s.domains.filter(d => d.status === 'not recorded').length;
  const intro = s.weak && s.status !== 'proven'
    ? `<p class="dnssec-summary">${s.weak === s.total ? (s.total === 1 ? 'Its domain validates' : 'Every domain validates') : `${s.weak} of ${s.total} domains validate`} to the root, but ${s.weak === 1 ? 'its' : 'their'} own zone${s.weak === 1 ? ' signs' : 's sign'} with a weak algorithm, so ${s.weak === 1 ? 'it doesn’t' : 'they don’t'} count as DNSSEC-proven. Re-signing the zone with a strong algorithm (such as Ed25519 or ECDSA P-384) makes the checks provable again.</p>`
    : s.status !== 'proven' && pending === s.total - s.proven && pending
    ? `<p class="dnssec-summary">${s.proven ? `${s.proven} of ${s.total} domains are DNSSEC-validated. ` : ''}${pending === 1 && s.total === 1 ? 'Its latest successful check' : `The latest successful check of ${pending === s.total ? 'each domain' : `the other ${pending}`}`} ran before DNSSEC was validated at check time, so no DNSSEC status is recorded yet. The next check will record one.</p>`
    : s.status === 'proven'
    ? `<p class="dnssec-summary ok">✓ ${s.total === 1 ? 'Its domain is' : `All ${s.total} domains are`} DNSSEC-signed, and the latest successful check validated each signed answer to the root. These checks are provable, not just reported.</p>`
    : `<p class="dnssec-summary">${s.proven ? `${s.proven} of ${s.total} domains are DNSSEC-validated.` : 'No domain had a DNSSEC-validated answer at its latest successful check.'} Checks on unsigned zones rely on two independent resolvers agreeing; signing the zone makes them provable.</p>`;
  const source = s.source === 'release'
    ? `<p class="kv-note mb-05">Overall status as stated in the signed trust store release${s.releaseId ? ` #${esc(s.releaseId)}` : ''}; the monitor checks it against the evidence.</p>`
    : '<p class="kv-note mb-05">No signed release states this CA’s DNSSEC status yet, so this is read from the check evidence.</p>';
  const rows = s.domains.map(d => {
    const st = dnssecState(d.status);
    const meta = [
      d.detail ? esc(d.detail) : '',
      d.checkedAt ? `checked ${timeHtml(d.checkedAt)}` : '',
      d.evidence ? `<a href="#evidence/${d.evidence}">Evidence</a>` : ''
    ].filter(Boolean).join(' · ');
    return `<div class="dnssec-row">
      <div class="dnssec-row-main"><code>${esc(d.domain)}</code><span class="event-badge tone-${cssToken(st.tone)}">${esc(st.label)}</span></div>
      ${meta ? `<div class="kv-note">${meta}</div>` : ''}
      ${weakLinksHtml(d.weakLinks)}
    </div>`;
  }).join('');
  return `${intro}${source}<div class="dnssec-list">${rows}</div>`;
}
