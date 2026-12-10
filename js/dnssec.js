/*
 * OpenAuthority: DNSSEC status from the signed release and check evidence; release info
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { evidenceHash } from './log.js';
import { num } from './util.js';
// ============================================
// DNSSEC
// ============================================
// The API records DNSSEC at check time in each DNS check's evidence
// (dnssec.status: proven | unsigned | unsupported | invalid), and since release
// format 3 the signed trust store release states each included CA's status:
//   dnssec: { status: proven | partial | none, domains: [{ domain, status }] }
// taken from the latest *successful* check of each domain ("not recorded" for
// evidence from before check-time validation).
//
// The release is the source of truth for the CAs it includes. CAs outside it
// (probationary ones, or any CA while the release predates format 3) are worked
// out from the evidence with the same rule. Evidence is immutable, so it is
// cached by hash.

export const evidenceCache = new Map(); // sha256 -> Promise<object|null>
export const caDnssecCache = new Map(); // CA id -> Promise<summary>
export let releaseInfoPromise = null;  // Promise<{ releaseId, map: Map<caId, dnssec> }>

export function fetchEvidence(hash) {
  if (!evidenceCache.has(hash)) {
    const p = fetch(`/api/v2/evidence/${hash}`)
      .then(r => (r.ok ? r.json() : null))
      .catch(() => null);
    evidenceCache.set(hash, p);
  }
  return evidenceCache.get(hash);
}

const emptyRelease = () => ({ loaded: false, releaseId: null, releaseFormat: 0, generatedAt: null, certs: [], map: new Map(), included: new Set(), excluded: new Map() });

// Index a release: certs is its CA list, excluded the active CAs it left out
function indexRelease({ releaseId, releaseFormat, generatedAt, certs, excluded }) {
  const map = new Map();       // CA id -> dnssec, since release format 3
  const included = new Set();  // CA ids in the release
  const left = new Map();      // CA id -> reason an active CA was left out
  for (const c of certs) {
    included.add(String(c.ca_id));
    if (c?.dnssec?.status) map.set(String(c.ca_id), c.dnssec);
  }
  for (const x of excluded) left.set(String(x.ca_id), x.reason || '');
  return { loaded: true, releaseId: releaseId ?? null, releaseFormat: num(releaseFormat), generatedAt: generatedAt || null, certs, map, included, excluded: left };
}

// The current release, from the light summary (no PEMs or evidence). Falls back
// to the full signed release on an API without the summary.
export function releaseInfo() {
  if (!releaseInfoPromise) {
    releaseInfoPromise = fetch('/api/v2/release/summary')
      .then(r => (r.ok ? r.json() : null))
      .catch(() => null)
      .then(s => s?.release && Array.isArray(s.certificates)
        ? indexRelease({ releaseId: s.release.id, releaseFormat: s.release.release_format, generatedAt: s.release.generatedAt, certs: s.certificates, excluded: s.excluded || [] })
        : fetch('/api/v2/export?format=json')
          .then(r => (r.ok ? r.json() : null))
          .then(d => d?.manifest ? indexRelease({
            releaseId: d.release?.id ?? d.manifest.release_id,
            releaseFormat: d.manifest.release_format,
            generatedAt: d.manifest.generatedAt || d.release?.generatedAt,
            certs: d.manifest.certificates || [],
            excluded: d._meta?.excluded || d.release?.excluded || []
          }) : emptyRelease()))
      .catch(emptyRelease);
  }
  return releaseInfoPromise;
}

export const DNSSEC_STATES = {
  proven: { label: 'Signed answer validated to the root', tone: 'good' },
  weak: { label: 'Validated, but with a weak algorithm: not proven', tone: 'warn' },
  unsigned: { label: 'Zone not signed: resolver agreement only', tone: 'neutral' },
  unsupported: { label: 'Signed with an algorithm that can’t be checked here', tone: 'neutral' },
  invalid: { label: 'Signatures did not validate', tone: 'bad' },
  'not recorded': { label: 'Checked before DNSSEC was validated at check time', tone: 'neutral' }
};
export const dnssecState = status => DNSSEC_STATES[status] || { label: String(status), tone: 'neutral' };

export const overallDnssec = domains => {
  const proven = domains.filter(d => d.status === 'proven').length;
  return proven && proven === domains.length ? 'proven' : proven ? 'partial' : 'none';
};

// Same rule as the release: the latest successful DNS check of each domain
export async function dnssecFromLog(entries) {
  const latest = new Map();
  for (const l of entries) { // newest first
    if (l.check_type === 'dns' && l.success && !latest.has(l.target)) latest.set(l.target, l);
  }
  const domains = await Promise.all([...latest.values()].map(async l => {
    const hash = evidenceHash(l.details);
    const ev = hash ? await fetchEvidence(hash) : null;
    return {
      domain: l.target,
      status: typeof ev?.dnssec?.status === 'string' ? ev.dnssec.status : 'not recorded',
      detail: ev?.dnssec?.detail || '',
      weakLinks: weakLinks(ev?.dnssec?.weak_links),
      checkedAt: l.checked_at,
      evidence: hash
    };
  }));
  domains.sort((a, b) => (a.domain < b.domain ? -1 : 1));
  return domains;
}

// Zones of a validated chain that use weak algorithms: [{ zone, problem }]
export const weakLinks = list => (Array.isArray(list) ? list : [])
  .filter(w => w && w.zone !== undefined).map(w => ({ zone: String(w.zone), problem: String(w.problem || '') }));
const releaseDomains = r => (r?.domains || []).map(d => ({ domain: d.domain, status: d.status, weakLinks: weakLinks(d.weak_links) }));

export function summarize(domains, source, release) {
  return {
    status: release?.status || overallDnssec(domains),
    domains,
    proven: domains.filter(d => d.status === 'proven').length,
    weak: domains.filter(d => d.status === 'weak').length,
    total: domains.length,
    source
  };
}

// DNSSEC status of a CA. `logs` (newest first) can be passed when already loaded;
// `names` are its permitted DNS names, for when the release lists no domains.
export function caDnssec(caId, logs, names = []) {
  const key = String(num(caId));
  if (!logs && caDnssecCache.has(key)) return caDnssecCache.get(key);
  const p = (async () => {
    const { releaseId, map } = await releaseInfo();
    const fromRelease = map.get(key);
    if (fromRelease && !logs) {
      // The full release lists each domain; the summary only the overall status,
      // which is enough when every domain is proven
      if (fromRelease.domains) {
        const domains = releaseDomains(fromRelease);
        return { ...summarize(domains, 'release', fromRelease), releaseId };
      }
      if (fromRelease.status === 'proven' && names.length) {
        const domains = names.map(n => ({ domain: String(n).replace(/^\./, ''), status: 'proven' }));
        return { ...summarize(domains, 'release', fromRelease), releaseId };
      }
    }
    let entries = logs;
    if (!entries) {
      const res = await fetch(`/api/v2/audit-log?ca_id=${num(caId)}&limit=50`);
      if (!res.ok) throw new Error(`Request failed (${res.status})`);
      entries = (await res.json()).logs || [];
    }
    let domains = await dnssecFromLog(entries);
    // No successful checks in the loaded history: fall back to the release's own list
    if (fromRelease && !domains.length) {
      domains = releaseDomains(fromRelease);
    } else if (fromRelease) {
      // Evidence recorded before weak links were: take them from the release
      const fromRel = new Map(releaseDomains(fromRelease).map(d => [d.domain, d.weakLinks]));
      domains = domains.map(d => (d.weakLinks.length || !fromRel.get(d.domain)?.length ? d : { ...d, weakLinks: fromRel.get(d.domain) }));
    }
    // In the dialog: per-domain detail from the evidence, overall status from the signed release when it has one
    return fromRelease
      ? { ...summarize(domains, 'release', fromRelease), releaseId }
      : summarize(domains, 'evidence');
  })();
  if (!logs) {
    caDnssecCache.set(key, p);
    p.catch(() => caDnssecCache.delete(key));
  }
  return p;
}
