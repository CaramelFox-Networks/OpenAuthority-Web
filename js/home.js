/*
 * OpenAuthority: Home page live status panel
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { fetchAllCertificates, fetchJSON } from './api.js';
import { releaseInfo } from './dnssec.js';
import { healthSummary, sigLabel } from './transparency.js';
import { $, cssToken, esc, num, timeHtml } from './util.js';
// ============================================
// HOME: LIVE STATUS
// ============================================

// /api/v2/health, fetched once for the home panel and the footer
let healthPromise = null;
function fetchHealth() {
  if (!healthPromise) {
    healthPromise = fetch('/api/v2/health').then(res => {
      if (!res.ok) throw new Error(String(res.status));
      return res.json();
    });
    healthPromise.catch(() => { healthPromise = null; });
  }
  return healthPromise;
}

function setStat(box, key, html) {
  const el = box.querySelector(`[data-stat="${key}"]`);
  if (el) el.innerHTML = html;
}

const plural = (n, one, many = one + 's') => `${num(n).toLocaleString()} ${n === 1 ? one : many}`;

export async function loadLiveStats() {
  const box = $('#statusPanel');
  if (!box) return;
  const [head, certs, release, keys, health] = await Promise.allSettled([
    fetchJSON('statsHead', '/api/v2/transparency/tree-head'),
    fetchAllCertificates(),
    releaseInfo(),
    fetch('/api/v2/public-key').then(r => (r.ok ? r.json() : null)),
    fetchHealth()
  ]);

  if (certs.status === 'fulfilled') {
    const list = certs.value;
    const active = list.filter(c => c.status === 'active').length;
    setStat(box, 'cas', esc(plural(active, 'active CA')));
    setStat(box, 'casNote', `${esc(plural(list.length - active, 'probationary', 'probationary'))} · <a href="#certificates" data-switch-tab="certificates">browse</a>`);
  } else setStat(box, 'cas', 'Unavailable');

  if (release.status === 'fulfilled' && release.value.loaded) {
    const r = release.value;
    setStat(box, 'release', r.releaseId ? `#${esc(r.releaseId)} · ${esc(plural(r.certs.length, 'CA'))}` : esc(plural(r.certs.length, 'CA')));
    setStat(box, 'releaseNote', `${r.generatedAt ? `Generated ${timeHtml(r.generatedAt)} · ` : ''}<a href="#install" data-switch-tab="install">install</a>`);
  } else setStat(box, 'release', 'None published yet');

  if (head.status === 'fulfilled') {
    const h = head.value;
    setStat(box, 'entries', esc(plural(num(h.currentTreeSize ?? h.treeSize), 'entry', 'entries')));
    setStat(box, 'checkpoint', `Checkpoint #${num(h.checkpointId)} signed ${timeHtml(h.timestamp)}`);
    setStat(box, 'keys', sigLabel(h.signature, h.signatures, h.signatureAlgorithm));
    const transition = keys.status === 'fulfilled' ? keys.value?.keyTransition : null;
    setStat(box, 'keysNote', h.signatures
      ? `Post-quantum hybrid${transition?.checkpointId ? ` since checkpoint #${num(transition.checkpointId)}` : ''}; both must verify`
      : transition?.checkpointId ? `Hybrid post-quantum keys from checkpoint #${num(transition.checkpointId)}` : 'Hybrid post-quantum keys are planned');
  } else {
    setStat(box, 'entries', 'Unavailable');
    setStat(box, 'keys', '—');
  }

  if (health.status === 'fulfilled') {
    const { state, rows, problems } = healthSummary(health.value);
    setStat(box, 'health', `<span class="status-dot-inline tone-${cssToken(state)}" aria-hidden="true"></span>${state === 'good' ? 'All running normally' : esc(plural(problems, 'job')) + (problems === 1 ? ' needs' : ' need') + ' attention'}`);
    setStat(box, 'healthNote', esc(plural(rows.length, 'job')) + ' checked');
  } else setStat(box, 'health', 'Unavailable');
}

// Footer: one dot summarising /api/v2/health, linking to the Transparency page's status panel
export async function loadFooterStatus() {
  const link = $('#statusLink');
  if (!link) return;
  try {
    const { state, problems } = healthSummary(await fetchHealth());
    link.classList.add(`tone-${state}`);
    $('#statusText').textContent = state === 'good' ? 'All systems normal'
      : `${problems} job${problems === 1 ? '' : 's'} need${problems === 1 ? 's' : ''} attention`;
  } catch {
    link.classList.add('tone-warn');
    $('#statusText').textContent = 'Status unavailable';
  }
}
