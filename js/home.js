/*
 * OpenAuthority: Home page live status strip
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { fetchJSON } from './api.js';
import { healthSummary } from './transparency.js';
import { $, num, timeHtml } from './util.js';
// ============================================
// HOME: LIVE STATUS
// ============================================

export async function loadLiveStats() {
  const box = $('#liveStats');
  if (!box) return;
  const [head, certs] = await Promise.allSettled([
    fetchJSON('statsHead', '/api/v2/transparency/tree-head'),
    fetchJSON('statsCerts', '/api/v2/certificates?limit=1')
  ]);
  let shown = false;
  if (head.status === 'fulfilled') {
    const h = head.value;
    box.querySelector('[data-stat="entries"]').textContent = num(h.currentTreeSize ?? h.treeSize).toLocaleString();
    box.querySelector('[data-stat="checkpoint"]').innerHTML = `#${num(h.checkpointId)} · ${timeHtml(h.timestamp)}`;
    shown = true;
  }
  if (certs.status === 'fulfilled') {
    box.querySelector('[data-stat="cas"]').textContent = num(certs.value.pagination?.total).toLocaleString();
    shown = true;
  }
  box.hidden = !shown;
}

// Footer: one dot summarising /api/v2/health, linking to the Transparency page's status panel
export async function loadFooterStatus() {
  const link = $('#statusLink');
  if (!link) return;
  try {
    const res = await fetch('/api/v2/health');
    if (!res.ok) throw new Error(String(res.status));
    const { state, problems } = healthSummary(await res.json());
    link.classList.add(`tone-${state}`);
    $('#statusText').textContent = state === 'good' ? 'All systems normal'
      : `${problems} job${problems === 1 ? '' : 's'} need${problems === 1 ? 's' : ''} attention`;
  } catch {
    link.classList.add('tone-warn');
    $('#statusText').textContent = 'Status unavailable';
  }
}
