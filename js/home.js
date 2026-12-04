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
import { $, num, timeHtml } from './util.js';
// ============================================
// HOME: LIVE STATUS
// ============================================

export async function loadLiveStats() {
  const box = $('#liveStats');
  if (!box) return;
  const [head, certs] = await Promise.allSettled([
    fetchJSON('statsHead', '/api/transparency/tree-head'),
    fetchJSON('statsCerts', '/api/certificates?limit=1')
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
