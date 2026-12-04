/*
 * OpenAuthority: Page buttons
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { $ } from './util.js';
// ============================================
// PAGINATION
// ============================================

export function renderPagination(id, current, total, onChange) {
  const el = $('#' + id);
  if (!el || total <= 1) {
    if (el) el.innerHTML = '';
    return;
  }

  let html = `<button class="pagination-btn" data-page="${current - 1}"${current === 1 ? ' disabled' : ''} aria-label="Previous page">← Prev</button>`;

  const max = 5;
  let start = Math.max(1, current - Math.floor(max / 2));
  let end = Math.min(total, start + max - 1);

  if (end - start < max - 1) {
    start = Math.max(1, end - max + 1);
  }

  if (start > 1) html += '<span class="pagination-info">...</span>';

  for (let i = start; i <= end; i++) {
    html += `<button class="pagination-btn${i === current ? ' active' : ''}" data-page="${i}"${i === current ? ' aria-current="page"' : ''}>${i}</button>`;
  }

  if (end < total) html += '<span class="pagination-info">...</span>';

  html += `<button class="pagination-btn" data-page="${current + 1}"${current === total ? ' disabled' : ''} aria-label="Next page">Next →</button>`;
  html += `<span class="pagination-info">Page ${current} of ${total}</span>`;

  el.innerHTML = html;

  el.querySelectorAll('.pagination-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      if (btn.disabled) return;
      const page = parseInt(btn.dataset.page, 10);
      if (page !== current) onChange(page);
    });
  });
}
