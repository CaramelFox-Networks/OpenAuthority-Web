/*
 * OpenAuthority: FAQ answers that can be linked to (#faq?q=<id>)
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { parseHash } from './router.js';
import { $$ } from './util.js';

// Open one answer (closing the others); optionally scroll it into view
export function openFaqItem(item, { scroll = false } = {}) {
  $$('.faq-item').forEach(i => {
    i.classList.remove('open');
    i.querySelector('.faq-question')?.setAttribute('aria-expanded', 'false');
  });
  if (!item) return;
  item.classList.add('open');
  item.querySelector('.faq-question')?.setAttribute('aria-expanded', 'true');
  if (scroll) {
    item.scrollIntoView({ block: 'start' });
    item.querySelector('.faq-question')?.focus({ preventScroll: true });
  }
}

// #faq?q=ip-addresses opens and scrolls to that answer
export function openFaqFromHash() {
  const id = parseHash().params.get('q');
  if (!id || !/^[a-z0-9-]+$/.test(id)) return;
  const item = document.getElementById(`faq-${id}`);
  if (item) openFaqItem(item, { scroll: true });
}

// Clicking a question toggles it and keeps the URL pointing at the open answer
export function toggleFaqItem(question) {
  const item = question.parentElement;
  const wasOpen = item.classList.contains('open');
  openFaqItem(wasOpen ? null : item);
  const id = !wasOpen && item.id?.startsWith('faq-') ? item.id.slice(4) : '';
  history.replaceState({ ...history.state, tab: 'faq' }, '', id ? `#faq?q=${id}` : '#faq');
}
