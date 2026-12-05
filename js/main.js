/*
 * OpenAuthority: Entry point
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

// Registers the delegated click, key and input handlers
import './events.js';
import { whenIdle } from './api.js';
import { loadFooterStatus, loadLiveStats } from './home.js';
import { renderThemeButton } from './theme.js';
import { initRouter, prefetchAllPartials } from './router.js';
import { $, $$, num, relTime } from './util.js';
// ============================================
// INITIALIZATION
// ============================================

// Relative times ("5 min ago") are re-rendered every minute while the page is visible
export function refreshRelativeTimes() {
  if (document.hidden) return;
  $$('time[datetime]').forEach(t => {
    const text = relTime(t.getAttribute('datetime'));
    if (text && t.textContent !== text) t.textContent = text;
  });
}

export function setCopyrightYears() {
  const el = $('#copyrightYears');
  if (!el) return;
  const since = num(el.dataset.since);
  const year = new Date().getFullYear();
  el.textContent = since && year > since ? `${since}–${year}` : String(since || year);
}

document.addEventListener('DOMContentLoaded', () => {
  setCopyrightYears();
  renderThemeButton();
  setInterval(refreshRelativeTimes, 60000);
  document.addEventListener('visibilitychange', refreshRelativeTimes);
  initRouter();

  // Warm the cache for the other tabs and fetch live numbers once the page is idle
  window.addEventListener('load', () => whenIdle(() => {
    prefetchAllPartials();
    loadLiveStats();
    loadFooterStatus();
  }), { once: true });
});
