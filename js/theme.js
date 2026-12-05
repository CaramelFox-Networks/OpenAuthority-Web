/*
 * OpenAuthority: light / dark / system theme switch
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

const THEME_KEY = 'oa-theme';
const ORDER = ['system', 'light', 'dark'];
const LABELS = { system: 'System theme', light: 'Light theme', dark: 'Dark theme' };
const ICONS = { system: 'i-theme-auto', light: 'i-sun', dark: 'i-moon' };

export function currentTheme() {
  const t = document.documentElement.dataset.theme;
  return t === 'light' || t === 'dark' ? t : 'system';
}

export function applyTheme(theme) {
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
  try {
    if (theme === 'system') localStorage.removeItem(THEME_KEY);
    else localStorage.setItem(THEME_KEY, theme);
  } catch { /* storage unavailable: applies to this page only */ }
  renderThemeButton();
}

export function renderThemeButton() {
  const btn = $('#themeToggle');
  if (!btn) return;
  const theme = currentTheme();
  const next = ORDER[(ORDER.indexOf(theme) + 1) % ORDER.length];
  btn.setAttribute('aria-label', `${LABELS[theme]}. Switch to ${LABELS[next].toLowerCase()}`);
  btn.title = `${LABELS[theme]} (click for ${LABELS[next].toLowerCase()})`;
  btn.querySelector('use')?.setAttribute('href', `#${ICONS[theme]}`);
}

export function cycleTheme() {
  const theme = currentTheme();
  applyTheme(ORDER[(ORDER.indexOf(theme) + 1) % ORDER.length]);
}
