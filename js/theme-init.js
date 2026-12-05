/*
 * OpenAuthority: apply the saved theme before the page renders (no flash).
 * A classic script loaded in <head>: the CSP forbids inline scripts.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
try {
  var theme = localStorage.getItem('oa-theme');
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
} catch (e) { /* storage unavailable: follow the system */ }
