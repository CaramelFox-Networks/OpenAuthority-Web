/*
 * OpenAuthority: Tabs, lazy-loaded partials, hash routing and the mobile menu
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { certSearch, initCertControls, loadCertificates, syncCertViewFromHash } from './certificates.js';
import { leaveCaPage, showCaPage } from './ca.js';
import { initUpload } from './enroll.js';
import { loadEvidenceFromHash } from './evidence.js';
import { openFaqFromHash } from './faq.js';
import { initExportFilter, initInstall, loadReleaseInfo } from './export.js';
import { initAuditNav, initConsistencyForm, initLogFilters, initWatchForm, loadAuditLog, loadCheckpoints, loadHealth, loadNoteKey, loadTreeHead, syncLogFilterFromHash } from './transparency.js';
import { $, $$, failHtml, spinnerHtml } from './util.js';
// ============================================
// STATE
// ============================================

// The home page and a CA's page are part of index.html; the other views are partials
export const loadedPartials = new Set(['home', 'ca']);

// True once the visitor has moved within the site, so Back links can use history
export let routedInApp = false;

// Tab titles for SEO/UX
export const tabTitles = {
  home: 'OpenAuthority',
  upload: 'Enroll CA | OpenAuthority',
  certificates: 'Trust Store | OpenAuthority',
  audit: 'Transparency | OpenAuthority',
  install: 'Install | OpenAuthority',
  faq: 'FAQ | OpenAuthority',
  developers: 'Docs | OpenAuthority',
  about: 'About | OpenAuthority',
  evidence: 'Evidence | OpenAuthority',
  ca: 'Trust Store | OpenAuthority'
};

// Valid tabs for routing
export const validTabs = ['home', 'upload', 'certificates', 'audit', 'install', 'faq', 'developers', 'about', 'evidence', 'ca'];

// Older and alternative addresses for a view: #export is now #install, the API page is Docs
export const tabAliases = { export: 'install', docs: 'developers', api: 'developers' };

// Views that are not in the navigation, and the tab highlighted while they show
const navParent = { evidence: 'audit', ca: 'certificates' };

// Platform detection
export function detectPlatform() {
  const ua = navigator.userAgent.toLowerCase();
  if (/iphone|ipad|ipod/.test(ua)) return 'ios';
  if (/macintosh|mac os x/.test(ua) && 'ontouchend' in document) return 'ios';
  if (/macintosh|mac os x/.test(ua)) return 'macos';
  if (/android/.test(ua)) return 'android';
  if (/windows/.test(ua)) return 'windows';
  if (/linux/.test(ua)) return 'linux';
  return 'unknown';
}

export function highlightRecommendedDownload() {
  $$('.download-card').forEach(c => {
    c.classList.remove('recommended');
    c.querySelector('.badge')?.remove();
  });

  const platform = detectPlatform();
  let id, name;

  switch (platform) {
    case 'ios':
    case 'macos':
      id = 'dl-mobileconfig';
      name = 'your device';
      break;
    case 'android':
      id = 'dl-zip';
      name = 'Android';
      break;
    case 'windows':
      id = 'dl-zip';
      name = 'Windows';
      break;
    case 'linux':
      id = 'dl-p11kit';
      name = 'Linux';
      break;
    default:
      return;
  }

  const card = $('#' + id);
  if (card) {
    card.classList.add('recommended');
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = 'Recommended';
    card.insertBefore(badge, card.firstChild);
  }

  const txt = $('#recommendedText');
  if (txt) txt.textContent = `We detected ${name}. The recommended format is highlighted.`;
}

// ============================================
// PARTIALS (lazy-loaded, prefetched in the background)
// ============================================

export const partialCache = new Map();   // name -> Promise<string>
export const partialLoads = new Map();   // name -> Promise<boolean> (in-progress inserts)

export function fetchPartial(name) {
  if (!partialCache.has(name)) {
    // No .html: Cloudflare Pages serves partials/x.html at partials/x and redirects the .html address
    const p = fetch(`partials/${name}`).then(res => {
      if (!res.ok) throw new Error('Failed to load');
      return res.text();
    });
    // Let a failed fetch be retried later
    p.catch(() => partialCache.delete(name));
    partialCache.set(name, p);
  }
  return partialCache.get(name);
}

export function prefetchPartial(name) {
  name = tabAliases[name] || name;
  if (validTabs.includes(name) && !loadedPartials.has(name)) {
    fetchPartial(name).catch(() => {});
  }
}

export function prefetchAllPartials() {
  validTabs.forEach(prefetchPartial);
}

export function loadPartial(name) {
  if (loadedPartials.has(name)) return Promise.resolve(true);
  if (partialLoads.has(name)) return partialLoads.get(name);

  const container = $('#' + name);
  if (!container) return Promise.resolve(false);

  container.innerHTML = spinnerHtml('Loading...');

  const load = fetchPartial(name)
    .then(html => {
      container.innerHTML = html;
      loadedPartials.add(name);
      initPartial(name);
      return true;
    })
    .catch(() => {
      container.innerHTML = failHtml('Failed to load this page.', `partial:${name}`);
      return false;
    })
    .finally(() => partialLoads.delete(name));

  partialLoads.set(name, load);
  return load;
}

// Initialize partial-specific functionality
export function initPartial(name) {
  switch (name) {
    case 'upload':
      initUpload();
      break;
    case 'certificates':
      if ($('#certSearch')) $('#certSearch').value = certSearch;
      initCertControls();
      loadCertificates();
      break;
    case 'audit':
      initAuditNav();
      initLogFilters();
      loadHealth();
      loadNoteKey();
      initWatchForm();
      initConsistencyForm();
      loadTreeHead();
      loadCheckpoints();
      loadAuditLog();
      break;
    case 'faq':
      openFaqFromHash();
      break;
    case 'evidence':
      loadEvidenceFromHash();
      break;
    case 'install':
      initInstall(detectPlatform());
      highlightRecommendedDownload();
      loadReleaseInfo();
      initExportFilter();
      break;
  }
}

// ============================================
// ROUTING (Hash-based)
// ============================================
// #<tab> shows a tab; #ca/<id> shows the Trust Store with that CA's details open.

// A tab may carry parameters after "?", e.g. #audit?ca=2&type=failures
export function parseHash() {
  const raw = window.location.hash.slice(1);
  const [hash, query = ''] = raw.split('?');
  const ca = /^ca\/(\d+)$/.exec(hash);
  if (ca) return { tab: 'ca', caId: ca[1], params: new URLSearchParams() };
  const ev = /^evidence\/([0-9a-f]{64})$/i.exec(hash);
  if (ev || hash === 'evidence' || hash.startsWith('evidence/')) {
    return { tab: 'evidence', caId: null, evidence: ev ? ev[1].toLowerCase() : null, params: new URLSearchParams(query) };
  }
  if (tabAliases[hash]) return { tab: tabAliases[hash], caId: null, params: new URLSearchParams(query) };
  const known = validTabs.includes(hash) && hash !== 'ca';
  return { tab: known ? hash : 'home', caId: null, params: new URLSearchParams(query), unknown: !known && hash !== '' ? hash : null };
}

export const getTabFromHash = () => parseHash().tab;

export async function routeFromHash({ restoreScrollY = null } = {}) {
  const { tab, caId, unknown } = parseHash();
  showNotFound(unknown);
  if (caId) {
    await switchTab('ca', { keepHash: true, restoreScrollY });
    showCaPage(caId);
    if (restoreScrollY === null) $('#caTitle')?.focus({ preventScroll: true });
  } else if (tab === 'evidence') {
    await switchTab('evidence', { keepHash: true, restoreScrollY });
    if (loadedPartials.has('evidence')) loadEvidenceFromHash();
  } else {
    await switchTab(tab, { restoreScrollY });
    if (tab === 'audit' && loadedPartials.has('audit')) syncLogFilterFromHash();
    if (tab === 'certificates' && loadedPartials.has('certificates')) syncCertViewFromHash();
    if (tab === 'faq' && loadedPartials.has('faq')) openFaqFromHash();
  }
}

export function initRouter() {
  // Handle browser back/forward buttons: return to where the user was on
  // that tab. The browser's own restoration runs before the tab is visible
  // (when the page is still too short), so it is done by hand instead.
  if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
  window.addEventListener('hashchange', () => {
    routedInApp = true;
    routeFromHash({ restoreScrollY: history.state?.scrollY ?? 0 });
  });
  routeFromHash();
}

// Tab switching with routing
export async function switchTab(tabName, { restoreScrollY = null, keepHash = false } = {}) {
  tabName = tabAliases[tabName] || tabName;
  // Validate tab name
  if (!validTabs.includes(tabName)) {
    tabName = 'home';
  }

  // Update URL hash (without triggering hashchange if already correct)
  const targetHash = tabName === 'home' ? '' : tabName;
  const currentHash = window.location.hash.slice(1);

  if (!keepHash && currentHash.split('?')[0] !== targetHash) {
    // Use replaceState to avoid polluting history on programmatic switches
    const newUrl = tabName === 'home'
      ? window.location.pathname + window.location.search
      : '#' + tabName;
    history.replaceState({ tab: tabName }, '', newUrl);
  }

  // Update page title
  document.title = tabTitles[tabName] || 'OpenAuthority';

  // Leaving a CA's page (including via Back) stops its load; any view change closes the menu
  if (tabName !== 'ca') leaveCaPage();
  setNavOpen(false);

  if (restoreScrollY === null) window.scrollTo(0, 0);

  // Update tab UI
  $$('.tab').forEach(t => {
    t.classList.remove('active');
    t.removeAttribute('aria-current');
  });
  $$('.tab-content').forEach(c => c.classList.remove('active'));

  const activeTab = $(`.tab[data-tab="${navParent[tabName] || tabName}"]`);
  activeTab?.classList.add('active');
  activeTab?.setAttribute('aria-current', 'page');

  const container = $('#' + tabName);
  if (container) {
    container.classList.add('active');
    if (restoreScrollY !== null) window.scrollTo(0, restoreScrollY);
    await loadPartial(tabName);
  }
}

// An address that matches no page: say so on the home page rather than silently showing it
function showNotFound(name) {
  const box = $('#notFound');
  if (!box) return;
  box.hidden = !name;
  box.textContent = name ? `There is no page at #${name.slice(0, 80)}, so here is the home page.` : '';
}

// Mobile navigation menu
export function setNavOpen(open) {
  $('.site-header')?.classList.toggle('nav-open', open);
  $('.nav-toggle')?.setAttribute('aria-expanded', String(open));
}

// Remember where the user was, so Back can return them there
export function saveScrollPosition() {
  history.replaceState({ ...history.state, tab: getTabFromHash(), scrollY: window.scrollY }, '');
}

// Go to an address within the site that is more than a tab, such as #ca/<id>
export function navigateToHash(hash) {
  showNotFound(null);
  setNavOpen(false);
  saveScrollPosition();
  history.pushState({}, '', hash);
  routedInApp = true;
  routeFromHash();
}

export function navigateTo(tabName) {
  tabName = tabAliases[tabName] || tabName;
  showNotFound(null);
  setNavOpen(false);
  saveScrollPosition();
  // Use pushState for user-initiated navigation (enables back button)
  const newUrl = tabName === 'home' ? window.location.pathname : '#' + tabName;
  history.pushState({ tab: tabName }, '', newUrl);
  switchTab(tabName);
}
