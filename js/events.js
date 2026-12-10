/*
 * OpenAuthority: Delegated click, key and input handlers
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { findCertificate, loadCertificates, scheduleCertSearch, searchCertificates, setCertLayout } from './certificates.js';
import { downloadCurrentPem, loadCertificateDetails } from './ca.js';
import { checkDnsRecord, reenrollAs, renderDnsRecord } from './enroll.js';
import { toggleFaqItem } from './faq.js';
import { cycleTheme } from './theme.js';
import { applyExportFilter, exportFilter, loadExportPreview, loadReleaseInfo, selectPlatform } from './export.js';
import { loadEvidenceFromHash } from './evidence.js';
import { loadPartial, navigateTo, navigateToHash, partialCache, prefetchPartial, routedInApp, setNavOpen, validTabs } from './router.js';
import { loadAuditLog, loadCheckpoints, loadHealth, loadTreeHead, verifyAuditLog } from './transparency.js';
import { $, cssToken } from './util.js';
// ============================================
// EVENT DELEGATION
// ============================================

export const isPlainClick = e => e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey;

document.addEventListener('click', e => {
  // Mobile menu button
  if (e.target.closest('.nav-toggle')) {
    setNavOpen($('.nav-toggle').getAttribute('aria-expanded') !== 'true');
    return;
  }

  // Close the mobile menu when tapping outside the header
  if (!e.target.closest('.site-header')) setNavOpen(false);

  // Theme switch
  if (e.target.closest('#themeToggle')) {
    cycleTheme();
    return;
  }

  // Copy buttons
  const copyBtn = e.target.closest('[data-copy]');
  if (copyBtn) {
    copyToClipboard(copyBtn.dataset.copy, copyBtn);
    return;
  }

  // Tab buttons
  const tab = e.target.closest('.tab');
  if (tab) {
    e.preventDefault();
    navigateTo(tab.dataset.tab);
    return;
  }

  // Switch tab links/buttons
  const switchEl = e.target.closest('[data-switch-tab]');
  if (switchEl) {
    e.preventDefault();
    navigateTo(switchEl.dataset.switchTab);
    return;
  }

  // Show a certificate in the Trust Store (e.g. after a duplicate upload)
  const reenrollBtn = e.target.closest('[data-reenroll-ca]');
  if (reenrollBtn) {
    reenrollAs(reenrollBtn.dataset.reenrollCa, reenrollBtn);
    return;
  }

  const findEl = e.target.closest('[data-find-cert]');
  if (findEl) {
    findCertificate(findEl.dataset.findCert);
    navigateTo('certificates');
    return;
  }

  // An empty selection disables the download links
  if (e.target.closest('.download-card.is-disabled')) {
    e.preventDefault();
    return;
  }

  // Platform tabs: each .platform-group switches on its own
  const platformTab = e.target.closest('.platform-tab');
  if (platformTab) {
    selectPlatform(platformTab.closest('.platform-group') || document, platformTab.dataset.platform);
    return;
  }

  // FAQ accordion
  const faqQ = e.target.closest('.faq-question');
  if (faqQ) {
    toggleFaqItem(faqQ);
    return;
  }

  // CA links point at #ca/<id>: keep the scroll position of the page they were on, for Back
  const caLink = e.target.closest('a[href^="#ca/"]');
  if (caLink && isPlainClick(e) && /^#ca\/\d+$/.test(caLink.getAttribute('href'))) {
    e.preventDefault();
    navigateToHash(caLink.getAttribute('href'));
    return;
  }

  // Trust Store table: a click anywhere on a row opens its CA
  const certRow = e.target.closest('tr[data-ca-row]');
  if (certRow && isPlainClick(e) && !e.target.closest('a, button')) {
    navigateToHash(`#ca/${certRow.dataset.caRow}`);
    return;
  }

  // In-page section links (Transparency's section menu) scroll without changing the route
  const jump = e.target.closest('[data-jump]');
  if (jump && isPlainClick(e)) {
    e.preventDefault();
    document.getElementById(jump.dataset.jump)?.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
    return;
  }

  // Evidence and CA pages: Back returns to wherever the visitor came from in the site
  if (e.target.closest('#evidenceBack, #caBack') && isPlainClick(e) && routedInApp) {
    e.preventDefault();
    history.back();
    return;
  }

  // "Try again" on a failed load
  const retry = e.target.closest('[data-retry]');
  if (retry) {
    retryLoad(retry.dataset.retry);
    return;
  }

  // Export: one-click widening when Strict selects nothing
  const levelBtn = e.target.closest('[data-export-level]');
  if (levelBtn) {
    const radio = $(`#exportStrictness input[value="${cssToken(levelBtn.dataset.exportLevel)}"]`);
    if (radio) {
      radio.checked = true;
      exportFilter.level = radio.value;
      applyExportFilter();
      radio.focus();
    }
    return;
  }

  // Download the open certificate
  if (e.target.closest('#downloadPemBtn')) {
    downloadCurrentPem();
    return;
  }

  // Verify audit button
  if (e.target.closest('#verifyAuditBtn')) {
    verifyAuditLog();
    return;
  }

  // Trust Store layout: table or cards
  const layoutBtn = e.target.closest('[data-cert-layout]');
  if (layoutBtn) {
    setCertLayout(layoutBtn.dataset.certLayout);
    return;
  }

  // Cert search button
  if (e.target.closest('#certSearchBtn')) {
    searchCertificates();
    return;
  }

  // DNS helper check
  if (e.target.closest('#dnsCheckBtn')) {
    checkDnsRecord();
    return;
  }
});

export function retryLoad(key) {
  const [what, arg] = String(key).split(':');
  const loaders = {
    certs: loadCertificates,
    treeHead: loadTreeHead,
    checkpoints: loadCheckpoints,
    audit: loadAuditLog,
    release: loadReleaseInfo,
    exportPreview: loadExportPreview,
    health: loadHealth,
    evidence: () => loadEvidenceFromHash({ force: true }),
    detail: () => loadCertificateDetails(arg),
    partial: () => {
      if (!validTabs.includes(arg)) return;
      partialCache.delete(arg);
      loadPartial(arg);
    }
  };
  loaders[what]?.();
}

// Start fetching a tab's content as soon as the user points at or focuses
// its button, so it is usually ready by the time they click.
export function prefetchFromEvent(e) {
  const el = e.target.closest?.('.tab, [data-switch-tab]');
  if (el) prefetchPartial(el.dataset.tab || el.dataset.switchTab);
}
document.addEventListener('pointerover', prefetchFromEvent);
document.addEventListener('focusin', prefetchFromEvent);

document.addEventListener('keydown', e => {
  if (e.key === 'Escape') setNavOpen(false);
  if (e.key === 'Enter' && e.target.matches('#certSearch')) searchCertificates();
  if (e.key === 'Enter' && e.target.matches('#dnsDomain')) {
    e.preventDefault();
    checkDnsRecord();
  }
});

// Search as the user types (debounced)
document.addEventListener('input', e => {
  if (e.target.matches('#certSearch')) scheduleCertSearch();
  if (e.target.matches('#dnsDomain')) renderDnsRecord();
});

export async function copyToClipboard(text, btn) {
  let ok = false;
  try {
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch {
    // Fallback for browsers without async clipboard access
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    ta.remove();
  }
  if (btn) {
    const original = btn.dataset.label || btn.textContent;
    btn.dataset.label = original;
    btn.textContent = ok ? 'Copied' : 'Copy failed';
    btn.classList.toggle('copied', ok);
    clearTimeout(btn._copyTimer);
    btn._copyTimer = setTimeout(() => {
      btn.textContent = original;
      btn.classList.remove('copied');
    }, 1600);
  }
}
