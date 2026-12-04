/*
 * OpenAuthority: API requests: one in-flight request per key, busy states
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { spinnerHtml } from './util.js';
// ============================================
// REQUESTS
// ============================================

// One in-flight request per key: starting a new one aborts the previous,
// so a slow, stale response can never overwrite a newer one.
export const controllers = {};

export function abortRequest(key) {
  controllers[key]?.abort();
  delete controllers[key];
}

export const isAbort = e => e?.name === 'AbortError';

export function startRequest(key) {
  controllers[key]?.abort();
  const ctrl = new AbortController();
  controllers[key] = ctrl;
  return ctrl;
}

export function finishRequest(key, ctrl) {
  if (ctrl.signal.aborted) throw new DOMException('Aborted', 'AbortError');
  if (controllers[key] === ctrl) delete controllers[key];
}

export async function fetchJSON(key, url, { allowErrorStatus = false } = {}) {
  const ctrl = startRequest(key);
  const res = await fetch(url, { signal: ctrl.signal });
  let data = null;
  try { data = await res.json(); } catch (e) { if (isAbort(e)) throw e; }
  finishRequest(key, ctrl);

  if (!res.ok && !(allowErrorStatus && data)) {
    const err = new Error(data?.error || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  if (!data) throw new Error('Invalid response from server');
  return data;
}

// While a list refreshes, keep the current rows on screen (dimmed) instead
// of collapsing them to a spinner. The spinner is only used on first load.
export function setBusy(el, busy, loadingText = 'Loading...') {
  if (busy) {
    el.setAttribute('aria-busy', 'true');
    if (el.dataset.rendered) el.classList.add('is-busy');
    else el.innerHTML = spinnerHtml(loadingText);
  } else {
    el.removeAttribute('aria-busy');
    el.classList.remove('is-busy');
    el.dataset.rendered = '1';
  }
}

export const whenIdle = cb => (window.requestIdleCallback || (f => setTimeout(f, 1200)))(cb);
