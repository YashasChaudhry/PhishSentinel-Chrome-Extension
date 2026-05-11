// ─────────────────────────────────────────────────────────────────────────────
// PhishSentinel — background.js (Service Worker, Manifest V3)
// ─────────────────────────────────────────────────────────────────────────────

const API_BASE     = 'https://phishsentinel.pythonanywhere.com';
const CACHE_TTL_MS = 10 * 60 * 1000; // 10 min

// url-keyed result cache
const resultCache = new Map();  // cacheKey → { verdict, score, ts }

// Per-tab dedup: tracks the URL currently being scanned for each tab.
// While a scan is in progress for tabId, any new event for the SAME url
// on that tab is dropped. New URL = new scan (user navigated away).
const activeScans = new Map();  // tabId → url currently being scanned

// Global dedup for concurrent network requests for the same URL
const pendingScans = new Map(); // cacheKey → Promise

// Per-tab safe-page history for the warning page "Go Back" button
const safeHistory = new Map();  // tabId → last safe url

console.log('[PhishSentinel] Service worker loaded ✓');

// ─── Helpers ──────────────────────────────────────────────────────────────────

function cacheKey(url) {
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.hostname}${u.pathname}`;
  } catch { return url; }
}

function shouldSkip(url) {
  if (!url || typeof url !== 'string') return true;
  return [
    'chrome://', 'chrome-extension://', 'about:', 'data:',
    'blob:', 'javascript:', 'moz-extension://',
    '127.0.0.1:5000', 'localhost:5000',
    'phishsentinel.pythonanywhere.com'
  ].some(p => url.includes(p));
}

// ─── API call ─────────────────────────────────────────────────────────────────

async function scanUrl(url) {
  const key = cacheKey(url);

  // Serve from cache if still fresh
  const hit = resultCache.get(key);
  if (hit && Date.now() - hit.ts < CACHE_TTL_MS) {
    console.log('[PS] cache hit:', key, '→', hit.verdict);
    return hit;
  }

  try {
    const endpoint = `${API_BASE}/api/scan?url=${encodeURIComponent(url)}&source=extension`;
    console.log('[DEBUG] Extension Request URL:', endpoint);

    const resp = await fetch(endpoint, {
      headers: { 'Accept': 'application/json' },
      signal: AbortSignal.timeout(25000),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);

    const data = await resp.json();
    console.log('[DEBUG] Backend Response:', data);

    const result = { verdict: data.verdict || 'safe', score: data.threat_score ?? 0, ts: Date.now() };
    resultCache.set(key, result);
    return result;

  } catch (err) {
    console.warn('[PS] API error:', err.message, '— failing open (safe)');
    return { verdict: 'safe', score: 0, ts: Date.now() };
  }
}

// ─── Badge ────────────────────────────────────────────────────────────────────

function setBadge(tabId, verdict) {
  const map = {
    safe:       { text: '✓', color: '#00c06a' },
    suspicious: { text: '!', color: '#f5a623' },
    phishing:   { text: '✕', color: '#e02020' },
  };
  const b = map[verdict] || map.safe;
  chrome.action.setBadgeText({ tabId, text: b.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: b.color });
}

// ─── Notification — shown exactly once per scan ────────────────────────────

function showNotification(verdict, score) {
  const cfg = {
    safe:       { title: '✓ Safe',              message: `No threats detected (score ${score}/100)` },
    suspicious: { title: '⚠ Suspicious URL',    message: `Flagged — score ${score}/100. Proceed with caution.` },
    phishing:   { title: '⛔ Phishing Detected', message: `Blocked. This site may steal your data.` },
  };
  const { title, message } = cfg[verdict] || cfg.safe;
  // Random ID prevents Chrome from silently collapsing identical notifications
  chrome.notifications.create(`ps-${Date.now()}`, {
    type: 'basic', iconUrl: 'icons/icon48.png', title, message,
  });
}

// ─── Store result for popup ────────────────────────────────────────────────

async function storeResult(tabId, url, result) {
  await chrome.storage.session.set({
    [`tab_${tabId}`]: { url, ...result, checkedAt: Date.now() },
  });
}

// ─── Core: scan once per tab per URL ──────────────────────────────────────────
//
// Dedup strategy:
//   activeScans maps tabId → url-being-scanned.
//   If the same (tabId, url) arrives again while a scan is running, drop it.
//   If the url changes (user navigated away mid-scan), start a fresh scan.

async function handleNavigation(tabId, url) {
  if (shouldSkip(url)) {
    console.log('[PS] skip:', url);
    return;
  }

  // ── Dedup check ───────────────────────────────────────────────────────────
  if (activeScans.get(tabId) === url) {
    console.log('[PS] already scanning this url for tab', tabId, '— dropped duplicate');
    return;
  }
  activeScans.set(tabId, url);
  console.log('[PS] scanning tab', tabId, url);

  chrome.action.setBadgeText({ tabId, text: '…' });
  chrome.action.setBadgeBackgroundColor({ tabId, color: '#444' });

  const result = await scanUrl(url);

  // If the tab navigated away while we were scanning, discard this result
  if (activeScans.get(tabId) !== url) {
    console.log('[PS] tab', tabId, 'navigated away during scan — discarding result for', url);
    return;
  }
  activeScans.delete(tabId);

  if (!result) {
    chrome.action.setBadgeText({ tabId, text: '' });
    return;
  }

  setBadge(tabId, result.verdict);
  await storeResult(tabId, url, result);
  showNotification(result.verdict, result.score);   // ← fires exactly once

  if (result.verdict === 'phishing' || result.verdict === 'suspicious') {
    // Guard: don't redirect if already on the warning page
    try {
      const tab = await chrome.tabs.get(tabId);
      if (tab.url && tab.url.startsWith(chrome.runtime.getURL('warning.html'))) return;
    } catch { return; }

    const backUrl    = safeHistory.get(tabId) || '';
    const warningUrl =
      chrome.runtime.getURL('warning.html') +
      '?url='     + encodeURIComponent(url) +
      '&verdict=' + encodeURIComponent(result.verdict) +
      '&score='   + encodeURIComponent(result.score) +
      '&back='    + encodeURIComponent(backUrl);

    console.log('[PS] redirecting tab', tabId, '→ warning page | back:', backUrl);
    chrome.tabs.update(tabId, { url: warningUrl });

  } else {
    // Safe — record as the "go back" destination for future warnings on this tab
    safeHistory.set(tabId, url);
  }
}

// ─── Event listeners ──────────────────────────────────────────────────────────
//
// We use ONLY tabs.onUpdated (the primary, reliable trigger for MV3).
// webNavigation.onCommitted is removed because it fires after tabs.onUpdated
// for the same navigation, causing exactly the duplicate problem reported.
//
// tabs.onUpdated fires with changeInfo.url only on the FIRST event for a new
// navigation — Chrome does not repeat changeInfo.url on subsequent status
// changes for the same load.  That makes it the cleanest single-fire hook.

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  // changeInfo.url is only present on the initial navigation event,
  // not on subsequent 'loading'→'complete' status transitions
  if (!changeInfo.url) return;
  console.log('[PS] tabs.onUpdated | tab', tabId, '| status:', changeInfo.status, '| url:', changeInfo.url);
  handleNavigation(tabId, changeInfo.url);
});

// ─── Messages from warning page and popup ─────────────────────────────────────

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === 'GET_RESULT') {
    chrome.storage.session.get(`tab_${msg.tabId}`, data => {
      sendResponse(data[`tab_${msg.tabId}`] || null);
    });
    return true; // keep channel open for async sendResponse
  }

  if (msg.type === 'PROCEED_ANYWAY') {
    console.log('[PS] proceed anyway:', msg.url);
    // Override cache → safe so the warning redirect won't fire again
    resultCache.set(cacheKey(msg.url), { verdict: 'safe', score: 0, ts: Date.now() });
    // Also clear activeScans so the navigation that follows isn't blocked
    for (const [tabId, u] of activeScans) {
      if (u === msg.url) activeScans.delete(tabId);
    }
  }
});

// ─── Cleanup on tab close ─────────────────────────────────────────────────────

chrome.tabs.onRemoved.addListener(tabId => {
  chrome.storage.session.remove(`tab_${tabId}`);
  safeHistory.delete(tabId);
  activeScans.delete(tabId);
});

console.log('[PhishSentinel] Listeners registered ✓');
