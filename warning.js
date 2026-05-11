const API_BASE = 'https://phishsentinel.pythonanywhere.com';

// ── 1. Parse query params ───────────────────────────────────────────────────
// background.js passes: ?url=...&verdict=...&score=...&back=...
// All values are encodeURIComponent'd — URLSearchParams decodes them once.
const params     = new URLSearchParams(location.search);
const blockedUrl = params.get('url')     || '';
const verdict    = params.get('verdict') || 'phishing';
const score      = parseInt(params.get('score') || '75', 10);
// 'back' = last safe URL recorded by background.js for this tab.
// Empty string means there was no prior safe page.
const backUrl    = params.get('back')    || '';

console.log('[PhishSentinel warning] blockedUrl:', blockedUrl);
console.log('[PhishSentinel warning] backUrl:', backUrl);
console.log('[PhishSentinel warning] verdict:', verdict, '| score:', score);

// ── 2. Apply verdict theme ──────────────────────────────────────────────────
const card = document.getElementById('card');
document.body.classList.add(verdict);
card.classList.add(verdict);

if (verdict === 'suspicious') {
  document.getElementById('icon').textContent      = '⚠️';
  document.getElementById('pill-text').textContent = 'SUSPICIOUS URL';
  document.getElementById('heading').textContent   = 'Proceed with caution.';
  document.getElementById('subtitle').textContent  =
    'PhishSentinel flagged this URL as suspicious. It may attempt to steal ' +
    'your credentials. Do not enter any personal information on this site.';
}

// ── 3. Show blocked URL ─────────────────────────────────────────────────────
document.getElementById('url-display').textContent = blockedUrl || '(URL unavailable)';

// ── 4. Animate score bar ────────────────────────────────────────────────────
requestAnimationFrame(() => setTimeout(() => {
  document.getElementById('score-fill').style.width = Math.min(score, 100) + '%';
  document.getElementById('score-num').textContent  = score + '/100';
}, 150));

// ── 5. Go Back to Safety ────────────────────────────────────────────────────
// Uses the `back` param passed from background.js (the last safe page
// the user visited in this tab). This avoids history.back() which would
// simply return to the blocked URL and create a redirect loop.
document.getElementById('btn-back').addEventListener('click', () => {
  if (backUrl) {
    location.href = backUrl;
  } else {
    // No prior safe page recorded — send to Google
    location.href = 'https://www.google.com';
  }
});

// ── 6. Proceed Anyway ───────────────────────────────────────────────────────
// Tell background.js to whitelist this URL (overrides cache to 'safe'),
// then navigate directly to the original blocked URL.
document.getElementById('btn-proceed').addEventListener('click', () => {
  if (!blockedUrl) return;
  chrome.runtime.sendMessage({ type: 'PROCEED_ANYWAY', url: blockedUrl });
  location.href = blockedUrl;
});

// ── 7. View Full Report (inline) ────────────────────────────────────────────
// Fetches /api/scan from the local Flask backend.
// The API returns:
//   { verdict, threat_score, ml_confidence, reasons: string[], ... }
// reasons is an array of plain strings — no severity objects.
const reportBtn   = document.getElementById('btn-report');
const reportPanel = document.getElementById('report-panel');
const rpLoading   = document.getElementById('rp-loading');
const rpContent   = document.getElementById('rp-content');
let   reportOpen  = false;
let   reportDone  = false;

reportBtn.addEventListener('click', async () => {
  reportOpen = !reportOpen;
  reportPanel.classList.toggle('open', reportOpen);
  reportBtn.textContent = reportOpen ? 'Hide Report ↑' : 'View Full Report ↓';

  if (reportOpen && !reportDone) {
    reportDone = true;
    rpLoading.style.display = 'flex';
    rpContent.style.display = 'none';

    try {
      const resp = await fetch(
        `${API_BASE}/api/scan?url=${encodeURIComponent(blockedUrl)}`,
        { signal: AbortSignal.timeout(20000) }
      );
      if (!resp.ok) throw new Error(`Server returned HTTP ${resp.status}`);
      const data = await resp.json();
      renderReport(data);
    } catch (err) {
      rpLoading.style.display = 'none';
      rpContent.style.display = 'block';
      rpContent.innerHTML =
        `<div class="rp-error">
           Could not fetch report: ${esc(err.message)}<br>
             <span style="color:var(--text-3);font-size:11px;margin-top:8px;display:block">
               Please check your internet connection or try again later.
           </span>
         </div>`;
    }
  }
});

function renderReport(data) {
  rpLoading.style.display = 'none';
  rpContent.style.display = 'block';

  const v       = data.verdict          || verdict;
  const sc      = data.threat_score     ?? score;
  const conf    = data.ml_confidence    ?? 0;
  // API returns reasons as plain strings
  const reasons = Array.isArray(data.reasons) ? data.reasons : [];

  const cls = v === 'phishing' ? 'bad' : v === 'suspicious' ? 'warn' : 'ok';

  const reasonsHtml = reasons.length > 0
    ? `<hr class="rp-divider">
       <div class="rp-reasons-title">Why it was flagged</div>
       ${reasons.slice(0, 6).map(r => `<div class="rp-reason">${esc(r)}</div>`).join('')}`
    : `<hr class="rp-divider">
       <div style="font-size:12px;color:var(--text-3);font-family:'Space Mono',monospace;padding:4px 0">
         No specific reasons returned by the API.
       </div>`;

  rpContent.innerHTML = `
    <div class="rp-row">
      <span class="rp-key">Verdict</span>
      <span class="rp-val ${cls}">${v.toUpperCase()}</span>
    </div>
    <div class="rp-row">
      <span class="rp-key">Threat Score</span>
      <span class="rp-val ${cls}">${sc} / 100</span>
    </div>
    <div class="rp-row">
      <span class="rp-key">ML Confidence</span>
      <span class="rp-val">${conf}%</span>
    </div>
    ${reasonsHtml}
  `;
}

// Safe HTML escaping — prevents XSS from API data or URL content
function esc(s) {
  return String(s)
    .replace(/&/g,'&amp;')
    .replace(/</g,'&lt;')
    .replace(/>/g,'&gt;')
    .replace(/"/g,'&quot;');
}