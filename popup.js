async function getCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

function verdictIcon(v)  { return v === 'phishing' ? '⛔' : v === 'suspicious' ? '⚠️' : '✅'; }
function verdictWord(v)  { return v === 'phishing' ? 'PHISHING' : v === 'suspicious' ? 'SUSPICIOUS' : 'SAFE'; }

function renderResult(data, tabUrl) {
  const v      = data?.verdict || 'safe';
  const score  = data?.score   ?? 0;
  const url    = data?.url     || tabUrl || '—';

  document.getElementById('header-status').textContent =
    v === 'safe' ? 'PROTECTED' : v.toUpperCase();

  const reportUrl = `https://phishsentinel.pythonanywhere.com`;

  document.getElementById('content').innerHTML = `
    <div class="result-section">

      <div class="verdict-card ${v}">
        <span class="verdict-icon">${verdictIcon(v)}</span>
        <div class="verdict-info">
          <div class="verdict-label">// Verdict</div>
          <div class="verdict-text">${verdictWord(v)}</div>
          <div class="score-bar-wrap">
            <div class="score-bar" id="sbar"></div>
          </div>
        </div>
        <div>
          <span class="verdict-score" id="snum">—</span>
          <span class="score-sub">/100</span>
        </div>
      </div>

      <div class="url-row">${escHtml(url)}</div>

      <div class="meta-row">
        <div class="meta-item">
          <div class="meta-label">Risk Score</div>
          <div class="meta-value ${score >= 60 ? 'bad' : score >= 35 ? 'warn' : 'ok'}">${score}/100</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">Status</div>
          <div class="meta-value ${v === 'safe' ? 'ok' : v === 'suspicious' ? 'warn' : 'bad'}">
            ${v === 'safe' ? 'Clear' : v === 'suspicious' ? 'Caution' : 'Blocked'}
          </div>
        </div>
      </div>

      ${v !== 'safe' ? `
        <a href="${reportUrl}" target="_blank" class="btn-full">
          View Full Report →
        </a>
      ` : `
        <div style="text-align:center;padding:4px 0 2px;font-family:'Space Mono',monospace;font-size:10px;color:var(--text-3)">
          No threats detected on this page.
        </div>
      `}

    </div>
  `;

  // Animate score bar
  requestAnimationFrame(() => setTimeout(() => {
    const bar = document.getElementById('sbar');
    const num = document.getElementById('snum');
    if (bar) bar.style.width = Math.min(score, 100) + '%';
    if (num) num.textContent = score;
  }, 80));
}

function renderEmpty(msg) {
  document.getElementById('header-status').textContent = 'N/A';
  document.getElementById('content').innerHTML = `
    <div class="empty-wrap">
      <span class="empty-icon">🔍</span>
      <div class="empty-text">${msg}</div>
    </div>
  `;
}

function escHtml(str) {
  return str.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

(async () => {
  const tab = await getCurrentTab();
  if (!tab?.id) { renderEmpty('No active tab found.'); return; }
  const url = tab.url || '';
  const skip = ['chrome://', 'chrome-extension://', 'about:', 'data:', 'blob:'];
  if (!url || skip.some(p => url.startsWith(p))) {
    renderEmpty('PhishSentinel does not scan<br>browser internal pages.');
    return;
  }
  chrome.runtime.sendMessage({ type: 'GET_RESULT', tabId: tab.id }, result => {
    if (result && result.verdict) { renderResult(result, url); }
    else { renderEmpty('Scanning in progress…<br>Revisit the popup in a moment.'); }
  });
})();