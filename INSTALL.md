# PhishSentinel Chrome Extension — Install Guide

## Step 1 — Load the extension in Chrome

1. Open Chrome → address bar → `chrome://extensions`
2. Toggle **Developer mode** ON (top-right)
3. Click **Load unpacked**
4. Select this folder (`phishsentinel-extension/`)
5. The ⬡ icon appears in your toolbar

## Step 2 — Pin it

Click the puzzle piece icon → pin PhishSentinel so you always see the badge.

## How it works

| What you see | Meaning |
|---|---|
| `…` badge (grey) | Page is being scanned |
| `✓` badge (green) | Safe |
| `!` badge (orange) | Suspicious — warning page shown |
| `✕` badge (red) | Phishing — warning page shown |

Click the extension icon at any time to see the full verdict + score for the current page.

## Notes

- Results are **cached for 10 minutes** so the same URL is never double-scanned
- Clicking "Proceed Anyway" on the warning page whitelists the URL for the current session
- The extension only scans `http://` and `https://` pages — never Chrome internal pages
- Each scan calls the PhishSentinel API to verify URL safety
