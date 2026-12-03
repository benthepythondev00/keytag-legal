(() => {
  'use strict';

  // 1. First-party attribution capture (gclid + UTM params persisted in sessionStorage and pushed to dataLayer)
  const ATTR_KEYS = ['gclid', 'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content'];
  const STORAGE_KEY = 'keytag_attribution_v1';

  function readAttribution() {
    let saved = {};
    try {
      const raw = window.sessionStorage.getItem(STORAGE_KEY);
      if (raw) saved = JSON.parse(raw) || {};
    } catch (_) {}

    const params = new URLSearchParams(window.location.search);
    let updated = false;
    for (const key of ATTR_KEYS) {
      const val = params.get(key);
      if (val && val.trim()) {
        saved[key] = val.trim().slice(0, 200);
        updated = true;
      }
    }
    if (updated) {
      saved.landing_page = window.location.pathname;
      saved.captured_at = new Date().toISOString();
      try {
        window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(saved));
      } catch (_) {}
    }
    return saved;
  }

  const attribution = readAttribution();
  window.dataLayer = window.dataLayer || [];
  if (Object.keys(attribution).length > 0) {
    window.dataLayer.push({ event: 'keytag_attribution', ...attribution });
  }

  document.addEventListener('click', (event) => {
    const link = event.target && event.target.closest ? event.target.closest('a[data-track]') : null;
    if (!link) return;
    window.dataLayer.push({
      event: 'keytag_cta_click',
      cta_name: link.getAttribute('data-track'),
      cta_href: link.getAttribute('href'),
      ...attribution,
    });
  });

  // 2. Live RFC 6238 TOTP demo stack on index.html (real Web Crypto HMAC-SHA1, fixed public demo keys)
  const DEMO_TAGS = [
    { id: 'github', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', period: 30 },
    { id: 'fastmail', secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', period: 60 },
    { id: 'hetzner', secret: 'MFRGGZDFMZTWQ2LKNNWG23Q', period: 30 },
    { id: 'bank', secret: 'ORSXG5BAMV4GC3LQNRSXGZLQ', period: 60 },
  ];

  const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  function decodeBase32(str) {
    const clean = str.toUpperCase().replace(/[^A-Z2-7]/g, '');
    let bits = 0;
    let value = 0;
    const out = [];
    for (let i = 0; i < clean.length; i++) {
      const idx = B32.indexOf(clean[i]);
      if (idx < 0) continue;
      value = (value << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        out.push((value >>> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return new Uint8Array(out);
  }

  async function totpSha1(secretBase32, period, nowMs) {
    const counter = Math.floor(nowMs / 1000 / period);
    const msg = new Uint8Array(8);
    let c = counter;
    for (let i = 7; i >= 0; i--) {
      msg[i] = c & 0xff;
      c = Math.floor(c / 256);
    }
    const keyBytes = decodeBase32(secretBase32);
    const key = await window.crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'HMAC', hash: 'SHA-1' },
      false,
      ['sign']
    );
    const sig = new Uint8Array(await window.crypto.subtle.sign('HMAC', key, msg));
    const offset = sig[sig.length - 1] & 0x0f;
    const bin =
      ((sig[offset] & 0x7f) << 24) |
      ((sig[offset + 1] & 0xff) << 16) |
      ((sig[offset + 2] & 0xff) << 8) |
      (sig[offset + 3] & 0xff);
    const code = String(bin % 1000000).padStart(6, '0');
    return code;
  }

  const tagButtons = document.querySelectorAll('.keytag-btn[data-demo-id]');
  const boardStatus = document.getElementById('tag-board-status');

  if (tagButtons.length > 0 && window.crypto && window.crypto.subtle) {
    const byId = new Map(DEMO_TAGS.map((t) => [t.id, t]));
    const lastCodes = new Map();

    async function tick() {
      const now = Date.now();
      for (const btn of tagButtons) {
        const cfg = byId.get(btn.getAttribute('data-demo-id'));
        if (!cfg) continue;
        const elapsed = (now / 1000) % cfg.period;
        const left = Math.max(1, Math.ceil(cfg.period - elapsed));
        const pct = Math.max(0, Math.min(100, ((cfg.period - elapsed) / cfg.period) * 100));
        const secEl = btn.querySelector('.keytag-sec');
        const fillEl = btn.querySelector('.keytag-bar-fill');
        const codeEl = btn.querySelector('.keytag-code');

        if (secEl) secEl.textContent = String(left);
        if (fillEl) fillEl.style.width = pct.toFixed(1) + '%';
        btn.classList.toggle('is-low', left <= 5);

        const bucket = Math.floor(now / 1000 / cfg.period);
        const cacheKey = cfg.id + ':' + bucket;
        if (lastCodes.get(cfg.id) !== cacheKey) {
          lastCodes.set(cfg.id, cacheKey);
          try {
            const raw = await totpSha1(cfg.secret, cfg.period, now);
            btn.setAttribute('data-code', raw);
            if (codeEl) codeEl.textContent = raw.slice(0, 3) + ' ' + raw.slice(3);
          } catch (_) {}
        }
      }
    }

    tick();
    window.setInterval(tick, 250);

    for (const btn of tagButtons) {
      btn.addEventListener('click', async () => {
        const raw = btn.getAttribute('data-code') || (btn.querySelector('.keytag-code')?.textContent || '').replace(/\s+/g, '');
        const label = btn.getAttribute('data-label') || 'Demo';
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(raw);
          }
        } catch (_) {}
        const copiedEl = btn.querySelector('.keytag-copied');
        if (copiedEl) {
          copiedEl.textContent = 'Copied';
          window.setTimeout(() => {
            copiedEl.textContent = 'Tap to copy';
          }, 1800);
        }
        if (boardStatus) {
          boardStatus.textContent = label + ' demo code ' + raw.slice(0, 3) + ' ' + raw.slice(3) + ' copied.';
        }
      });
    }
  }

  // 3. Interactive rival migration selector on index.html
  const RIVAL_DATA = {
    google: {
      title: 'Move from Google Authenticator',
      summary: 'Scan the Transfer accounts QR code directly from Google Authenticator using Keytag camera or a screenshot. Multi-QR batches for large account lists are supported, and duplicates are skipped automatically.',
      format: 'Transfer QR (otpauth-migration://)',
      method: 'Add a code > Move codes from another app',
      notes: 'TOTP codes (SHA1, SHA256, SHA512, 6 or 8 digits) import at once; counter-based HOTP entries are skipped cleanly.',
      href: 'guides/google-authenticator.html',
      cta: 'Read the Google Authenticator guide',
    },
    '2fas': {
      title: 'Move from 2FAS Auth',
      summary: 'Export an unencrypted .2fas backup file (or plain otpauth:// links file) from 2FAS, import it into Keytag, verify your codes match, and delete the temporary export file.',
      format: 'Unencrypted .2fas JSON or otpauth:// links',
      method: 'Keytag 2FAS importer (auto-detected)',
      notes: 'Password-locked .2fas files are detected automatically; export once without a password so Keytag can read your TOTP keys locally.',
      href: 'guides/2fas.html',
      cta: 'Read the 2FAS import guide',
    },
    aegis: {
      title: 'Move from Aegis Authenticator',
      summary: 'Export a plain JSON vault from Aegis on Android, transfer the file to your iPhone via AirDrop or Files, import into Keytag, and delete the temporary JSON file right away.',
      format: 'Unencrypted Aegis JSON vault',
      method: 'Keytag Aegis importer (auto-detected)',
      notes: 'Encrypted Aegis vaults are detected and flagged cleanly. TOTP codes keep their issuer, account name, digits, period, and hash algorithm.',
      href: 'guides/aegis.html',
      cta: 'Read the Aegis import guide',
    },
    ente: {
      title: 'Move from Ente Auth',
      summary: 'Choose Plain text export in Ente Auth to save a list of otpauth:// links (one per line), open it in Keytag, and delete the plain-text file once every code matches.',
      format: 'Plain text otpauth:// list (.txt)',
      method: 'Settings > Export your codes > Open an export file',
      notes: 'Encrypted Ente JSON exports are recognized and flagged so you know to pick the Plain text option for migration.',
      href: 'guides/ente-auth.html',
      cta: 'Read the Ente Auth guide',
    },
    proton: {
      title: 'Move from Proton Authenticator',
      summary: 'Export an unencrypted JSON backup from Proton Authenticator, bring it into Keytag, confirm your 6-digit codes match, and remove the export file from Files.',
      format: 'Unencrypted Proton JSON backup (v1)',
      method: 'Keytag Proton importer (auto-detected)',
      notes: 'Keeps custom entry names when the underlying otpauth:// URI omits a label. Steam Guard entries are skipped cleanly.',
      href: 'guides/proton-authenticator.html',
      cta: 'Read the Proton Authenticator guide',
    },
    bitwarden: {
      title: 'Move from Bitwarden',
      summary: 'Works with both Bitwarden Password Manager and Bitwarden Authenticator. Export an unencrypted JSON file; Keytag imports only entries that have a TOTP key and ignores passwords completely.',
      format: 'Unencrypted Bitwarden JSON',
      method: 'Keytag Bitwarden importer (auto-detected)',
      notes: 'Password-only vault items are never read or saved. Supports both otpauth:// links and bare Base32 keys; deletes temporary file after confirming.',
      href: 'guides/bitwarden.html',
      cta: 'Read the Bitwarden import guide',
    },
  };

  const chips = document.querySelectorAll('.rival-chip[data-rival]');
  const detailTitle = document.getElementById('rival-title');
  const detailSummary = document.getElementById('rival-summary');
  const detailFormat = document.getElementById('rival-format');
  const detailMethod = document.getElementById('rival-method');
  const detailNotes = document.getElementById('rival-notes');
  const detailLink = document.getElementById('rival-link');

  if (chips.length > 0 && detailTitle && detailLink) {
    for (const chip of chips) {
      chip.addEventListener('click', () => {
        const key = chip.getAttribute('data-rival');
        const info = RIVAL_DATA[key];
        if (!info) return;
        for (const other of chips) {
          other.setAttribute('aria-pressed', other === chip ? 'true' : 'false');
        }
        detailTitle.textContent = info.title;
        if (detailSummary) detailSummary.textContent = info.summary;
        if (detailFormat) detailFormat.textContent = info.format;
        if (detailMethod) detailMethod.textContent = info.method;
        if (detailNotes) detailNotes.textContent = info.notes;
        detailLink.setAttribute('href', info.href);
        detailLink.textContent = info.cta;
        window.dataLayer.push({ event: 'keytag_guide_select', rival: key, ...attribution });
      });
    }
  }
})();
