/**
 * GenAI Prompt Guard - Content Script (Manifest V3)
 * Provides DOM interception (capture phase), multi-platform site adapters,
 * Shadow DOM warning modal injection, fail-closed security enforcement,
 * and user action workflows (Redact & Send, Justify & Send, Cancel).
 */

(function () {
  'use strict';

  // Prevent multiple initializations in the same frame
  if (window.__PGRD_CONTENT_INITIALIZED__) return;
  window.__PGRD_CONTENT_INITIALIZED__ = true;

  let isBypassing = false;

  /**
   * Site-Specific Adapters & Selectors
   */
  const SITE_CONFIGS = {
    chatgpt: {
      match: (host) => host.includes('chatgpt.com') || host.includes('chat.openai.com'),
      inputSelectors: [
        '#prompt-textarea',
        'div[contenteditable="true"]#prompt-textarea',
        'textarea[data-id="root"]',
        'textarea#prompt-textarea',
        'div[contenteditable="true"]'
      ],
      buttonSelectors: [
        'button[data-testid="send-button"]',
        'button[aria-label="Send prompt"]',
        'button[data-testid="fruitjuice-send-button"]',
        'button[aria-label="Send message"]'
      ],
      getPromptText: (el) => el.innerText || el.value || '',
      setPromptText: (el, text) => {
        el.focus();
        if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
          const descriptor = Object.getOwnPropertyDescriptor(
            window.HTMLTextAreaElement.prototype,
            'value'
          ) || Object.getOwnPropertyDescriptor(
            window.HTMLInputElement.prototype,
            'value'
          );
          if (descriptor && descriptor.set) {
            descriptor.set.call(el, text);
          } else {
            el.value = text;
          }
          el.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
          el.dispatchEvent(new Event('change', { bubbles: true, cancelable: true }));
        } else {
          el.innerText = text;
          el.dispatchEvent(new InputEvent('input', { bubbles: true, cancelable: true, inputType: 'insertText', data: text }));
          el.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
          el.dispatchEvent(new Event('change', { bubbles: true, cancelable: true }));
        }
      }
    },
    claude: {
      match: (host) => host.includes('claude.ai'),
      inputSelectors: [
        'div[contenteditable="true"].ProseMirror',
        'div.ProseMirror',
        'div[contenteditable="true"]',
        'fieldset div[contenteditable="true"]'
      ],
      buttonSelectors: [
        'button[aria-label="Send Message"]',
        'button[aria-label="Send prompt"]',
        'button[aria-label="Send"]',
        'button:has(svg)'
      ],
      getPromptText: (el) => el.innerText || el.textContent || '',
      setPromptText: (el, text) => {
        el.focus();
        const lines = text.split('\n');
        el.innerHTML = lines.map((line) => `<p>${escapeHtml(line) || '<br>'}</p>`).join('');
        el.dispatchEvent(new InputEvent('input', { bubbles: true, cancelable: true, inputType: 'insertText', data: text }));
        el.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
        el.dispatchEvent(new Event('change', { bubbles: true, cancelable: true }));
      }
    },
    gemini: {
      match: (host) => host.includes('gemini.google.com'),
      inputSelectors: [
        '.ql-editor[contenteditable="true"]',
        'rich-textarea .ql-editor',
        'div[contenteditable="true"]'
      ],
      buttonSelectors: [
        'button[aria-label="Send message"]',
        'button.send-button',
        'button[aria-label*="Gönder"]',
        'button[aria-label*="Send"]',
        '.send-button-container button'
      ],
      getPromptText: (el) => el.innerText || el.textContent || '',
      setPromptText: (el, text) => {
        el.focus();
        const lines = text.split('\n');
        el.innerHTML = lines.map((line) => `<p>${escapeHtml(line) || '<br>'}</p>`).join('');
        el.dispatchEvent(new InputEvent('input', { bubbles: true, cancelable: true }));
        el.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
        el.dispatchEvent(new Event('change', { bubbles: true, cancelable: true }));
      }
    },
    fallback: {
      match: () => true,
      inputSelectors: [
        'textarea',
        'div[contenteditable="true"]',
        'input[type="text"]'
      ],
      buttonSelectors: [
        'button[type="submit"]',
        'button[aria-label*="send" i]',
        'button[aria-label*="gönder" i]'
      ],
      getPromptText: (el) => el.innerText || el.value || el.textContent || '',
      setPromptText: (el, text) => {
        el.focus();
        if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
          el.value = text;
        } else {
          el.innerText = text;
        }
        el.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
        el.dispatchEvent(new Event('change', { bubbles: true, cancelable: true }));
      }
    }
  };

  /**
   * Identifies matching site configuration for current window hostname
   */
  function getCurrentSiteConfig() {
    const host = window.location.hostname;
    for (const key of ['chatgpt', 'claude', 'gemini']) {
      if (SITE_CONFIGS[key].match(host)) {
        return SITE_CONFIGS[key];
      }
    }
    return SITE_CONFIGS.fallback;
  }

  /**
   * Finds the active prompt input element
   */
  function findInputElement(config) {
    for (const selector of config.inputSelectors) {
      try {
        const el = document.querySelector(selector);
        if (el && el.offsetParent !== null) {
          return el;
        }
      } catch (_) {}
    }
    return null;
  }

  /**
   * Finds the active send button
   */
  function findSendButton(config) {
    for (const selector of config.buttonSelectors) {
      try {
        const el = document.querySelector(selector);
        if (el && el.offsetParent !== null) {
          return el;
        }
      } catch (_) {}
    }
    return null;
  }

  /**
   * Escapes HTML strings to prevent XSS in modal rendering
   */
  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  /**
   * Main Interception Handler
   */
  function handleSubmissionInterception(inputEl, sendBtn, config) {
    if (!inputEl) return;
    const promptText = config.getPromptText(inputEl);
    if (!promptText || promptText.trim() === '') return;

    // Send DLP inspection request to Background Service Worker Broker
    chrome.runtime.sendMessage(
      {
        type: 'CHECK_PROMPT',
        prompt: promptText,
        site: window.location.hostname,
        timestamp: new Date().toISOString()
      },
      (response) => {
        // Evaluate response or trigger fail-closed modal
        if (!response || !response.success || response.data?.blocked) {
          showShadowModal({
            originalPrompt: promptText,
            data: response?.data || {
              blocked: true,
              reason: 'SERVICE_UNAVAILABLE',
              risk_score: 1.0,
              violations: [{ type: 'SERVICE_UNAVAILABLE', value_masked: 'Backend Offline', confidence: 'HIGH' }],
              error: 'Yerel DLP analiz servisi ile bağlantı kurulamadı (Fail-Closed).'
            },
            inputEl,
            sendBtn,
            config
          });
        } else {
          // No DLP violations detected: Allow prompt submission
          simulateSend(inputEl, sendBtn);
        }
      }
    );
  }

  /**
   * Programmatically submits prompt while bypassing interception loop
   */
  function simulateSend(inputEl, sendBtn) {
    isBypassing = true;
    try {
      if (sendBtn && !sendBtn.disabled) {
        sendBtn.click();
      } else if (inputEl) {
        inputEl.focus();
        const enterDown = new KeyboardEvent('keydown', {
          key: 'Enter',
          code: 'Enter',
          keyCode: 13,
          which: 13,
          bubbles: true,
          cancelable: true
        });
        inputEl.dispatchEvent(enterDown);
      }
    } finally {
      setTimeout(() => {
        isBypassing = false;
      }, 250);
    }
  }

  /**
   * Logs DLP incident to background audit store
   */
  function logIncident(action, originalPrompt, data, justification = null, redactedPrompt = null) {
    chrome.runtime.sendMessage({
      type: 'LOG_INCIDENT',
      data: {
        site: window.location.hostname,
        original_prompt: originalPrompt,
        violations: data?.violations || [],
        risk_score: typeof data?.risk_score === 'number' ? data.risk_score : 1.0,
        action: action,
        justification: justification,
        redacted_prompt: redactedPrompt || data?.redacted_prompt || null,
        timestamp: new Date().toISOString()
      }
    });
  }

  /**
   * Injects isolated Shadow DOM Warning & Fail-Closed Modal
   */
  function showShadowModal({ originalPrompt, data, inputEl, sendBtn, config }) {
    // Remove existing modal if present
    const existing = document.getElementById('pgrd-root');
    if (existing) existing.remove();

    const hostContainer = document.createElement('div');
    hostContainer.id = 'pgrd-root';
    (document.documentElement || document.body).appendChild(hostContainer);

    const shadow = hostContainer.attachShadow({ mode: 'open' });

    const isOffline = data?.reason === 'SERVICE_UNAVAILABLE' || data?.violations?.some(v => v.type === 'SERVICE_UNAVAILABLE');
    const riskScore = typeof data?.risk_score === 'number' ? data.risk_score : 1.0;
    const riskPercent = Math.round(riskScore * 100);

    // Format risk level badge class
    let riskBadgeClass = 'pgrd-risk-high';
    let riskLevelText = `Risk: %${riskPercent}`;
    if (riskScore >= 0.9) {
      riskBadgeClass = 'pgrd-risk-critical';
      riskLevelText = `Kritik Risk: %${riskPercent}`;
    } else if (riskScore < 0.6) {
      riskBadgeClass = 'pgrd-risk-medium';
      riskLevelText = `Orta Risk: %${riskPercent}`;
    }

    // Build violations chips HTML
    let violationsHtml = '';
    if (data?.violations && data.violations.length > 0) {
      data.violations.forEach((v) => {
        let tagClass = 'pgrd-tag-tckn';
        let label = 'T.C. Kimlik No';
        if (v.type === 'CREDIT_CARD') {
          tagClass = 'pgrd-tag-card';
          label = 'Kredi Kartı';
        } else if (v.type === 'API_KEY') {
          tagClass = 'pgrd-tag-apikey';
          label = 'API Anahtarı / Token';
        } else if (v.type === 'SERVICE_UNAVAILABLE') {
          tagClass = 'pgrd-tag-service';
          label = 'Servis Kesintisi';
        }

        violationsHtml += `
          <div class="pgrd-violation-row">
            <span class="pgrd-violation-tag ${tagClass}">🛡️ ${escapeHtml(label)}</span>
            <span class="pgrd-masked-value">${escapeHtml(v.value_masked || v.type)}</span>
          </div>
        `;
      });
    }

    // Build redacted preview box
    const hasRedacted = Boolean(data?.redacted_prompt);
    const previewBoxHtml = hasRedacted
      ? `
        <div class="pgrd-preview-box">
          <div class="pgrd-preview-header">Maskelenmiş Metin Önizlemesi</div>
          <pre class="pgrd-preview-content">${escapeHtml(data.redacted_prompt)}</pre>
        </div>
      `
      : '';

    // Build offline banner vs violation alert
    const bodyContentHtml = isOffline
      ? `
        <div class="pgrd-offline-banner">
          <div class="pgrd-offline-title">⛔ DLP Servis Bağlantı Hatası (Fail-Closed)</div>
          <p class="pgrd-offline-desc">
            Yerel DLP analiz servisine (<code>http://localhost:8000</code>) erişilemedi.<br>
            Kurumsal güvenlik politikası gereği hassas veri sızıntısını önlemek için prompt gönderimi engellenmiştir.
          </p>
        </div>
      `
      : `
        <p class="pgrd-alert-desc">
          Girmiş olduğunuz prompt içeriğinde hassas kurumsal/kişisel veri tespit edildi. Lütfen devam etmeden önce bir işlem seçin:
        </p>
        <div class="pgrd-violations-container">
          ${violationsHtml}
        </div>
        ${previewBoxHtml}
        <div id="pgrd-justification-box" class="pgrd-justification-section" style="display: none;">
          <label class="pgrd-justification-label" for="pgrd-justification-text">Kurumsal Gerekçe (Zorunlu):</label>
          <textarea id="pgrd-justification-text" class="pgrd-textarea" placeholder="Bu verinin LLM ile paylaşılma gerekçesini yazınız (en az 10 karakter)..."></textarea>
          <div id="pgrd-justification-error" class="pgrd-error-msg" style="display: none;">⚠️ Gerekçe en az 10 karakter olmalıdır.</div>
        </div>
      `;

    // Action button bar
    const footerButtonsHtml = isOffline
      ? `
        <button id="pgrd-btn-cancel" class="pgrd-btn pgrd-btn-cancel">Kapat</button>
      `
      : `
        <button id="pgrd-btn-cancel" class="pgrd-btn pgrd-btn-cancel">İptal</button>
        <button id="pgrd-btn-justify" class="pgrd-btn pgrd-btn-justify">Gerekçe ile Gönder</button>
        <button id="pgrd-btn-mask" class="pgrd-btn pgrd-btn-mask">Maskele ve Gönder</button>
      `;

    // Construct full Shadow DOM template
    const cssUrl = chrome.runtime.getURL('styles.css');
    shadow.innerHTML = `
      <link rel="stylesheet" href="${cssUrl}">
      <div class="pgrd-overlay">
        <div class="pgrd-modal" role="dialog" aria-modal="true" aria-labelledby="pgrd-modal-title">
          <div class="pgrd-header">
            <div class="pgrd-header-left">
              <div class="pgrd-header-icon">🛡️</div>
              <div class="pgrd-header-title-wrap">
                <h2 id="pgrd-modal-title" class="pgrd-title">Güvenlik Uyarısı (DLP)</h2>
                <div class="pgrd-subtitle">GenAI Prompt Guard Koruma Kalkanı</div>
              </div>
            </div>
            ${!isOffline ? `<span class="pgrd-risk-badge ${riskBadgeClass}">${escapeHtml(riskLevelText)}</span>` : ''}
          </div>
          <div class="pgrd-body">
            ${bodyContentHtml}
          </div>
          <div class="pgrd-footer">
            ${footerButtonsHtml}
          </div>
        </div>
      </div>
    `;

    // Bind event handlers within Shadow Root
    const btnCancel = shadow.getElementById('pgrd-btn-cancel');
    const btnMask = shadow.getElementById('pgrd-btn-mask');
    const btnJustify = shadow.getElementById('pgrd-btn-justify');
    const justificationBox = shadow.getElementById('pgrd-justification-box');
    const justificationText = shadow.getElementById('pgrd-justification-text');
    const justificationError = shadow.getElementById('pgrd-justification-error');

    // 1. Cancel Action
    if (btnCancel) {
      btnCancel.onclick = () => {
        logIncident('CANCELLED', originalPrompt, data);
        hostContainer.remove();
      };
    }

    // 2. Redact & Send Action
    if (btnMask) {
      btnMask.onclick = () => {
        const redactedText = data?.redacted_prompt || originalPrompt;
        logIncident('REDACTED', originalPrompt, data, null, redactedText);
        config.setPromptText(inputEl, redactedText);
        hostContainer.remove();
        setTimeout(() => {
          simulateSend(inputEl, sendBtn);
        }, 100);
      };
    }

    // 3. Justify & Send Action
    if (btnJustify) {
      btnJustify.onclick = () => {
        if (justificationBox.style.display === 'none') {
          justificationBox.style.display = 'block';
          justificationText.focus();
          btnJustify.innerText = 'Onayla ve Gönder';
        } else {
          const reason = (justificationText.value || '').trim();
          if (reason.length < 10) {
            justificationError.style.display = 'block';
            justificationText.focus();
            return;
          }
          justificationError.style.display = 'none';
          logIncident('JUSTIFIED', originalPrompt, data, reason, null);
          hostContainer.remove();
          setTimeout(() => {
            simulateSend(inputEl, sendBtn);
          }, 100);
        }
      };
    }
  }

  /**
   * Event Listeners Registration (Capture Phase)
   */
  function registerInterceptionHooks() {
    const config = getCurrentSiteConfig();

    // 1. Intercept 'Enter' Key Submissions
    document.addEventListener(
      'keydown',
      (e) => {
        if (isBypassing) return;
        if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
          const inputEl = findInputElement(config);
          if (inputEl && (e.target === inputEl || inputEl.contains(e.target))) {
            e.preventDefault();
            e.stopImmediatePropagation();
            const sendBtn = findSendButton(config);
            handleSubmissionInterception(inputEl, sendBtn, config);
          }
        }
      },
      true // useCapture = true
    );

    // 2. Intercept Send Button Click Events
    document.addEventListener(
      'click',
      (e) => {
        if (isBypassing) return;
        const sendBtn = findSendButton(config);
        if (sendBtn && (e.target === sendBtn || sendBtn.contains(e.target))) {
          e.preventDefault();
          e.stopImmediatePropagation();
          const inputEl = findInputElement(config);
          if (inputEl) {
            handleSubmissionInterception(inputEl, sendBtn, config);
          }
        }
      },
      true // useCapture = true
    );
  }

  // Initialize hooks when content script loads
  registerInterceptionHooks();
  console.log('[PromptGuard] Content script initialized on', window.location.hostname);
})();

