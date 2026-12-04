/**
 * PromptSafe - Content Script (Manifest V3)
 * Intercepts prompt submission (Enter / send button) on ChatGPT, Claude and Gemini,
 * asks the backend to analyze the text, and only lets it through when it is clean
 * or the user redacts / justifies it. Any failure means "do not send" (fail-closed).
 */

(function () {
  'use strict';

  if (window.__PGRD_CONTENT_INITIALIZED__) return;
  window.__PGRD_CONTENT_INITIALIZED__ = true;

  const MAX_REANALYSIS = 2;

  // Per site: the prompt editor, and the send button (searched near the editor only).
  const SITES = [
    {
      hosts: ['chatgpt.com', 'chat.openai.com'],
      editor: ['#prompt-textarea', 'textarea[data-id="root"]'],
      sendButton: [
        'button[data-testid="send-button"]',
        'button[data-testid="fruitjuice-send-button"]',
        'button[aria-label="Send prompt" i]',
        'button[aria-label="Send message" i]'
      ]
    },
    {
      hosts: ['claude.ai'],
      editor: ['div.ProseMirror[contenteditable="true"]'],
      sendButton: ['button[aria-label="Send message" i]', 'button[aria-label="Mesajı gönder" i]', 'button[aria-label="Mesaj gönder" i]']
    },
    {
      hosts: ['gemini.google.com'],
      editor: ['.ql-editor[contenteditable="true"]'],
      sendButton: [
        'button[aria-label="Send message" i]',
        'button.send-button',
        'button[aria-label="Gönder" i]',
        'button[aria-label="Mesaj gönder" i]',
        'button[aria-label="Mesajı gönder" i]'
      ]
    }
  ];

  const site = SITES.find((s) => s.hosts.includes(window.location.hostname));
  if (!site) return;

  const OFFLINE = {
    blocked: true,
    reason: 'SERVICE_UNAVAILABLE',
    risk_score: 1.0,
    violations: [{ type: 'SERVICE_UNAVAILABLE', value_masked: 'Backend Offline', confidence: 'HIGH' }],
    error: 'Yerel DLP analiz servisi ile bağlantı kurulamadı (Fail-Closed).'
  };

  // Enter pressed in a text field that is not the recognized prompt editor (the site may have
  // changed its markup): nothing can be analyzed, so the keystroke is held back.
  const EDITOR_UNKNOWN = {
    blocked: true,
    reason: 'EDITOR_NOT_RECOGNIZED',
    risk_score: 1.0,
    violations: [],
    error: 'Prompt editörü tanınamadı (Fail-Closed).'
  };

  // Same limit as the backend; longer prompts are refused here and never sent.
  const MAX_PROMPT_LENGTH = 100000;
  const PROMPT_TOO_LONG = {
    blocked: true,
    reason: 'PROMPT_TOO_LONG',
    risk_score: 1.0,
    violations: [],
    error: 'Prompt çok uzun (Fail-Closed).'
  };

  let busy = false; // an analysis or a modal is in progress: new send attempts are swallowed
  let sending = false; // true only while we dispatch our own send event

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  // Sends a message to the service worker. Resolves undefined if it cannot be reached.
  function ask(message) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(message, (res) => {
          void chrome.runtime.lastError;
          resolve(res);
        });
      } catch (_) {
        resolve(undefined);
      }
    });
  }

  // --- Page access -----------------------------------------------------------------

  function findEditor() {
    for (const selector of site.editor) {
      const el = document.querySelector(selector);
      if (el && el.offsetParent !== null) return el;
    }
    return null;
  }

  // Searches outward from the editor, nearest container first, and never past the
  // composer's own form/fieldset, so buttons elsewhere on the page (sidebar) never match.
  function findSendButton(editor) {
    for (let box = editor.parentElement; box && box !== document.body; box = box.parentElement) {
      for (const selector of site.sendButton) {
        const el = box.querySelector(selector);
        if (el && el.offsetParent !== null) return el;
      }
      if (box.tagName === 'FORM' || box.tagName === 'FIELDSET') break;
    }
    return null;
  }

  const getText = (el) => el.value || el.innerText || el.textContent || '';

  // Exact comparison: only line-break differences are ignored (innerText adds blank lines
  // between <p> blocks). Spaces matter, so 'no 1  46' and 'no 1 46' are different texts.
  const normalize = (t) => t.replace(/\r\n/g, '\n').replace(/\n{2,}/g, '\n').trim();
  const sameText = (a, b) => normalize(a) === normalize(b);

  function setText(el, text) {
    el.focus();
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
      // The native setter makes React notice the change.
      const proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement : window.HTMLInputElement;
      Object.getOwnPropertyDescriptor(proto.prototype, 'value').set.call(el, text);
      el.dispatchEvent(new InputEvent('input', { bubbles: true, cancelable: true, inputType: 'insertText', data: text }));
      return;
    }
    // Rich editors (ProseMirror, Quill) keep their own state: typing through execCommand
    // goes through their normal input path. If it fails, fall back to writing the HTML.
    const typed = document.execCommand('selectAll') && document.execCommand('insertText', false, text);
    if (typed && sameText(getText(el), text)) return;
    el.innerHTML = text
      .split('\n')
      .map((line) => `<p>${escapeHtml(line) || '<br>'}</p>`)
      .join('');
    el.dispatchEvent(new InputEvent('input', { bubbles: true, cancelable: true, inputType: 'insertText', data: text }));
  }

  // Clicks the send button (or presses Enter). The flag is set only for this synchronous
  // dispatch, so a real user event can never slip through while it is on.
  function dispatchSend(editor) {
    const button = findSendButton(editor);
    sending = true;
    try {
      if (button && !button.disabled) {
        button.click();
      } else {
        editor.focus();
        editor.dispatchEvent(
          new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true })
        );
      }
    } finally {
      sending = false;
    }
  }

  // --- Interception flow -----------------------------------------------------------

  async function intercept(editor, attempt = 0) {
    try {
      const text = editor ? getText(editor) : '';
      if (!text.trim()) {
        busy = false;
        return;
      }
      if (text.length > MAX_PROMPT_LENGTH) {
        showModal(text, PROMPT_TOO_LONG, attempt);
        return;
      }
      const res = await ask({
        type: 'CHECK_PROMPT',
        prompt: text,
        site: window.location.hostname,
        timestamp: new Date().toISOString()
      });
      if (res?.success && !res.data?.blocked) {
        sendIfUnchanged(text, attempt);
      } else {
        showModal(text, res?.data || OFFLINE, attempt);
      }
    } catch (err) {
      console.error('[PromptSafe] Interception failed, prompt not sent:', err);
      busy = false;
    }
  }

  // Sends only if the editor still holds exactly what was approved. If the text changed
  // while we were waiting, nothing is sent and the new text is analyzed from scratch.
  function sendIfUnchanged(approvedText, attempt) {
    const editor = findEditor();
    if (editor && sameText(getText(editor), approvedText)) {
      dispatchSend(editor);
      busy = false;
    } else if (attempt < MAX_REANALYSIS) {
      intercept(editor, attempt + 1);
    } else {
      console.warn('[PromptSafe] Prompt kept changing during analysis, not sent.');
      busy = false;
    }
  }

  // --- Modal -----------------------------------------------------------------------

  function showModal(text, data, attempt) {
    document.getElementById('pgrd-root')?.remove();

    const host = document.createElement('div');
    host.id = 'pgrd-root';
    (document.documentElement || document.body).appendChild(host);
    const shadow = host.attachShadow({ mode: 'closed' });

    // Fail-closed notices that are not an outage; each has its own title and text.
    const NOTICES = {
      EDITOR_NOT_RECOGNIZED: [
        'Editör tanınamadı (Fail-Closed)',
        'Bu alan PromptSafe tarafından tanınan prompt editörü değil, bu yüzden içerik denetlenemedi.'
      ],
      PROMPT_TOO_LONG: [
        'Prompt çok uzun (Fail-Closed)',
        `Prompt ${MAX_PROMPT_LENGTH.toLocaleString('tr-TR')} karakter sınırını aşıyor, bu yüzden denetlenemedi. Lütfen metni kısaltıp tekrar deneyin.`
      ],
      REJECTED: [
        'Prompt reddedildi (Fail-Closed)',
        'Analiz servisi bu prompt\'u kabul etmedi (çok büyük veya geçersiz). Servis çevrimiçi; lütfen metni kısaltıp tekrar deneyin.'
      ]
    };
    const notice = NOTICES[data.reason];
    const isOffline = !!notice || data.reason === 'SERVICE_UNAVAILABLE' || data.violations?.some((v) => v.type === 'SERVICE_UNAVAILABLE');
    const riskScore = typeof data.risk_score === 'number' ? data.risk_score : 1.0;
    const riskPercent = Math.round(riskScore * 100);

    let riskBadgeClass = 'pgrd-risk-high';
    let riskLevelText = `Risk: %${riskPercent}`;
    if (riskScore >= 0.9) {
      riskBadgeClass = 'pgrd-risk-critical';
      riskLevelText = `Kritik Risk: %${riskPercent}`;
    } else if (riskScore < 0.6) {
      riskBadgeClass = 'pgrd-risk-medium';
      riskLevelText = `Orta Risk: %${riskPercent}`;
    }

    const TAGS = {
      TCKN: ['pgrd-tag-tckn', 'T.C. Kimlik No'],
      CREDIT_CARD: ['pgrd-tag-card', 'Kredi Kartı'],
      API_KEY: ['pgrd-tag-apikey', 'API Anahtarı / Token'],
      IBAN: ['pgrd-tag-card', 'IBAN'],
      JWT: ['pgrd-tag-apikey', 'JWT Oturum Anahtarı'],
      PRIVATE_KEY: ['pgrd-tag-apikey', 'Özel Anahtar (PEM)'],
      SERVICE_UNAVAILABLE: ['pgrd-tag-service', 'Servis Kesintisi']
    };
    const UNKNOWN_TAG = ['pgrd-tag-apikey', 'Hassas Veri'];
    const violationsHtml = (data.violations || [])
      .map((v) => {
        const [tagClass, label] = TAGS[v.type] || UNKNOWN_TAG;
        return `
          <div class="pgrd-violation-row">
            <span class="pgrd-violation-tag ${tagClass}">🛡️ ${escapeHtml(label)}</span>
            <span class="pgrd-masked-value">${escapeHtml(v.value_masked || v.type)}</span>
          </div>`;
      })
      .join('');

    // Redact & Send is only offered when the backend actually produced a redacted text.
    const redacted = data.redacted_prompt || null;
    const previewBoxHtml = redacted
      ? `
        <div class="pgrd-preview-box">
          <div class="pgrd-preview-header">Maskelenmiş Metin Önizlemesi</div>
          <pre class="pgrd-preview-content">${escapeHtml(redacted)}</pre>
        </div>`
      : '';

    const failTitle = notice ? notice[0] : 'DLP Servis Bağlantı Hatası (Fail-Closed)';
    const failDesc = notice
      ? notice[1]
      : 'Yerel DLP analiz servisine (<code>http://127.0.0.1:8000</code>) erişilemedi.';
    const bodyHtml = isOffline
      ? `
        <div class="pgrd-offline-banner">
          <div class="pgrd-offline-title">⛔ ${failTitle}</div>
          <p class="pgrd-offline-desc">
            ${failDesc}<br>
            Kurumsal güvenlik politikası gereği hassas veri sızıntısını önlemek için prompt gönderimi engellenmiştir.
          </p>
        </div>`
      : `
        <p class="pgrd-alert-desc">
          Girmiş olduğunuz prompt içeriğinde hassas kurumsal/kişisel veri tespit edildi. Lütfen devam etmeden önce bir işlem seçin:
        </p>
        <div class="pgrd-violations-container">${violationsHtml}</div>
        ${previewBoxHtml}
        <div id="pgrd-justification-box" class="pgrd-justification-section" style="display: none;">
          <label class="pgrd-justification-label" for="pgrd-justification-text">Kurumsal Gerekçe (Zorunlu):</label>
          <textarea id="pgrd-justification-text" class="pgrd-textarea" placeholder="Bu verinin LLM ile paylaşılma gerekçesini yazınız (en az 10 karakter)..."></textarea>
          <div id="pgrd-justification-error" class="pgrd-error-msg" style="display: none;">⚠️ Gerekçe en az 10 karakter olmalıdır.</div>
        </div>
        <div id="pgrd-audit-error" class="pgrd-error-msg" style="display: none;">⛔ Denetim kaydı yazılamadı, gönderim durduruldu.</div>`;

    const footerHtml = isOffline
      ? '<button id="pgrd-btn-cancel" class="pgrd-btn pgrd-btn-cancel">Kapat</button>'
      : `<button id="pgrd-btn-cancel" class="pgrd-btn pgrd-btn-cancel">İptal</button>
        <button id="pgrd-btn-justify" class="pgrd-btn pgrd-btn-justify">Gerekçe ile Gönder</button>
        ${redacted ? '<button id="pgrd-btn-mask" class="pgrd-btn pgrd-btn-mask">Maskele ve Gönder</button>' : ''}`;

    shadow.innerHTML = `
      <link rel="stylesheet" href="${chrome.runtime.getURL('styles.css')}">
      <div class="pgrd-overlay">
        <div class="pgrd-modal" role="dialog" aria-modal="true" aria-labelledby="pgrd-modal-title">
          <div class="pgrd-header">
            <div class="pgrd-header-left">
              <div class="pgrd-header-icon">🛡️</div>
              <div class="pgrd-header-title-wrap">
                <h2 id="pgrd-modal-title" class="pgrd-title">Güvenlik Uyarısı (DLP)</h2>
                <div class="pgrd-subtitle">PromptSafe Koruma Kalkanı</div>
              </div>
            </div>
            ${isOffline ? '' : `<span class="pgrd-risk-badge ${riskBadgeClass}">${escapeHtml(riskLevelText)}</span>`}
          </div>
          <div class="pgrd-body">${bodyHtml}</div>
          <div class="pgrd-footer">${footerHtml}</div>
        </div>
      </div>`;

    const $ = (id) => shadow.getElementById(id);
    const show = (el) => { el.style.display = 'block'; };

    // Audit log first; the prompt is sent only after the backend confirmed the record.
    let working = false;
    async function approve(action, { justification = null, replacement = null } = {}) {
      if (working) return;
      working = true;
      $('pgrd-audit-error').style.display = 'none';
      const logged = await ask({
        type: 'LOG_INCIDENT',
        data: {
          site: window.location.hostname,
          action,
          risk_score: riskScore,
          violations: data.violations || [],
          justification,
          redacted_prompt: replacement || data.redacted_prompt || null,
          timestamp: new Date().toISOString()
        }
      });
      if (!logged?.success) {
        working = false;
        show($('pgrd-audit-error'));
        return;
      }
      host.remove();
      if (replacement) {
        const editor = findEditor();
        if (editor) setText(editor, replacement);
        // Give the page's editor a moment to pick up the new text; it is re-checked before sending.
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      sendIfUnchanged(replacement || text, attempt);
    }

    $('pgrd-btn-cancel').onclick = () => {
      // Fail-closed notices (offline, unknown editor, too long, rejected) found nothing: no incident.
      if (!isOffline) ask({
        type: 'LOG_INCIDENT',
        data: {
          site: window.location.hostname,
          action: 'CANCELLED',
          risk_score: riskScore,
          violations: data.violations || [],
          redacted_prompt: data.redacted_prompt || null,
          timestamp: new Date().toISOString()
        }
      }); // a failed CANCELLED log changes nothing: nothing is sent either way
      host.remove();
      busy = false;
    };

    const btnMask = $('pgrd-btn-mask');
    if (btnMask) btnMask.onclick = () => approve('REDACTED', { replacement: redacted });

    const btnJustify = $('pgrd-btn-justify');
    if (btnJustify) {
      btnJustify.onclick = () => {
        const box = $('pgrd-justification-box');
        const input = $('pgrd-justification-text');
        if (box.style.display === 'none') {
          show(box);
          input.focus();
          btnJustify.innerText = 'Onayla ve Gönder';
          return;
        }
        const reason = (input.value || '').trim();
        if (reason.length < 10) {
          show($('pgrd-justification-error'));
          input.focus();
          return;
        }
        $('pgrd-justification-error').style.display = 'none';
        approve('JUSTIFIED', { justification: reason });
      };
    }
  }

  // --- Hooks (capture phase, so they run before the page's own handlers) ------------

  function swallow(e, editor) {
    e.preventDefault();
    e.stopImmediatePropagation();
    if (busy) return;
    busy = true;
    intercept(editor);
  }

  // Text areas and rich editors count; plain <input> fields (search boxes etc.) do not.
  const isTextEditor = (t) => !!t && (t.tagName === 'TEXTAREA' || t.isContentEditable === true);

  // True if the click landed on (or inside) a send button of any known site. The union of all
  // sites is used on purpose: a send button we cannot tie to the editor must fail closed.
  const isSendButtonClick = (t) =>
    !!t && typeof t.closest === 'function' && SITES.some((s) => s.sendButton.some((sel) => t.closest(sel)));

  // Registered on window (not document) so we run before capture listeners the page added on document.
  window.addEventListener(
    'keydown',
    (e) => {
      if (sending || e.key !== 'Enter' || e.shiftKey || e.isComposing) return;
      const editor = findEditor();
      if (editor && editor.contains(e.target)) {
        swallow(e, editor);
      } else if (isTextEditor(e.target)) {
        e.preventDefault();
        e.stopImmediatePropagation();
        if (busy) return;
        busy = true;
        showModal('', EDITOR_UNKNOWN, 0);
      }
    },
    true
  );

  window.addEventListener(
    'click',
    (e) => {
      if (sending) return;
      const editor = findEditor();
      const button = editor && findSendButton(editor);
      if (button && button.contains(e.target)) {
        swallow(e, editor);
      } else if (isSendButtonClick(e.target)) {
        // A send button we cannot tie to a recognized editor (markup changed, or an
        // edited-message composer): nothing can be analyzed, so the click is held back.
        e.preventDefault();
        e.stopImmediatePropagation();
        if (busy) return;
        busy = true;
        showModal('', EDITOR_UNKNOWN, 0);
      }
    },
    true
  );

  console.log('[PromptSafe] Content script initialized on', window.location.hostname);
})();
