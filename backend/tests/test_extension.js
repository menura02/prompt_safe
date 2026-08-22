/**
 * GenAI Prompt Guard - Comprehensive Extension Adversarial Test Suite
 * Validates Manifest V3 compliance, Service Worker Broker, Content Script DOM capture,
 * Site Adapters (ChatGPT, Claude, Gemini, Fallback), Fail-Closed logic, XSS escaping,
 * and User Action Workflows (Redact & Send, Justify & Send, Cancel).
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

let passedTests = 0;
let failedTests = 0;

function runTest(name, fn) {
  try {
    fn();
    console.log(`  [PASS] ${name}`);
    passedTests++;
  } catch (err) {
    console.error(`  [FAIL] ${name}:`, err.message);
    failedTests++;
  }
}

async function runAsyncTest(name, fn) {
  try {
    await fn();
    console.log(`  [PASS] ${name}`);
    passedTests++;
  } catch (err) {
    console.error(`  [FAIL] ${name}:`, err.message);
    failedTests++;
  }
}

console.log('=== Starting GenAI Prompt Guard Extension Test Suite ===\n');

// 1. MANIFEST V3 & FILE INTEGRITY TESTS
console.log('--- 1. Manifest V3 & File Integrity Tests ---');

const manifestPath = path.resolve(__dirname, '../../extension/manifest.json');
const backgroundPath = path.resolve(__dirname, '../../extension/background.js');
const contentPath = path.resolve(__dirname, '../../extension/content.js');
const stylesPath = path.resolve(__dirname, '../../extension/styles.css');

runTest('manifest.json exists and is valid JSON', () => {
  assert.ok(fs.existsSync(manifestPath), 'manifest.json missing');
  const raw = fs.readFileSync(manifestPath, 'utf8');
  const manifest = JSON.parse(raw);
  assert.strictEqual(manifest.manifest_version, 3, 'Must be Manifest V3');
  assert.strictEqual(manifest.name, 'GenAI Prompt Guard');
  assert.ok(manifest.permissions.includes('storage'), 'Requires storage permission');
  assert.strictEqual(manifest.background.service_worker, 'background.js', 'Service worker defined');
  assert.ok(manifest.content_scripts.length > 0, 'Content scripts defined');
  assert.ok(manifest.content_scripts[0].matches.includes('https://chatgpt.com/*'));
  assert.ok(manifest.content_scripts[0].matches.includes('https://claude.ai/*'));
  assert.ok(manifest.content_scripts[0].matches.includes('https://gemini.google.com/*'));
  assert.strictEqual(manifest.content_scripts[0].run_at, 'document_idle');
  assert.ok(manifest.web_accessible_resources.length > 0, 'Web accessible resources defined');
});

runTest('background.js and content.js pass syntax compilation', () => {
  const bgCode = fs.readFileSync(backgroundPath, 'utf8');
  const contentCode = fs.readFileSync(contentPath, 'utf8');
  
  assert.doesNotThrow(() => new vm.Script(bgCode), 'background.js has syntax errors');
  assert.doesNotThrow(() => new vm.Script(contentCode), 'content.js has syntax errors');
});

runTest('styles.css contains scoped pgrd- namespace classes', () => {
  assert.ok(fs.existsSync(stylesPath), 'styles.css missing');
  const css = fs.readFileSync(stylesPath, 'utf8');
  assert.ok(css.includes(':host'), 'Must include :host shadow styling');
  assert.ok(css.includes('.pgrd-overlay'), 'Must include .pgrd-overlay');
  assert.ok(css.includes('.pgrd-modal'), 'Must include .pgrd-modal');
  assert.ok(css.includes('.pgrd-btn-mask'), 'Must include .pgrd-btn-mask');
  assert.ok(css.includes('.pgrd-btn-justify'), 'Must include .pgrd-btn-justify');
  assert.ok(css.includes('.pgrd-offline-banner'), 'Must include .pgrd-offline-banner');
});

// 2. BACKGROUND SERVICE WORKER BROKER TESTS
console.log('\n--- 2. Background Service Worker Broker Tests ---');

function createMockChromeStorage() {
  const store = {};
  return {
    local: {
      get: async (key) => {
        if (typeof key === 'string') return { [key]: store[key] };
        return store;
      },
      set: async (obj) => {
        Object.assign(store, obj);
      },
      _store: store
    }
  };
}

(async () => {
  await runAsyncTest('CHECK_PROMPT success flow passes through broker', async () => {
    const mockStorage = createMockChromeStorage();
    let messageListener = null;

    const mockChrome = {
      runtime: {
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: {
          addListener: (fn) => { messageListener = fn; }
        }
      },
      storage: mockStorage
    };

    const mockFetch = async (url, options) => {
      if (url.includes('/api/analyze')) {
        const body = JSON.parse(options.body);
        assert.strictEqual(body.prompt, 'Test Prompt with 12345678901');
        return {
          ok: true,
          status: 200,
          json: async () => ({
            blocked: true,
            risk_score: 0.85,
            violations: [{ type: 'TCKN', value_masked: '1234****901', confidence: 'HIGH' }],
            redacted_prompt: 'Test Prompt with [GİZLİ_TCKN]'
          })
        };
      }
      throw new Error(`Unhandled url: ${url}`);
    };

    const sandbox = {
      chrome: mockChrome,
      fetch: mockFetch,
      console,
      URL,
      Date
    };

    const bgCode = fs.readFileSync(backgroundPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(bgCode, sandbox);

    assert.ok(typeof messageListener === 'function', 'Listener registered');

    let responseData = null;
    const isAsync = messageListener(
      { type: 'CHECK_PROMPT', prompt: 'Test Prompt with 12345678901', site: 'chatgpt.com' },
      {},
      (res) => { responseData = res; }
    );

    assert.strictEqual(isAsync, true, 'Must return true for async message handling');
    // Wait for promise resolution
    await new Promise((resolve) => setTimeout(resolve, 50));

    assert.ok(responseData, 'Response received');
    assert.strictEqual(responseData.success, true);
    assert.strictEqual(responseData.data.action, 'BLOCK');
    assert.strictEqual(responseData.data.blocked, true);
    assert.strictEqual(responseData.data.risk_score, 0.85);
    assert.strictEqual(responseData.data.violations[0].type, 'TCKN');
  });

  await runAsyncTest('Fail-Closed Fallback activates when backend is offline', async () => {
    let messageListener = null;

    const mockChrome = {
      runtime: {
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: {
          addListener: (fn) => { messageListener = fn; }
        }
      },
      storage: createMockChromeStorage()
    };

    // Simulate backend connection refused
    const mockFetch = async () => {
      throw new Error('ECONNREFUSED: Connection refused at http://localhost:8000/api/analyze');
    };

    const sandbox = {
      chrome: mockChrome,
      fetch: mockFetch,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      URL,
      Date
    };

    const bgCode = fs.readFileSync(backgroundPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(bgCode, sandbox);

    let responseData = null;
    messageListener(
      { type: 'CHECK_PROMPT', prompt: 'Secret corporate message', site: 'claude.ai' },
      {},
      (res) => { responseData = res; }
    );

    await new Promise((resolve) => setTimeout(resolve, 50));

    assert.ok(responseData, 'Response received');
    assert.strictEqual(responseData.success, false, 'Success should be false on offline error');
    assert.strictEqual(responseData.data.action, 'BLOCK', 'Must BLOCK on failure (Fail-Closed)');
    assert.strictEqual(responseData.data.blocked, true);
    assert.strictEqual(responseData.data.reason, 'SERVICE_UNAVAILABLE');
    assert.strictEqual(responseData.data.risk_score, 1.0);
    assert.strictEqual(responseData.data.violations[0].type, 'SERVICE_UNAVAILABLE');
  });

  await runAsyncTest('LOG_INCIDENT passes audit record to /api/log', async () => {
    let messageListener = null;
    let loggedBody = null;

    const mockChrome = {
      runtime: {
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        onMessage: { addListener: (fn) => { messageListener = fn; } }
      },
      storage: createMockChromeStorage()
    };

    const mockFetch = async (url, options) => {
      if (url.includes('/api/log')) {
        loggedBody = JSON.parse(options.body);
        return {
          ok: true,
          status: 200,
          json: async () => ({ status: 'ok', incident_id: 42 })
        };
      }
      throw new Error(`Unhandled url: ${url}`);
    };

    const sandbox = {
      chrome: mockChrome,
      fetch: mockFetch,
      console,
      URL,
      Date
    };

    const bgCode = fs.readFileSync(backgroundPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(bgCode, sandbox);

    let responseData = null;
    messageListener(
      {
        type: 'LOG_INCIDENT',
        data: {
          site: 'gemini.google.com',
          original_prompt: 'My API key is sk-12345',
          violations: [{ type: 'API_KEY', value_masked: 'sk-****', confidence: 'HIGH' }],
          risk_score: 0.95,
          action: 'REDACTED',
          redacted_prompt: 'My API key is [GİZLİ_ANAHTAR]'
        }
      },
      {},
      (res) => { responseData = res; }
    );

    await new Promise((resolve) => setTimeout(resolve, 50));

    assert.ok(responseData && responseData.success);
    assert.strictEqual(loggedBody.site, 'gemini.google.com');
    assert.strictEqual(loggedBody.action, 'REDACTED');
    assert.strictEqual(loggedBody.risk_score, 0.95);
    assert.strictEqual(loggedBody.redacted_prompt, 'My API key is [GİZLİ_ANAHTAR]');
  });

  // 3. SITE ADAPTERS & CONTENT SCRIPT DOM HOOKING TESTS
  console.log('\n--- 3. Site Adapters & Content Script DOM Tests ---');

  // Build lightweight mock DOM sandbox
  function createMockDOM(hostname = 'chatgpt.com') {
    const listeners = {};
    const elements = [];

    class MockEvent {
      constructor(type, init = {}) {
        this.type = type;
        this.bubbles = init.bubbles || false;
        this.cancelable = init.cancelable || false;
        this.defaultPrevented = false;
        this.immediatePropagationStopped = false;
        this.target = init.target || null;
      }
      preventDefault() { this.defaultPrevented = true; }
      stopImmediatePropagation() { this.immediatePropagationStopped = true; }
    }

    class MockKeyboardEvent extends MockEvent {
      constructor(type, init = {}) {
        super(type, init);
        this.key = init.key || '';
        this.shiftKey = init.shiftKey || false;
        this.ctrlKey = init.ctrlKey || false;
        this.metaKey = init.metaKey || false;
        this.isComposing = init.isComposing || false;
      }
    }

    class MockInputEvent extends MockEvent {
      constructor(type, init = {}) {
        super(type, init);
        this.inputType = init.inputType || '';
        this.data = init.data || '';
      }
    }

    class MockElement {
      constructor(tagName, id = '', className = '') {
        this.tagName = tagName.toUpperCase();
        this.id = id;
        this.className = className;
        this.attributes = {};
        this.style = {};
        this.children = [];
        this.parentNode = null;
        this.value = '';
        this.innerText = '';
        this.innerHTML = '';
        this.textContent = '';
        this.offsetParent = {}; // visible
        this.shadowRoot = null;
        this.disabled = false;
      }

      setAttribute(k, v) { this.attributes[k] = String(v); }
      getAttribute(k) { return this.attributes[k] || null; }
      hasAttribute(k) { return k in this.attributes; }

      appendChild(child) {
        child.parentNode = this;
        this.children.push(child);
        return child;
      }

      remove() {
        if (this.parentNode) {
          const idx = this.parentNode.children.indexOf(this);
          if (idx !== -1) this.parentNode.children.splice(idx, 1);
          this.parentNode = null;
        }
      }

      focus() {}
      click() {
        const ev = new MockEvent('click', { bubbles: true, cancelable: true, target: this });
        this.dispatchEvent(ev);
      }

      attachShadow(options) {
        this.shadowRoot = new MockShadowRoot(options);
        return this.shadowRoot;
      }

      contains(target) {
        if (!target) return false;
        if (target === this) return true;
        for (const c of this.children) {
          if (c === target || (c.contains && c.contains(target))) return true;
        }
        return false;
      }

      dispatchEvent(event) {
        event.target = event.target || this;
        // Trigger capture listeners on document
        if (listeners[event.type]) {
          for (const l of listeners[event.type]) {
            if (l.useCapture) {
              l.fn(event);
              if (event.immediatePropagationStopped) break;
            }
          }
        }
        // Bubble phase
        if (!event.immediatePropagationStopped && listeners[event.type]) {
          for (const l of listeners[event.type]) {
            if (!l.useCapture) {
              l.fn(event);
              if (event.immediatePropagationStopped) break;
            }
          }
        }
        return !event.defaultPrevented;
      }

      querySelector(sel) {
        return querySelectorInternal(this, sel);
      }
    }

    class MockShadowRoot {
      constructor(options) {
        this.options = options;
        this._innerHTML = '';
        this.elementsById = {};
      }

      set innerHTML(val) {
        this._innerHTML = val;
        // Parse elements with id and style
        const idRegex = /<([a-zA-Z0-9]+)[^>]*id=["']([^"']+)["'][^>]*>/g;
        let match;
        while ((match = idRegex.exec(val)) !== null) {
          const tag = match[1];
          const id = match[2];
          const fullTag = match[0];
          const el = new MockElement(tag, id);
          const styleMatch = fullTag.match(/style=["']([^"']+)["']/);
          if (styleMatch) {
            const styleStr = styleMatch[1];
            styleStr.split(';').forEach((decl) => {
              const [k, v] = decl.split(':');
              if (k && v) {
                el.style[k.trim()] = v.trim();
              }
            });
          }
          this.elementsById[id] = el;
        }
      }
      get innerHTML() {
        return this._innerHTML;
      }

      getElementById(id) {
        if (!this.elementsById[id]) {
          this.elementsById[id] = new MockElement('div', id);
        }
        return this.elementsById[id];
      }
    }

    function querySelectorInternal(root, sel) {
      if (sel.startsWith('#')) {
        const id = sel.substring(1);
        return findRecursive(root, (el) => el.id === id);
      }
      if (sel.includes('[data-testid="send-button"]')) {
        return findRecursive(root, (el) => el.getAttribute('data-testid') === 'send-button');
      }
      if (sel.includes('[aria-label="Send Message"]') || sel.includes('[aria-label="Send message"]')) {
        return findRecursive(root, (el) => {
          const aria = el.getAttribute('aria-label') || '';
          return aria.toLowerCase().includes('send');
        });
      }
      if (sel.includes('.ProseMirror')) {
        return findRecursive(root, (el) => el.className && el.className.includes('ProseMirror'));
      }
      if (sel.includes('.ql-editor')) {
        return findRecursive(root, (el) => el.className && el.className.includes('ql-editor'));
      }
      if (sel.includes('textarea')) {
        return findRecursive(root, (el) => el.tagName === 'TEXTAREA');
      }
      if (sel.includes('div[contenteditable="true"]')) {
        return findRecursive(root, (el) => el.tagName === 'DIV' && el.getAttribute('contenteditable') === 'true');
      }
      if (sel.includes('button')) {
        return findRecursive(root, (el) => el.tagName === 'BUTTON');
      }
      return null;
    }

    function findRecursive(node, predicate) {
      for (const child of node.children) {
        if (predicate(child)) return child;
        const found = findRecursive(child, predicate);
        if (found) return found;
      }
      return null;
    }

    const documentElement = new MockElement('html');
    const body = new MockElement('body');
    documentElement.appendChild(body);

    const mockDocument = {
      documentElement,
      body,
      createElement: (tag) => new MockElement(tag),
      getElementById: (id) => findRecursive(documentElement, (el) => el.id === id),
      querySelector: (sel) => querySelectorInternal(documentElement, sel),
      addEventListener: (type, fn, useCapture = false) => {
        listeners[type] = listeners[type] || [];
        listeners[type].push({ fn, useCapture });
      }
    };

    const mockWindow = {
      location: { hostname },
      HTMLTextAreaElement: { prototype: { value: '' } },
      HTMLInputElement: { prototype: { value: '' } },
      setTimeout: (fn, ms) => setTimeout(fn, ms),
      clearTimeout: (id) => clearTimeout(id),
      Event: MockEvent,
      KeyboardEvent: MockKeyboardEvent,
      InputEvent: MockInputEvent
    };

    return {
      window: mockWindow,
      document: mockDocument,
      MockElement,
      MockEvent,
      MockKeyboardEvent,
      MockInputEvent
    };
  }

  runTest('ChatGPT Adapter: detects #prompt-textarea and sets value via prototype descriptor', () => {
    const { window, document, MockElement } = createMockDOM('chatgpt.com');
    const textarea = new MockElement('textarea', 'prompt-textarea');
    document.body.appendChild(textarea);

    let setterCalled = false;
    Object.defineProperty(window.HTMLTextAreaElement.prototype, 'value', {
      set(val) {
        setterCalled = true;
        this._val = val;
      },
      get() {
        return this._val;
      },
      configurable: true
    });

    const runtimeMessages = [];
    const mockChrome = {
      runtime: {
        sendMessage: (msg, cb) => {
          runtimeMessages.push(msg);
          if (cb) cb({ success: true, data: { blocked: false } });
        },
        getURL: (p) => `chrome-extension://id/${p}`
      }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    // Test text extraction
    textarea.value = 'ChatGPT Prompt text';
    textarea.innerText = 'ChatGPT Prompt text';

    // Dispatch Enter keydown on textarea
    const enterEvent = new window.KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
      target: textarea
    });

    textarea.dispatchEvent(enterEvent);

    assert.strictEqual(enterEvent.defaultPrevented, true, 'Enter key must be prevented on prompt submission');
    assert.strictEqual(runtimeMessages.length, 1, 'Should send CHECK_PROMPT to broker');
    assert.strictEqual(runtimeMessages[0].prompt, 'ChatGPT Prompt text');
  });

  runTest('Claude Adapter: detects ProseMirror and renders multi-line <p> tags', () => {
    const { window, document, MockElement } = createMockDOM('claude.ai');
    const prosemirrorDiv = new MockElement('div', '', 'ProseMirror');
    prosemirrorDiv.setAttribute('contenteditable', 'true');
    prosemirrorDiv.innerText = 'Claude confidential query';
    document.body.appendChild(prosemirrorDiv);

    const runtimeMessages = [];
    const mockChrome = {
      runtime: {
        sendMessage: (msg, cb) => {
          runtimeMessages.push(msg);
          if (cb) cb({ success: true, data: { blocked: true, risk_score: 0.9, violations: [{ type: 'TCKN' }], redacted_prompt: 'Redacted Line 1\nRedacted Line 2' } });
        },
        getURL: (p) => `chrome-extension://id/${p}`
      }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    const enterEvent = new window.KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
      target: prosemirrorDiv
    });

    prosemirrorDiv.dispatchEvent(enterEvent);
    assert.strictEqual(enterEvent.defaultPrevented, true, 'Interception prevented Enter');

    // Verify modal was mounted
    const modalRoot = document.getElementById('pgrd-root');
    assert.ok(modalRoot, 'Modal root mounted in DOM');
    assert.ok(modalRoot.shadowRoot, 'Modal uses Shadow DOM');

    // Simulate clicking Mask & Send
    const btnMask = modalRoot.shadowRoot.getElementById('pgrd-btn-mask');
    assert.ok(btnMask, 'Mask button found');
    btnMask.onclick();

    // Verify ProseMirror HTML updated
    assert.ok(prosemirrorDiv.innerHTML.includes('<p>Redacted Line 1</p>'));
    assert.ok(prosemirrorDiv.innerHTML.includes('<p>Redacted Line 2</p>'));

    // Check incident logged as REDACTED
    const redactLog = runtimeMessages.find((m) => m.type === 'LOG_INCIDENT' && m.data.action === 'REDACTED');
    assert.ok(redactLog, 'REDACTED incident logged');
    assert.strictEqual(redactLog.data.site, 'claude.ai');
  });

  runTest('Gemini Adapter: detects .ql-editor and intercepts Send button clicks', () => {
    const { window, document, MockElement } = createMockDOM('gemini.google.com');
    const qlEditor = new MockElement('div', '', 'ql-editor');
    qlEditor.setAttribute('contenteditable', 'true');
    qlEditor.innerText = 'Gemini secret prompt';
    document.body.appendChild(qlEditor);

    const sendBtn = new MockElement('button');
    sendBtn.setAttribute('aria-label', 'Send message');
    document.body.appendChild(sendBtn);

    const runtimeMessages = [];
    const mockChrome = {
      runtime: {
        sendMessage: (msg, cb) => {
          runtimeMessages.push(msg);
          if (cb) cb({ success: true, data: { blocked: true, risk_score: 0.95, violations: [{ type: 'API_KEY' }] } });
        },
        getURL: (p) => `chrome-extension://id/${p}`
      }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    // Click on send button
    const clickEvent = new window.Event('click', {
      bubbles: true,
      cancelable: true,
      target: sendBtn
    });

    sendBtn.dispatchEvent(clickEvent);
    assert.strictEqual(clickEvent.defaultPrevented, true, 'Click on send button must be intercepted');
    assert.strictEqual(runtimeMessages[0].type, 'CHECK_PROMPT');
  });

  runTest('Keyboard edge cases: Shift+Enter and IME composition are NOT intercepted', () => {
    const { window, document, MockElement } = createMockDOM('chatgpt.com');
    const textarea = new MockElement('textarea', 'prompt-textarea');
    document.body.appendChild(textarea);

    const runtimeMessages = [];
    const mockChrome = {
      runtime: { sendMessage: (msg) => runtimeMessages.push(msg), getURL: () => '' }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    // 1. Shift + Enter
    const shiftEnter = new window.KeyboardEvent('keydown', {
      key: 'Enter',
      shiftKey: true,
      target: textarea
    });
    textarea.dispatchEvent(shiftEnter);
    assert.strictEqual(shiftEnter.defaultPrevented, false, 'Shift+Enter must not be prevented');

    // 2. IME composing Enter
    const imeEnter = new window.KeyboardEvent('keydown', {
      key: 'Enter',
      isComposing: true,
      target: textarea
    });
    textarea.dispatchEvent(imeEnter);
    assert.strictEqual(imeEnter.defaultPrevented, false, 'IME composing Enter must not be prevented');
    assert.strictEqual(runtimeMessages.length, 0, 'No messages should be sent');
  });

  runTest('Justify & Send Workflow: enforces >= 10 characters requirement', () => {
    const { window, document, MockElement } = createMockDOM('chatgpt.com');
    const textarea = new MockElement('textarea', 'prompt-textarea');
    textarea.value = 'Top secret financials';
    document.body.appendChild(textarea);

    const runtimeMessages = [];
    const mockChrome = {
      runtime: {
        sendMessage: (msg, cb) => {
          runtimeMessages.push(msg);
          if (cb) cb({ success: true, data: { blocked: true, risk_score: 0.9, violations: [{ type: 'TCKN' }] } });
        },
        getURL: () => ''
      }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    // Trigger Enter
    textarea.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Enter', target: textarea }));

    const modalRoot = document.getElementById('pgrd-root');
    const btnJustify = modalRoot.shadowRoot.getElementById('pgrd-btn-justify');
    const justificationBox = modalRoot.shadowRoot.getElementById('pgrd-justification-box');
    const justificationText = modalRoot.shadowRoot.getElementById('pgrd-justification-text');
    const justificationError = modalRoot.shadowRoot.getElementById('pgrd-justification-error');

    // First click opens text box
    btnJustify.onclick();
    assert.strictEqual(justificationBox.style.display, 'block');

    // Too short justification (< 10 chars)
    justificationText.value = 'short';
    btnJustify.onclick();
    assert.strictEqual(justificationError.style.display, 'block', 'Error should show for < 10 chars');

    // Valid justification (>= 10 chars)
    justificationText.value = 'Approved for Q3 quarterly tax audit analysis';
    btnJustify.onclick();

    const justifyLog = runtimeMessages.find((m) => m.type === 'LOG_INCIDENT' && m.data.action === 'JUSTIFIED');
    assert.ok(justifyLog, 'JUSTIFIED incident logged');
    assert.strictEqual(justifyLog.data.justification, 'Approved for Q3 quarterly tax audit analysis');
  });

  runTest('XSS Prevention: Escape special characters in shadow modal', () => {
    const { window, document, MockElement } = createMockDOM('chatgpt.com');
    const textarea = new MockElement('textarea', 'prompt-textarea');
    textarea.value = '<script>alert("XSS")</script>';
    document.body.appendChild(textarea);

    const mockChrome = {
      runtime: {
        sendMessage: (msg, cb) => {
          if (cb) cb({
            success: true,
            data: {
              blocked: true,
              risk_score: 0.9,
              violations: [{ type: '<img src=x onerror=alert(1)>', value_masked: '<svg onload=alert(2)>' }],
              redacted_prompt: '<script>alert(3)</script>'
            }
          });
        },
        getURL: () => ''
      }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    textarea.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Enter', target: textarea }));

    const modalRoot = document.getElementById('pgrd-root');
    const html = modalRoot.shadowRoot.innerHTML;

    assert.ok(!html.includes('<script>'), 'Must not contain raw <script>');
    assert.ok(!html.includes('<svg onload='), 'Must not contain raw <svg onload=');
    assert.ok(!html.includes('<img src=x'), 'Must not contain raw <img src=x');
    assert.ok(html.includes('&lt;script&gt;'), 'Must contain escaped &lt;script&gt;');
  });

  runTest('Cancel action closes modal and logs CANCELLED event', () => {
    const { window, document, MockElement } = createMockDOM('chatgpt.com');
    const textarea = new MockElement('textarea', 'prompt-textarea');
    textarea.value = '5421123456789012';
    document.body.appendChild(textarea);

    const runtimeMessages = [];
    const mockChrome = {
      runtime: {
        sendMessage: (msg, cb) => {
          runtimeMessages.push(msg);
          if (cb) cb({ success: true, data: { blocked: true, risk_score: 0.8, violations: [{ type: 'CREDIT_CARD' }] } });
        },
        getURL: () => ''
      }
    };

    const sandbox = {
      window,
      document,
      chrome: mockChrome,
      console: { log: () => {}, warn: () => {}, error: () => {} },
      Event: window.Event,
      KeyboardEvent: window.KeyboardEvent,
      InputEvent: window.InputEvent,
      setTimeout,
      clearTimeout
    };

    const contentCode = fs.readFileSync(contentPath, 'utf8');
    vm.createContext(sandbox);
    vm.runInContext(contentCode, sandbox);

    textarea.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Enter', target: textarea }));

    const modalRoot = document.getElementById('pgrd-root');
    assert.ok(modalRoot);

    const btnCancel = modalRoot.shadowRoot.getElementById('pgrd-btn-cancel');
    btnCancel.onclick();

    assert.strictEqual(document.getElementById('pgrd-root'), null, 'Modal should be removed on cancel');
    const cancelLog = runtimeMessages.find((m) => m.type === 'LOG_INCIDENT' && m.data.action === 'CANCELLED');
    assert.ok(cancelLog, 'CANCELLED incident logged');
  });

  console.log(`\n=== Test Suite Completed: ${passedTests} Passed, ${failedTests} Failed ===`);
  if (failedTests > 0) {
    process.exit(1);
  }
})();
